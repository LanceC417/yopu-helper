//! Tauri commands：前端四步向导与后端模块之间的唯一入口。

use crate::agc::{
    build_http_client, now_unix, AgcClient, ConnectAuth, ConnectClient, OAuthConfig,
    DEFAULT_REDIRECT_URI,
};
use crate::error::{AppError, AppResult};
use crate::hap::{parse_hap as parse_hap_file, HapInfo};
use crate::hdc::{DeviceInfo, HdcClient};
use crate::sign::{profile_expiry, signed_output_path, SignTool, SigningPaths};
use crate::service_account;
use crate::state::{
    clear_imported_password, clear_oauth_client_secret, clear_service_account_json, clear_token,
    load_imported_password, load_oauth_client_secret, load_raw_token, load_service_account_json,
    load_token, renewal_status, store_imported_password, store_oauth_client_secret,
    store_service_account_json, store_token, AppState,
};
use serde::Serialize;
use std::path::Path;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, State};

/// 本地密钥库口令。密钥只存在用户本机，此口令仅防误读；
/// TODO: 后续版本改为随机生成并存系统钥匙串。
const KEY_ALIAS: &str = "youpu-helper-debug";
const KEY_PASSWORD: &str = "youpu-helper-local";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningMaterial {
    pub cert_path: String,
    pub profile_path: String,
    pub profile_expires_at: i64,
    pub verified: bool,
    /// "oauth" | "imported"
    pub source: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewalStatus {
    pub profile_expires_at: Option<i64>,
    pub days_left: Option<i64>,
    pub needs_renewal: bool,
    /// "oauth" | "imported"
    pub source: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HdcConfigView {
    /// 用户手动指定的路径（可空）
    pub configured_path: Option<String>,
    /// 实际使用的 hdc 路径
    pub effective_path: Option<String>,
    pub available: bool,
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallResult {
    pub signed_hap_path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProgressEvent {
    stage: String,
    percent: u8,
    message: String,
}

fn emit_progress(app: &AppHandle, stage: &str, percent: u8, message: &str) {
    // 进度事件发送失败不中断主流程
    let _ = app.emit(
        "install-progress",
        ProgressEvent {
            stage: stage.to_string(),
            percent,
            message: message.to_string(),
        },
    );
}

fn hdc_client(state: &AppState, override_path: Option<String>) -> AppResult<HdcClient> {
    let configured =
        override_path.or_else(|| state.persisted.lock().ok().and_then(|s| s.hdc_path.clone()));
    HdcClient::discover(configured.as_deref())
}

fn sign_tool(state: &AppState) -> AppResult<SignTool> {
    let configured = state
        .persisted
        .lock()
        .ok()
        .and_then(|s| s.sign_tool_path.clone());
    SignTool::discover(configured.as_deref())
}

/// OAuth 配置优先级：环境变量 > 应用内设置 > 未配置。
/// client_id 是公共标识而非秘密，但属于具体应用，不能随开源代码分发。
fn oauth_config(state: &AppState) -> AppResult<OAuthConfig> {
    let (stored_id, stored_redirect) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        (
            persisted.oauth_client_id.clone(),
            persisted.oauth_redirect_uri.clone(),
        )
    };
    let client_id = std::env::var("YOUPU_OAUTH_CLIENT_ID")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or(stored_id)
        .unwrap_or_default();
    let redirect_uri = std::env::var("YOUPU_OAUTH_REDIRECT_URI")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or(stored_redirect);
    let client_secret = std::env::var("YOUPU_OAUTH_CLIENT_SECRET")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or(load_oauth_client_secret()?);
    OAuthConfig::new_with_secret(client_id, redirect_uri, client_secret)
}

fn is_configured_client_id(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty() && value != "TODO_REPLACE_WITH_CLIENT_ID"
}

/// 返回给前端的 OAuth 配置视图（不包含任何秘密）。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthConfigView {
    pub client_id: Option<String>,
    pub redirect_uri: String,
    pub configured: bool,
    /// 是否已保存 client_secret（只返回值，不回传密钥）
    pub has_client_secret: bool,
    /// env / settings / unset
    pub source: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceAccountView {
    pub configured: bool,
    pub key_id: Option<String>,
    pub sub_account: Option<String>,
    pub app_id: Option<String>,
    pub auth_mode: String,
}

fn oauth_config_view(state: &AppState) -> AppResult<OAuthConfigView> {
    let (stored_id, stored_redirect) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        (
            persisted.oauth_client_id.clone(),
            persisted.oauth_redirect_uri.clone(),
        )
    };
    let env_id = std::env::var("YOUPU_OAUTH_CLIENT_ID")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| is_configured_client_id(v));
    let env_redirect = std::env::var("YOUPU_OAUTH_REDIRECT_URI")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    let (client_id, source) = if let Some(id) = env_id {
        (Some(id), "env")
    } else if let Some(id) = stored_id.filter(|v| is_configured_client_id(v)) {
        (Some(id), "settings")
    } else {
        (None, "unset")
    };
    let redirect_uri = env_redirect
        .or(stored_redirect.filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_REDIRECT_URI.to_string());

    let has_client_secret = std::env::var("YOUPU_OAUTH_CLIENT_SECRET")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .is_some()
        || load_oauth_client_secret()?.is_some();
    Ok(OAuthConfigView {
        configured: client_id.is_some(),
        client_id,
        redirect_uri,
        has_client_secret,
        source: source.to_string(),
    })
}

#[tauri::command]
pub fn get_oauth_config(state: State<'_, AppState>) -> AppResult<OAuthConfigView> {
    oauth_config_view(state.inner())
}

#[tauri::command]
pub fn save_oauth_config(
    state: State<'_, AppState>,
    client_id: String,
    redirect_uri: Option<String>,
    client_secret: Option<String>,
    clear_client_secret: Option<bool>,
) -> AppResult<OAuthConfigView> {
    let client_id = client_id.trim().to_string();
    let redirect_uri = redirect_uri
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    if !client_id.is_empty() {
        // 复用同一套校验，尽早拒绝非法回调地址
        OAuthConfig::new(&client_id, redirect_uri.clone())?;
    }
    if clear_client_secret.unwrap_or(false) {
        clear_oauth_client_secret()?;
    } else if let Some(secret) = client_secret {
        let secret = secret.trim().to_string();
        if !secret.is_empty() {
            store_oauth_client_secret(&secret)?;
        }
    }
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.oauth_client_id = if client_id.is_empty() {
            None
        } else {
            Some(client_id)
        };
        persisted.oauth_redirect_uri = redirect_uri;
    }
    state.save_persisted()?;
    oauth_config_view(state.inner())
}

fn current_auth_mode(state: &AppState) -> String {
    state
        .persisted
        .lock()
        .ok()
        .and_then(|p| p.auth_mode.clone())
        .filter(|m| m == "oauth" || m == "service_account")
        .unwrap_or_else(|| {
            let configured = state
                .persisted
                .lock()
                .ok()
                .map(|p| p.service_account_configured)
                .unwrap_or(false);
            if configured {
                "service_account".into()
            } else {
                "oauth".into()
            }
        })
}

pub fn service_account_view(state: &AppState) -> AppResult<ServiceAccountView> {
    let (configured, key_id, sub_account, app_id) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        (
            persisted.service_account_configured,
            persisted.service_account_key_id.clone(),
            persisted.service_account_sub_account.clone(),
            persisted.agc_app_id.clone(),
        )
    };
    Ok(ServiceAccountView {
        configured,
        key_id,
        sub_account,
        app_id,
        auth_mode: current_auth_mode(state),
    })
}

#[tauri::command]
pub fn get_service_account(state: State<'_, AppState>) -> AppResult<ServiceAccountView> {
    service_account_view(state.inner())
}

#[tauri::command]
pub fn import_service_account(
    state: State<'_, AppState>,
    json_path: Option<String>,
    json_text: Option<String>,
    app_id: String,
) -> AppResult<ServiceAccountView> {
    let json = if let Some(path) = json_path
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
    {
        let meta = std::fs::metadata(&path)
            .map_err(|_| AppError::Other(format!("读不到服务账号凭据文件：{path}")))?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > 1024 * 1024 {
            return Err(AppError::Other("服务账号凭据文件无效或过大。".into()));
        }
        std::fs::read_to_string(&path)?
    } else {
        json_text.unwrap_or_default()
    };
    let cred = service_account::parse_credential(&json).map_err(AppError::Other)?;
    let app_id = app_id.trim().to_string();
    if app_id.is_empty() {
        return Err(AppError::Other(
            "请填写 AGC 应用 ID（appId），申请调试 Profile 时需要。".into(),
        ));
    }
    // 试签一次 JWT，尽早发现私钥格式问题，但不保存 JWT。
    service_account::build_service_account_jwt(&json, now_unix()).map_err(AppError::Other)?;
    store_service_account_json(&json)?;
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.service_account_configured = true;
        persisted.service_account_key_id = Some(cred.key_id);
        persisted.service_account_sub_account = Some(cred.sub_account);
        persisted.agc_app_id = Some(app_id);
        persisted.auth_mode = Some("service_account".into());
    }
    state.save_persisted()?;
    service_account_view(state.inner())
}

#[tauri::command]
pub fn clear_service_account(state: State<'_, AppState>) -> AppResult<ServiceAccountView> {
    clear_service_account_json()?;
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.service_account_configured = false;
        persisted.service_account_key_id = None;
        persisted.service_account_sub_account = None;
        if persisted.auth_mode.as_deref() == Some("service_account") {
            persisted.auth_mode = Some("oauth".into());
        }
    }
    state.save_persisted()?;
    service_account_view(state.inner())
}

#[tauri::command]
pub fn set_auth_mode(state: State<'_, AppState>, mode: String) -> AppResult<ServiceAccountView> {
    let mode = mode.trim().to_string();
    if mode != "oauth" && mode != "service_account" {
        return Err(AppError::Other("未知的认证方式。".into()));
    }
    if mode == "service_account" {
        let configured = state
            .persisted
            .lock()
            .map(|p| p.service_account_configured)
            .unwrap_or(false);
        if !configured || load_service_account_json()?.is_none() {
            return Err(AppError::Other(
                "请先导入 AGC Service Account 凭据，再切换到服务账号认证。".into(),
            ));
        }
    }
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.auth_mode = Some(mode);
    }
    state.save_persisted()?;
    service_account_view(state.inner())
}

/// 确保 OAuth access_token 有效；过期或临近过期时用 refresh_token 自动续期。
async fn ensure_oauth_token(state: &AppState, force: bool) -> AppResult<crate::agc::OAuthToken> {
    let raw = load_raw_token()?.ok_or(AppError::NotLoggedIn)?;
    if !force && raw.expires_at > now_unix() + 120 {
        return Ok(raw);
    }
    let refresh = raw
        .refresh_token
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or(AppError::NotLoggedIn)?;
    let client = AgcClient::new(oauth_config(state)?)?;
    let token = client.refresh_token(&refresh).await?;
    store_token(&token)?;
    Ok(token)
}

async fn oauth_token_for_use(state: &AppState, force_refresh: bool) -> AppResult<String> {
    let token = ensure_oauth_token(state, force_refresh).await?;
    Ok(token.access_token)
}

/// 构造官方 Connect API 客户端（按当前认证方式选择 Service Account JWT 或 OAuth token）。
async fn connect_client_for(state: &AppState) -> AppResult<ConnectClient> {
    let app_id = state
        .persisted
        .lock()
        .ok()
        .and_then(|p| p.agc_app_id.clone());
    let http = build_http_client()?;
    if current_auth_mode(state) == "service_account" {
        let json = load_service_account_json()?
            .ok_or_else(|| AppError::Other("尚未导入 AGC Service Account 凭据。".into()))?;
        let jwt = service_account::build_service_account_jwt(&json, now_unix()).map_err(AppError::Other)?;
        Ok(ConnectClient::new(http, ConnectAuth::ServiceAccount { jwt }, app_id))
    } else {
        let access_token = oauth_token_for_use(state, false).await?;
        let config = oauth_config(state)?;
        Ok(ConnectClient::new(
            http,
            ConnectAuth::OAuth {
                access_token,
                client_id: config.client_id,
            },
            app_id,
        ))
    }
}

/// 在系统浏览器打开华为开发者联盟控制台（仅允许华为官方 HTTPS 域名）。
#[tauri::command]
pub fn open_huawei_console(app: AppHandle, url: Option<String>) -> AppResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let target = url
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "https://developer.huawei.com/consumer/cn/console".to_string());
    let parsed = url::Url::parse(target.trim())
        .map_err(|e| AppError::Other(format!("无效的链接：{e}")))?;
    if parsed.scheme() != "https" || parsed.host_str() != Some("developer.huawei.com") {
        return Err(AppError::Other("仅支持打开华为开发者联盟官方 HTTPS 页面".into()));
    }
    app.opener()
        .open_url(parsed.as_str(), None::<&str>)
        .map_err(|e| AppError::Other(format!("无法在系统浏览器中打开页面：{e}")))?;
    Ok(())
}

fn validate_project_link(input: &str) -> Result<url::Url, String> {
    let parsed = url::Url::parse(input.trim()).map_err(|e| format!("无效的链接：{e}"))?;
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("github.com")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("仅支持打开项目官方 GitHub HTTPS 页面".into());
    }
    match parsed.path() {
        "/LanceC417/youpu-helper" | "/sponsors/LanceC417" => Ok(parsed),
        _ => Err("仅支持打开项目仓库或捐赠页面".into()),
    }
}

/// 在系统浏览器打开项目 GitHub 仓库或捐赠页面。
#[tauri::command]
pub fn open_project_link(app: AppHandle, url: String) -> AppResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let parsed = validate_project_link(&url).map_err(AppError::Other)?;
    app.opener()
        .open_url(parsed.as_str(), None::<&str>)
        .map_err(|e| AppError::Other(format!("无法在系统浏览器中打开页面：{e}")))?;
    Ok(())
}

/// 第 1 步：发现已连接设备。
#[tauri::command]
pub async fn discover_devices(
    state: State<'_, AppState>,
    hdc_path: Option<String>,
) -> AppResult<Vec<DeviceInfo>> {
    let hdc = hdc_client(&state, hdc_path)?;
    hdc.list_devices().await
}

fn hdc_config_view(state: &AppState) -> AppResult<HdcConfigView> {
    let configured_path = state
        .persisted
        .lock()
        .ok()
        .and_then(|s| s.hdc_path.clone());
    match hdc_client(state, None) {
        Ok(hdc) => Ok(HdcConfigView {
            configured_path,
            effective_path: Some(hdc.path().to_string_lossy().to_string()),
            available: true,
            error: None,
        }),
        Err(err) => Ok(HdcConfigView {
            configured_path,
            effective_path: None,
            available: false,
            error: Some(err.to_string()),
        }),
    }
}

#[tauri::command]
pub fn get_hdc_config(state: State<'_, AppState>) -> AppResult<HdcConfigView> {
    hdc_config_view(state.inner())
}

/// 保存手动指定的 hdc 路径；传空字符串或 None 表示恢复自动探测。
#[tauri::command]
pub fn save_hdc_path(state: State<'_, AppState>, path: Option<String>) -> AppResult<HdcConfigView> {
    let cleaned = path
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    if let Some(ref candidate) = cleaned {
        let p = Path::new(candidate);
        if !p.is_file() {
            return Err(AppError::Other(format!(
                "指定的 hdc 路径不存在：{candidate}，请检查后重试。"
            )));
        }
    }
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.hdc_path = cleaned;
    }
    state.save_persisted()?;
    hdc_config_view(state.inner())
}

/// 导入 DevEco / hap-sign-tool 生成的本地签名材料，作为登录/AGC 不可用时的降级路径。
#[tauri::command]
pub fn import_signing_materials(
    state: State<'_, AppState>,
    keystore_path: String,
    cert_path: String,
    profile_path: String,
    key_alias: String,
    key_password: String,
) -> AppResult<SigningMaterial> {
    let alias = key_alias.trim().to_string();
    if alias.is_empty() {
        return Err(AppError::Other("请填写密钥库中的 keyAlias。".into()));
    }
    if key_password.is_empty() {
        return Err(AppError::Other("请填写密钥库口令。".into()));
    }
    let paths = SigningPaths::imported_in_dir(state.signing_dir());
    paths.ensure_dir()?;
    copy_material(Path::new(&keystore_path), &paths.keystore, "密钥库（.p12）")?;
    copy_material(Path::new(&cert_path), &paths.cert, "证书（.cer）")?;
    copy_material(Path::new(&profile_path), &paths.profile, "Profile（.p7b）")?;

    let profile_bytes = std::fs::read(&paths.profile)?;
    let cert_bytes = std::fs::read(&paths.cert)?;
    if !(String::from_utf8_lossy(&cert_bytes).contains("BEGIN CERTIFICATE")
        || cert_bytes.first() == Some(&0x30))
    {
        return Err(AppError::Other(
            "证书文件内容无效，请选择 DevEco 导出的 .cer 文件。".into(),
        ));
    }
    if profile_bytes.is_empty() {
        return Err(AppError::Other("Profile 文件为空。".into()));
    }
    let expires_at = profile_expiry(&profile_bytes);
    store_imported_password(&key_password)?;
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.signing_source = Some("imported".into());
        persisted.imported_key_alias = Some(alias);
        persisted.profile_expires_at = expires_at;
        persisted.verified = false;
    }
    state.save_persisted()?;
    Ok(SigningMaterial {
        cert_path: paths.cert.to_string_lossy().to_string(),
        profile_path: paths.profile.to_string_lossy().to_string(),
        profile_expires_at: expires_at.unwrap_or(0),
        verified: false,
        source: "imported".into(),
    })
}

fn copy_material(src: &Path, dst: &Path, label: &str) -> AppResult<()> {
    if !src.is_file() {
        return Err(AppError::Other(format!("找不到{label}文件：{}", src.display())));
    }
    let meta = std::fs::metadata(src)?;
    if meta.len() == 0 {
        return Err(AppError::Other(format!("{label}文件为空。")));
    }
    if meta.len() > 32 * 1024 * 1024 {
        return Err(AppError::Other(format!("{label}文件过大。")));
    }
    let same = std::fs::canonicalize(src).ok() == std::fs::canonicalize(dst).ok();
    if !same {
        std::fs::copy(src, dst)?;
    }
    Ok(())
}

/// 第 1 步（无线）：连接无线调试设备。
#[tauri::command]
pub async fn connect_wireless(
    state: State<'_, AppState>,
    address: String,
) -> AppResult<DeviceInfo> {
    let hdc = hdc_client(&state, None)?;
    hdc.connect_wireless(&address).await
}

/// 本机 OAuth 回跳服务是否正在运行，防止重复点击打开多个监听。
static OAUTH_CALLBACK_ACTIVE: AtomicBool = AtomicBool::new(false);

struct CallbackGuard;

impl Drop for CallbackGuard {
    fn drop(&mut self) {
        OAUTH_CALLBACK_ACTIVE.store(false, Ordering::SeqCst);
    }
}

/// 启动登录的结果。auto_callback 为 true 表示浏览器会回跳到本机，
/// 登录结果通过 `oauth-login-result` 事件推送给前端。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OAuthStartResult {
    pub auto_callback: bool,
}

#[derive(Debug, Clone, Serialize)]
struct OAuthLoginEvent {
    ok: bool,
    error: Option<String>,
}

struct LoopbackCallback {
    port: u16,
    path: String,
}

/// 只有 http://127.0.0.1:port/path 或 http://localhost:port/path 才能由本机监听。
fn parse_loopback_callback(redirect_uri: &str) -> Option<LoopbackCallback> {
    let parsed = url::Url::parse(redirect_uri).ok()?;
    if parsed.scheme() != "http" || parsed.query().is_some() || parsed.fragment().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    if host != "127.0.0.1" && host != "localhost" {
        return None;
    }
    let port = parsed.port()?;
    if port == 0 {
        return None;
    }
    let path = if parsed.path().is_empty() {
        "/".to_string()
    } else {
        parsed.path().to_string()
    };
    Some(LoopbackCallback { port, path })
}

fn generate_oauth_state() -> String {
    use rand::distributions::Alphanumeric;
    use rand::Rng;
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

fn write_http_response(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

fn callback_page(title: &str, message: &str) -> String {
    format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{title}</title><style>\
         body{{margin:0;min-height:100vh;display:grid;place-items:center;\
         font-family:-apple-system,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;\
         background:#F4F7F4;color:#1C2A22}}\
         main{{max-width:420px;padding:32px;text-align:center}}\
         h1{{font-size:20px}}p{{color:#66736C;line-height:1.6}}\
         </style></head><body><main><h1>{title}</h1><p>{message}</p></main></body></html>"
    )
}

fn emit_oauth_result(app: &AppHandle, ok: bool, error: Option<String>) {
    let _ = app.emit(
        "oauth-login-result",
        OAuthLoginEvent {
            ok,
            error,
        },
    );
}

/// 等待本机回跳，拿到 code 后自动换 token 并通知前端。
fn finish_loopback_oauth(
    listener: TcpListener,
    app: AppHandle,
    config: OAuthConfig,
    expected_state: String,
    expected_path: String,
) {
    let _guard = CallbackGuard;
    let deadline = Instant::now() + Duration::from_secs(300);

    let outcome: Result<String, String> = loop {
        if Instant::now() >= deadline {
            break Err("等待浏览器授权超时，请重新点击登录。".into());
        }
        let (mut stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            Err(e) => break Err(format!("接收登录回调失败：{e}")),
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]);
        let first_line = request.lines().next().unwrap_or("");
        let target = first_line.split_whitespace().nth(1).unwrap_or("");
        let parsed = url::Url::parse(&format!("http://127.0.0.1{target}")).ok();

        if parsed.as_ref().map(|u| u.path()) != Some(expected_path.as_str()) {
            write_http_response(&mut stream, "404 Not Found", "Not Found");
            continue;
        }

        let mut code = None;
        let mut error = None;
        let mut state = None;
        if let Some(url) = parsed {
            for (key, value) in url.query_pairs() {
                match key.as_ref() {
                    "code" => code = Some(value.into_owned()),
                    "error" => error = Some(value.into_owned()),
                    "state" => state = Some(value.into_owned()),
                    _ => {}
                }
            }
        }

        if state.as_deref() != Some(expected_state.as_str()) {
            write_http_response(
                &mut stream,
                "400 Bad Request",
                &callback_page("登录未完成", "回调状态校验失败，请关闭此页面并重新登录。"),
            );
            break Err("登录回调状态校验失败，请重新登录。".into());
        }
        if let Some(err) = error {
            write_http_response(
                &mut stream,
                "200 OK",
                &callback_page("登录未完成", "华为账号授权未通过，请关闭此页面回到有谱助手查看原因。"),
            );
            break Err(format!("华为登录返回错误：{err}"));
        }
        match code.filter(|c| !c.trim().is_empty()) {
            Some(c) => {
                write_http_response(
                    &mut stream,
                    "200 OK",
                    &callback_page("登录授权完成", "可以关闭此页面并返回有谱助手。"),
                );
                break Ok(c);
            }
            None => {
                write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    &callback_page("登录未完成", "回调地址中没有授权 code，请重新登录。"),
                );
                break Err("登录回调缺少授权 code，请重新登录。".into());
            }
        }
    };

    drop(listener);

    let result = match outcome {
        Ok(code) => {
            tauri::async_runtime::block_on(async move {
                let client = AgcClient::new(config)?;
                let token = client.exchange_code(&code).await?;
                store_token(&token)
            })
        }
        Err(message) => Err(AppError::OauthFailed(message)),
    };

    match result {
        Ok(()) => emit_oauth_result(&app, true, None),
        Err(e) => emit_oauth_result(&app, false, Some(e.to_string())),
    }
}

/// 第 2 步：在系统浏览器打开华为 OAuth 授权页。
/// 回调地址是本机回环地址时自动起 HTTP 回调服务并完成登录；
/// 否则退回手动粘贴 code 的流程。
#[tauri::command]
pub fn open_oauth_page(app: AppHandle, state: State<'_, AppState>) -> AppResult<OAuthStartResult> {
    use tauri_plugin_opener::OpenerExt;
    let config = oauth_config(state.inner())?;
    let client = AgcClient::new(config.clone())?;

    let Some(callback) = parse_loopback_callback(&config.redirect_uri) else {
        let url = client.authorize_url();
        app.opener()
            .open_url(url, None::<&str>)
            .map_err(|e| AppError::Other(format!("无法在系统浏览器中打开登录页：{e}")))?;
        return Ok(OAuthStartResult {
            auto_callback: false,
        });
    };

    if OAUTH_CALLBACK_ACTIVE.swap(true, Ordering::SeqCst) {
        return Err(AppError::Other(
            "已在等待浏览器授权，请完成登录或关闭上一次登录页面后再试。".into(),
        ));
    }

    let listener = match TcpListener::bind(("127.0.0.1", callback.port)) {
        Ok(listener) => listener,
        Err(e) => {
            OAUTH_CALLBACK_ACTIVE.store(false, Ordering::SeqCst);
            return Err(AppError::Other(format!(
                "无法监听本机回调端口 {}：{e}。请检查端口是否被占用，或在设置中更换回调地址。",
                callback.port
            )));
        }
    };
    if let Err(e) = listener.set_nonblocking(true) {
        OAUTH_CALLBACK_ACTIVE.store(false, Ordering::SeqCst);
        return Err(AppError::Other(format!("初始化登录回调服务失败：{e}")));
    }

    let oauth_state = generate_oauth_state();
    let url = client.authorize_url_with_state(Some(&oauth_state));
    if let Err(e) = app.opener().open_url(url, None::<&str>) {
        OAUTH_CALLBACK_ACTIVE.store(false, Ordering::SeqCst);
        return Err(AppError::Other(format!(
            "无法在系统浏览器中打开登录页：{e}"
        )));
    }

    std::thread::spawn(move || {
        finish_loopback_oauth(
            listener,
            app,
            config,
            oauth_state,
            callback.path,
        );
    });

    Ok(OAuthStartResult {
        auto_callback: true,
    })
}

/// 第 2 步：用授权 code 换 token 并存入系统钥匙串。
#[tauri::command]
pub async fn exchange_oauth_code(state: State<'_, AppState>, code: String) -> AppResult<()> {
    let client = AgcClient::new(oauth_config(state.inner())?)?;
    let token = client.exchange_code(&code).await?;
    store_token(&token)?;
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.auth_mode = Some("oauth".into());
    }
    state.save_persisted()
}

#[tauri::command]
pub fn logout_oauth(state: State<'_, AppState>) -> AppResult<()> {
    clear_token()?;
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        if persisted.signing_source.as_deref() != Some("imported") {
            persisted.signing_source = None;
        }
    }
    state.save_persisted()
}

/// 是否已有可用认证（Service Account 凭据，或可用的 OAuth 登录/续期令牌）。
#[tauri::command]
pub async fn has_session(state: State<'_, AppState>) -> AppResult<bool> {
    if current_auth_mode(state.inner()) == "service_account" {
        let configured = state
            .persisted
            .lock()
            .map(|p| p.service_account_configured)
            .unwrap_or(false);
        return Ok(configured && load_service_account_json()?.is_some());
    }
    if load_token()?.is_some() {
        return Ok(true);
    }
    let has_refresh = load_raw_token()?
        .and_then(|t| t.refresh_token)
        .is_some();
    if !has_refresh {
        return Ok(false);
    }
    match ensure_oauth_token(state.inner(), true).await {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

async fn prepare_signing_inner(
    state: &AppState,
    device: &DeviceInfo,
) -> AppResult<SigningMaterial> {
    let client = connect_client_for(state).await?;
    let tool = sign_tool(state)?;
    let paths = SigningPaths::in_dir(state.signing_dir());
    paths.ensure_dir()?;

    // 1) 注册调试设备并查询 AGC 设备 ID
    client
        .register_device(&device.udid, &device.model)
        .await?;
    let device_id = client.find_device_id(&device.udid).await?;

    // 2) 本地密钥对 + CSR
    let csr = tool
        .ensure_keypair_and_csr(&paths, KEY_ALIAS, KEY_PASSWORD)
        .await?;

    // 3) 申请调试证书并落盘
    let cert = client.request_debug_cert(&csr).await?;
    std::fs::write(&paths.cert, &cert.cert_content)?;

    // 4) 申请调试 Profile 并落盘（官方 Provisioning API 需要 appId）
    let app_id = state
        .persisted
        .lock()
        .ok()
        .and_then(|p| p.agc_app_id.clone())
        .unwrap_or_default();
    let profile = client
        .request_debug_profile(&cert.cert_id, &app_id, &device_id)
        .await?;
    std::fs::write(&paths.profile, &profile.profile_content)?;

    // 5) 记录到期时间供续期提醒
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.profile_expires_at = Some(profile.expires_at);
        persisted.verified = profile.verified;
        persisted.signing_source = Some("oauth".into());
        persisted.imported_key_alias = None;
    }
    let _ = clear_imported_password();
    state.save_persisted()?;

    Ok(SigningMaterial {
        cert_path: paths.cert.to_string_lossy().to_string(),
        profile_path: paths.profile.to_string_lossy().to_string(),
        profile_expires_at: profile.expires_at,
        verified: profile.verified,
        source: "oauth".into(),
    })
}

/// 第 2 步：注册设备 → 本地生成 CSR → 申请调试证书 → 申请 Profile。
/// 证书与 Profile 落盘到应用数据目录 signing/ 下。
#[tauri::command]
pub async fn prepare_signing(
    state: State<'_, AppState>,
    device: DeviceInfo,
) -> AppResult<SigningMaterial> {
    let mut result = prepare_signing_inner(state.inner(), &device).await;
    if matches!(result, Err(AppError::NotLoggedIn))
        && current_auth_mode(state.inner()) == "oauth"
    {
        // access_token 提前失效时，用 refresh_token 强制续期后重试一次
        match ensure_oauth_token(state.inner(), true).await {
            Ok(_) => result = prepare_signing_inner(state.inner(), &device).await,
            Err(err) => result = Err(err),
        }
    }
    result
}

/// 第 3 步：解析 HAP 包信息。
#[tauri::command]
pub fn parse_hap(path: String) -> AppResult<HapInfo> {
    parse_hap_file(&path)
}

/// 第 4 步：签名并安装，进度通过 install-progress 事件推送。
#[tauri::command]
pub async fn sign_and_install(
    app: AppHandle,
    state: State<'_, AppState>,
    device: DeviceInfo,
    hap_path: String,
) -> AppResult<InstallResult> {
    // 先校验包与登录态，避免签到一半才发现问题
    let hap = parse_hap_file(&hap_path)?;
    let (source, imported_alias) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        (
            persisted.signing_source.clone().unwrap_or_else(|| "oauth".into()),
            persisted.imported_key_alias.clone(),
        )
    };
    let imported = source == "imported";
    if !imported {
        let ready = if current_auth_mode(state.inner()) == "service_account" {
            state
                .persisted
                .lock()
                .map(|p| p.service_account_configured)
                .unwrap_or(false)
                && load_service_account_json()?.is_some()
        } else if load_token()?.is_some() {
            true
        } else {
            load_raw_token()?
                .and_then(|t| t.refresh_token)
                .map(|r| !r.trim().is_empty())
                .unwrap_or(false)
        };
        if !ready {
            return Err(AppError::NotLoggedIn);
        }
    }
    let (paths, alias, key_password) = if imported {
        let alias = imported_alias
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| AppError::Other("尚未配置导入的密钥别名，请在设置中重新导入签名材料。".into()))?;
        let password = load_imported_password()?
            .ok_or_else(|| AppError::Other("未找到导入的密钥库口令，请在设置中重新导入签名材料。".into()))?;
        (SigningPaths::imported_in_dir(state.signing_dir()), alias, password)
    } else {
        (
            SigningPaths::in_dir(state.signing_dir()),
            KEY_ALIAS.to_string(),
            KEY_PASSWORD.to_string(),
        )
    };
    let tool = sign_tool(&state)?;
    let out_path = signed_output_path(&hap_path);

    emit_progress(&app, "sign", 20, "正在签名…");
    tool.sign_hap(&paths, &alias, &key_password, &hap_path, &out_path)
        .await?;

    emit_progress(&app, "install", 60, "正在安装到设备…");
    let hdc = hdc_client(&state, None)?;
    hdc.install(&device.target, &out_path.to_string_lossy())
        .await?;

    emit_progress(&app, "done", 100, "安装完成");
    Ok(InstallResult {
        signed_hap_path: out_path.to_string_lossy().to_string(),
        message: format!(
            "{} {} 已安装到 {}。",
            hap.bundle_name, hap.version_name, device.model
        ),
    })
}

/// 续期状态：Profile 到期时间与是否需要续期。
#[tauri::command]
pub fn check_renewal(state: State<'_, AppState>) -> AppResult<RenewalStatus> {
    let (expires_at, verified, source) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        (
            persisted.profile_expires_at,
            persisted.verified,
            persisted
                .signing_source
                .clone()
                .unwrap_or_else(|| "oauth".into()),
        )
    };
    let (days_left, needs_renewal) = renewal_status(expires_at, verified, now_unix());
    Ok(RenewalStatus {
        profile_expires_at: expires_at,
        days_left,
        needs_renewal,
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_callback_accepts_local_http() {
        let cb = parse_loopback_callback("http://127.0.0.1:17840/callback").unwrap();
        assert_eq!(cb.port, 17840);
        assert_eq!(cb.path, "/callback");

        let cb = parse_loopback_callback("http://localhost:8080/oauth/done").unwrap();
        assert_eq!(cb.port, 8080);
        assert_eq!(cb.path, "/oauth/done");
    }

    #[test]
    fn project_links_accept_repository_and_sponsors_only() {
        assert!(validate_project_link("https://github.com/LanceC417/youpu-helper").is_ok());
        assert!(validate_project_link("https://github.com/sponsors/LanceC417").is_ok());
        assert!(validate_project_link("https://github.com/LanceC417/youpu-helper?x=1").is_err());
        assert!(validate_project_link("http://github.com/LanceC417/youpu-helper").is_err());
        assert!(validate_project_link("https://example.com/LanceC417/youpu-helper").is_err());
        assert!(validate_project_link("https://github.com/other/repo").is_err());
    }

    #[test]
    fn loopback_callback_rejects_remote_or_https() {
        assert!(parse_loopback_callback("https://127.0.0.1:17840/callback").is_none());
        assert!(parse_loopback_callback("http://192.168.1.10:17840/callback").is_none());
        assert!(parse_loopback_callback("http://example.com/callback").is_none());
        assert!(parse_loopback_callback("http://127.0.0.1/callback").is_none());
        assert!(parse_loopback_callback("http://127.0.0.1:17840/callback?x=1").is_none());
    }
}
