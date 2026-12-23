//! Tauri commands：前端四步向导与后端模块之间的唯一入口。

use crate::agc::{
    build_http_client, now_unix, AgcClient, ConnectAuth, ConnectClient, OAuthConfig,
    DEFAULT_REDIRECT_URI,
};
use crate::error::{AppError, AppResult};
use crate::hap::{parse_hap as parse_hap_file, HapInfo};
use crate::hdc::{DeviceInfo, HdcClient};
use crate::service_account;
use crate::sign::{fresh_signed_output_path, SignTool, SigningPaths};
use crate::state::{
    clear_oauth_client_secret, clear_service_account_json, clear_token, load_imported_password,
    load_oauth_client_secret, load_raw_token, load_service_account_json, load_token,
    new_random_password, renewal_status, store_oauth_client_secret, store_service_account_json,
    store_token, AppState,
};
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter, Manager, State};

/// 自动生成密钥库的固定别名。新在线版本使用独立随机口令并存入系统钥匙串，
/// 不明文落盘、不记日志；macOS 走 Keychain，Windows 走凭据管理器。
/// 历史 debug.p12 的固定口令已停止使用：不猜测历史材料归属，不用固定口令新建密钥库。
const KEY_ALIAS: &str = "yopu-helper-debug";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningMaterial {
    pub cert_path: String,
    pub profile_path: String,
    pub profile_expires_at: i64,
    pub verified: bool,
    /// "oauth" | "imported"
    pub source: String,
    /// 导入证书是否自签（签发者与主体相同）。在线申请的证书为 false。
    /// 仅信息性：自签/非自签均可导入，前端可据此提示用户确认来源。
    pub self_signed: bool,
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

/// 磁盘上当前保留、可尝试切回的离线导入版本摘要。
/// 仅用于展示与让用户选择；是否真正可用必须由 switch_to_imported_source 重新校验。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SavedImportedVersion {
    /// 版本化存储的版本号；历史 signing/imported.* 材料为 null。
    pub version: Option<String>,
    pub alias: Option<String>,
    pub profile_expires_at: Option<i64>,
    pub legacy: bool,
}

/// 切回离线版本成功后的完整视图：UI、对账展示与后端来源已指向同一份材料。
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportedSourceView {
    pub material: SigningMaterial,
    pub renewal: RenewalStatus,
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
    pub original_path: String,
    pub account_binding: String,
    pub expires_at: i64,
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
    HdcClient::discover(configured.as_deref(), state.signing_dir().join("hdc"))
}

fn sign_tool(state: &AppState) -> AppResult<SignTool> {
    let configured = state
        .persisted
        .lock()
        .ok()
        .and_then(|s| s.sign_tool_path.clone());
    if configured.is_none() {
        return Ok(SignTool::embedded());
    }
    SignTool::discover(configured.as_deref())
}

// The experimental DevEco browser channel is the default for both desktop targets.
// Keep explicit deployment and existing user configuration ahead of this fallback.
const BUILTIN_IDE_CLIENT: &str = "deveco.1007";

fn login_client(platform: Option<String>, saved: Option<String>) -> (String, &'static str) {
    for (value, source) in [(platform, "env"), (saved, "settings")] {
        if let Some(id) = value.filter(|v| is_configured_client_id(v)) {
            return (id.trim().to_owned(), source);
        }
    }
    (BUILTIN_IDE_CLIENT.to_owned(), "builtin")
}

fn platform_client_id() -> AppResult<Option<String>> {
    let oauth = std::env::var("YOPU_OAUTH_CLIENT_ID").ok()
        .or_else(|| option_env!("YOPU_OAUTH_CLIENT_ID").map(str::to_owned))
        .filter(|v| !v.trim().is_empty());
    let ide = std::env::var("YOPU_DEVECO_APP_ID").ok()
        .or_else(|| option_env!("YOPU_DEVECO_APP_ID").map(str::to_owned))
        .filter(|v| !v.trim().is_empty());
    match (oauth, ide) {
        (Some(_), Some(_)) => Err(AppError::Other("请仅配置一个华为登录通道。".into())),
        (None, Some(id)) => Ok(Some(OAuthConfig::new(format!("deveco.{}", id.trim()), None)?.client_id)),
        (value, None) => Ok(value),
    }
}

/// 环境变量 > 应用内设置 > 内置开发工具登录。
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
    let (client_id, _) = login_client(platform_client_id()?, stored_id);
    if client_id.starts_with("deveco.") {
        return OAuthConfig::new(client_id, None);
    }
    let redirect_uri = std::env::var("YOPU_OAUTH_REDIRECT_URI")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or(stored_redirect);
    let client_secret = std::env::var("YOPU_OAUTH_CLIENT_SECRET")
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
    /// env / settings / builtin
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
    let (client_id, source) = login_client(platform_client_id()?, stored_id);
    let ide = client_id.starts_with("deveco.");
    if ide {
        let config = OAuthConfig::new(client_id, None)?;
        return Ok(OAuthConfigView {
            client_id: Some(config.client_id),
            redirect_uri: config.redirect_uri,
            configured: true,
            has_client_secret: false,
            source: source.to_owned(),
        });
    }
    let env_redirect = std::env::var("YOPU_OAUTH_REDIRECT_URI")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    let redirect_uri = env_redirect
        .or(stored_redirect.filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_REDIRECT_URI.to_string());

    let has_client_secret = std::env::var("YOPU_OAUTH_CLIENT_SECRET")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .is_some()
        || load_oauth_client_secret()?.is_some();
    Ok(OAuthConfigView {
        configured: true,
        client_id: Some(client_id),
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
    let _operation = begin_operation(
        state.inner(),
        "签名申请、签名、安装或材料变更正在进行，请完成后再修改 OAuth 配置。",
    )?;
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
    let client_id_changed = state
        .persisted
        .lock()
        .ok()
        .and_then(|p| p.oauth_client_id.clone())
        != if client_id.is_empty() {
            None
        } else {
            Some(client_id.clone())
        };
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
    if client_id_changed {
        // P1-02：OAuth 主体变化后旧在线材料归属失效，引导重新申请。
        reset_online_material_identity(state.inner());
    }
    oauth_config_view(state.inner())
}

/// 会话/凭证/来源相关写操作与在线申请、签名安装共享同一互斥锁。
/// 只 try_lock：任务进行中立即提示稍后，不排队、不产生重复的远程副作用。
fn begin_operation<'a>(
    state: &'a AppState,
    message: &str,
) -> AppResult<tokio::sync::MutexGuard<'a, ()>> {
    state
        .operations
        .try_lock()
        .map_err(|_| AppError::Other(message.to_string()))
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
    let _operation = begin_operation(
        state.inner(),
        "签名申请、签名、安装或材料变更正在进行，请完成后再更换 Service Account。",
    )?;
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
    // P1-02：服务账号更换后旧在线材料归属失效，引导重新申请。
    reset_online_material_identity(state.inner());
    service_account_view(state.inner())
}

#[tauri::command]
pub fn clear_service_account(state: State<'_, AppState>) -> AppResult<ServiceAccountView> {
    let _operation = begin_operation(
        state.inner(),
        "签名申请、签名、安装或材料变更正在进行，请完成后再清除 Service Account。",
    )?;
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
        // P1-02：凭据清除后旧在线材料归属失效。
        persisted.prepared_auth = None;
        persisted.prepared_app_id = None;
        persisted.prepared_device_udid = None;
    }
    state.save_persisted()?;
    service_account_view(state.inner())
}

#[tauri::command]
pub fn set_auth_mode(state: State<'_, AppState>, mode: String) -> AppResult<ServiceAccountView> {
    let _operation = begin_operation(
        state.inner(),
        "签名申请、签名、安装或材料变更正在进行，请完成后再切换认证方式。",
    )?;
    let mode = mode.trim().to_string();
    let prev_mode = current_auth_mode(state.inner());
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
        persisted.auth_mode = Some(mode.clone());
    }
    if prev_mode != mode {
        // P1-02：认证方式切换后旧在线材料归属失效，引导重新申请。
        reset_online_material_identity(state.inner());
    }
    state.save_persisted()?;
    service_account_view(state.inner())
}

/// 确保 OAuth access_token 有效；过期或临近过期时用 refresh_token 自动续期。
async fn ensure_oauth_token(state: &AppState, force: bool) -> AppResult<crate::agc::OAuthToken> {
    let mut raw = load_raw_token()?.ok_or(AppError::NotLoggedIn)?;
    if !yopu_hdc_bridge::deveco::session_matches(&oauth_config(state)?.client_id, raw.refresh_token.as_deref().unwrap_or("")) {
        return Err(AppError::NotLoggedIn);
    }
    if !force && raw.expires_at > now_unix() && (raw.expires_at > now_unix() + 120 || raw.refresh_token.as_deref().unwrap_or("").is_empty()) {
        // 旧版 token 无本地会话标识：首次升级保存，不更改 token；保存失败则不返回伪稳定身份。
        if raw
            .session_id
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            raw.session_id = Some(crate::agc::new_oauth_session_id());
            store_token(&raw)?;
        }
        return Ok(raw);
    }
    let refresh = raw
        .refresh_token
        .clone()
        .filter(|v| !v.trim().is_empty())
        .ok_or(AppError::NotLoggedIn)?;
    let client = AgcClient::new(oauth_config(state)?)?;
    let mut token = client.refresh_token(&refresh).await?;
    // access/refresh token 都可能在续期时轮换；同一登录会话沿用原会话标识。
    let prior_session = raw
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if let Some(session) = prior_session {
        token.session_id = Some(session);
    } else if token
        .session_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty()
    {
        token.session_id = Some(crate::agc::new_oauth_session_id());
    }
    store_token(&token)?;
    Ok(token)
}

/// 构造官方 Connect API 客户端（按当前认证方式选择 Service Account JWT 或 OAuth token）。
async fn connect_client_for(state: &AppState) -> AppResult<ConnectClient> {
    let http = build_http_client()?;
    if current_auth_mode(state) == "service_account" {
        let json = load_service_account_json()?
            .ok_or_else(|| AppError::Other("尚未导入 AGC Service Account 凭据。".into()))?;
        let jwt = service_account::build_service_account_jwt(&json, now_unix())
            .map_err(AppError::Other)?;
        Ok(ConnectClient::new(
            http,
            ConnectAuth::ServiceAccount { jwt },
        ))
    } else {
        let token = ensure_oauth_token(state, false).await?;
        let id = oauth_config(state)?.client_id;
        let client = ConnectClient::new(http, ConnectAuth::OAuth {
            access_token: token.access_token, team_id: None,
        });
        if id.starts_with("deveco.") {
            return Ok(client.with_ide(id, token.refresh_token.ok_or(AppError::NotLoggedIn)?));
        }
        Ok(client)
    }
}

/// 在系统浏览器打开华为开发者联盟控制台（仅允许华为官方 HTTPS 域名）。
#[tauri::command]
pub fn open_huawei_console(app: AppHandle, url: Option<String>) -> AppResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let target = url
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "https://developer.huawei.com/consumer/cn/console".to_string());
    let parsed =
        url::Url::parse(target.trim()).map_err(|e| AppError::Other(format!("无效的链接：{e}")))?;
    if parsed.scheme() != "https" || parsed.host_str() != Some("developer.huawei.com") {
        return Err(AppError::Other(
            "仅支持打开华为开发者联盟官方 HTTPS 页面".into(),
        ));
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
        "/LanceC417/yopu-helper" | "/sponsors/LanceC417" => Ok(parsed),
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
    if current_auth_mode(&state) != "oauth" || load_token()?.is_none() {
        return Err(AppError::NotLoggedIn);
    }
    let hdc = hdc_client(&state, hdc_path)?;
    hdc.list_devices().await
}

fn hdc_config_view(state: &AppState) -> AppResult<HdcConfigView> {
    let configured_path = state.persisted.lock().ok().and_then(|s| s.hdc_path.clone());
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
    let cleaned = path.map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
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
pub async fn import_signing_materials(
    state: State<'_, AppState>,
    keystore_path: String,
    cert_path: String,
    profile_path: String,
    key_alias: String,
    key_password: String,
) -> AppResult<SigningMaterial> {
    import_signing_materials_inner(
        state.inner(),
        &keystore_path,
        &cert_path,
        &profile_path,
        &key_alias,
        &key_password,
    )
}

fn import_signing_materials_inner(
    state: &AppState,
    keystore_path: &str,
    cert_path: &str,
    profile_path: &str,
    key_alias: &str,
    key_password: &str,
) -> AppResult<SigningMaterial> {
    // 导入复制、校验、提交与清除/签名互斥；复制放到异步命令工作线程，避免阻塞窗口主线程。
    let _operation = state.operations.try_lock().map_err(|_| {
        AppError::Other(
            "已有签名申请、签名、安装或材料变更任务正在进行，请等待完成后再导入。".into(),
        )
    })?;
    let alias = key_alias.trim().to_string();
    if alias.is_empty() {
        return Err(AppError::Other("请填写密钥库中的 keyAlias。".into()));
    }
    if key_password.is_empty() {
        return Err(AppError::Other("请填写密钥库口令。".into()));
    }
    // 版本化事务导入：暂存 → 全量校验 → 版本目录落定 → 版本口令 →
    // 单指针翻转 → state.json 同步；任意失败回滚，旧版保持可用（见 import_store）。
    let signing_home = state.signing_dir();
    std::fs::create_dir_all(&signing_home)?;
    let staging = crate::import_store::stage_import(&signing_home)?;
    let staged = crate::import_store::StagedSet {
        keystore: staging.join("keystore.p12"),
        cert: staging.join("cert.cer"),
        profile: staging.join("profile.p7b"),
    };
    let copied = (|| -> AppResult<()> {
        copy_material(
            Path::new(&keystore_path),
            &staged.keystore,
            "密钥库（.p12）",
        )?;
        copy_material(Path::new(&cert_path), &staged.cert, "证书（.cer）")?;
        copy_material(Path::new(&profile_path), &staged.profile, "Profile（.p7b）")?;
        Ok(())
    })();
    if let Err(e) = copied {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e);
    }
    let now = crate::agc::now_unix();
    let meta = match crate::import_store::commit_imported_version(
        &signing_home,
        &staged,
        &alias,
        key_password,
        now,
        &|m: &crate::import_store::VersionMeta| {
            let mut persisted = state
                .persisted
                .lock()
                .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
            let old = persisted.clone();
            persisted.signing_source = Some("imported".into());
            persisted.imported_key_alias = Some(m.alias.clone());
            persisted.imported_key_fingerprint = Some(m.public_key_sha256.clone());
            persisted.imported_cert_expires_at = Some(m.cert_not_after);
            persisted.imported_profile_expires_at = Some(m.profile_expires_at);
            persisted.imported_version = Some(m.version.clone());
            persisted.imported_verified = false;
            // 切到离线材料：在线归属快照失效（在线文件保留，互不覆盖）。
            persisted.prepared_auth = None;
            persisted.prepared_app_id = None;
            persisted.prepared_device_udid = None;
            drop(persisted);
            if let Err(err) = state.save_persisted() {
                // 持久化失败时提交层回滚文件指针；内存视图也必须回到旧来源。
                if let Ok(mut guard) = state.persisted.lock() {
                    *guard = old;
                }
                return Err(err);
            }
            Ok(())
        },
    ) {
        Ok(m) => m,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(e);
        }
    };
    let _ = std::fs::remove_dir_all(&staging);
    let resolved = crate::import_store::resolve_imported(&signing_home)
        .ok_or_else(|| AppError::Other("导入后材料解析失败，请重试。".into()))?;
    Ok(SigningMaterial {
        cert_path: resolved.cert.to_string_lossy().to_string(),
        profile_path: resolved.profile.to_string_lossy().to_string(),
        profile_expires_at: meta.profile_expires_at,
        verified: false,
        source: "imported".into(),
        self_signed: meta.self_signed,
    })
}

fn copy_material(src: &Path, dst: &Path, label: &str) -> AppResult<()> {
    if !src.is_file() {
        return Err(AppError::Other(format!(
            "找不到{label}文件：{}",
            src.display()
        )));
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
    require_personal_session(state.inner()).await?;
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
    let _ = app.emit("oauth-login-result", OAuthLoginEvent { ok, error });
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
        if config.client_id.starts_with("deveco.") {
            if let Some(result) = yopu_hdc_bridge::oauth_callback::ide_callback(&mut stream, &expected_state) {
                break result;
            }
            continue;
        }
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
                &callback_page(
                    "登录未完成",
                    "华为账号授权未通过，请关闭此页面回到有谱助手查看原因。",
                ),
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

    let state_ref = app.state::<AppState>();
    let state_inner = state_ref.inner();
    // 登录交换令牌与保存可能切换账号：与签名申请/安装/凭据变更互斥。
    let Ok(_operation) = state_inner.operations.try_lock() else {
        emit_oauth_result(
            &app,
            false,
            Some("已有签名申请、签名、安装或材料变更任务正在进行，请完成后再登录。".into()),
        );
        return;
    };
    let result = match outcome {
        Ok(code) => tauri::async_runtime::block_on(async move {
            if oauth_config(state_inner)?.client_id != config.client_id {
                return Err(AppError::NotLoggedIn);
            }
            let client = AgcClient::new(config)?;
            let token = client.exchange_code(&code).await?;
            store_token(&token)
        }),
        Err(message) => Err(AppError::OauthFailed(message)),
    };

    match result {
        Ok(()) => {
            // 回跳登录成功：认证方式实际切换为 OAuth，并使旧在线归属快照失效。
            if let Ok(mut guard) = state_inner.persisted.lock() {
                guard.auth_mode = Some("oauth".into());
            }
            reset_online_material_identity(state_inner);
            emit_oauth_result(&app, true, None);
            // Only return to the app once the authenticated session is saved.
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }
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
        finish_loopback_oauth(listener, app, config, oauth_state, callback.path);
    });

    Ok(OAuthStartResult {
        auto_callback: true,
    })
}

/// 第 2 步：用授权 code 换 token 并存入系统钥匙串。
#[tauri::command]
pub async fn exchange_oauth_code(state: State<'_, AppState>, code: String) -> AppResult<()> {
    let _operation = begin_operation(
        state.inner(),
        "签名申请、签名、安装或材料变更正在进行，请完成后再登录。",
    )?;
    if oauth_config(state.inner())?.client_id.starts_with("deveco.") {
        return Err(AppError::OauthFailed("请通过系统浏览器完成登录。".into()));
    }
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
    // P1-02：重新登录（可能换号）后旧在线材料归属失效，引导重新申请。
    reset_online_material_identity(state.inner());
    state.save_persisted()
}

#[tauri::command]
pub fn logout_oauth(state: State<'_, AppState>) -> AppResult<()> {
    let _operation = begin_operation(
        state.inner(),
        "签名申请、签名、安装或材料变更正在进行，请完成后再退出登录。",
    )?;
    clear_token()?;
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        if persisted.signing_source.as_deref() != Some("imported") {
            persisted.signing_source = None;
        }
        // P1-02：退出登录后旧在线材料归属失效。
        persisted.prepared_auth = None;
        persisted.prepared_app_id = None;
        persisted.prepared_device_udid = None;
    }
    state.save_persisted()
}

/// 仅个人华为账号登录有效，必要时先续期。
#[tauri::command]
pub async fn has_session(state: State<'_, AppState>) -> AppResult<bool> {
    if current_auth_mode(state.inner()) != "oauth" || oauth_config(state.inner()).is_err() {
        return Ok(false);
    }
    if let Some(token) = load_token()? {
        return Ok(!token.access_token.trim().is_empty() && yopu_hdc_bridge::deveco::session_matches(
            &oauth_config(state.inner())?.client_id, token.refresh_token.as_deref().unwrap_or(""),
        ));
    }
    let has_refresh = load_raw_token()?.and_then(|t| t.refresh_token).is_some();
    if !has_refresh {
        return Ok(false);
    }
    match ensure_oauth_token(state.inner(), true).await {
        Ok(_) => Ok(true),
        Err(_) => Ok(false),
    }
}

/// 本地预检：设备必须有效。失败时不产生任何远程副作用。
fn require_device(device: &DeviceInfo) -> AppResult<()> {
    if device.target.trim().is_empty() || device.udid.trim().is_empty() {
        // 使用专用错误变体，便于前端区分“未选设备”与安装失败。
        return Err(AppError::NoDevice);
    }
    Ok(())
}

/// 本地预检：AGC 应用 ID 缺失则直接引导用户填写，不发起远程调用
/// （避免浪费调试证书配额：证书申请成功后才发现缺 appId 会导致空转）。
fn require_app_id(state: &AppState) -> AppResult<String> {
    let app_id = state
        .persisted
        .lock()
        .ok()
        .and_then(|p| p.agc_app_id.clone())
        .unwrap_or_default();
    let app_id = app_id.trim().to_string();
    if app_id.is_empty() {
        return Err(AppError::Other(
            "缺少 AGC 应用 ID（appId）：请在高级设置中检查服务账号配置，本次未产生任何远程调用。"
                .into(),
        ));
    }
    Ok(app_id)
}

/// OAuth 主体标签：同一登录会话的 token 正常轮换保持稳定，重新登录创建新会话。
/// 只输出会话标识的不可逆指纹；历史无会话标识记录保守沿用旧标签（下次续期/读取时升级）。
fn oauth_principal_tag(client_id: &str, token: &crate::agc::OAuthToken) -> String {
    if let Some(session) = token
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let material = format!("oauth-session:{session}");
        return format!(
            "oauth:{client_id}:{}",
            crate::sign::sha256_hex(material.as_bytes())
        );
    }
    let legacy = token
        .refresh_token
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let access = token.access_token.trim();
            (!access.is_empty()).then(|| access.to_string())
        });
    match legacy {
        Some(value) => format!(
            "oauth:{client_id}:{}",
            crate::sign::sha256_hex(value.as_bytes())
        ),
        None => "oauth:unknown".into(),
    }
}

/// 当前在线认证主体标识（P1-02 材料归属快照用；只含 key_id / client_id 等非秘密标识）。
fn current_online_auth_tag(state: &AppState) -> String {
    if current_auth_mode(state) == "service_account" {
        let (key_id, sub) = state
            .persisted
            .lock()
            .ok()
            .map(|p| {
                (
                    p.service_account_key_id.clone().unwrap_or_default(),
                    p.service_account_sub_account.clone().unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        let key_id = key_id.trim();
        if key_id.is_empty() {
            return "sa:unknown".into();
        }
        let Some(json) = load_service_account_json().ok().flatten() else {
            return "sa:unknown".into();
        };
        // 主体同时绑定 SA 凭据内容的不可逆指纹：即使新密钥复用同一 key_id、
        // 或仅替换私钥，也不会命中旧账号缓存。标签和版本元数据不保存私钥/JWT。
        let fingerprint = crate::sign::sha256_hex(json.trim().as_bytes());
        format!("sa:{key_id}:{}:{fingerprint}", sub.trim())
    } else {
        let client_id = oauth_config(state)
            .ok()
            .map(|c| c.client_id)
            .unwrap_or_default();
        let client_id = client_id.trim().to_string();
        if client_id.is_empty() {
            return "oauth:unknown".into();
        }
        let Some(token) = load_raw_token().ok().flatten() else {
            return "oauth:unknown".into();
        };
        if client_id.starts_with("deveco.") {
            return yopu_hdc_bridge::deveco::signing_owner(
                &client_id,
                token.refresh_token.as_deref().unwrap_or(""),
            ).map(|owner| format!("oauth:{client_id}:{owner}"))
                .unwrap_or_else(|| "oauth:unknown".to_owned());
        }
        oauth_principal_tag(&client_id, &token)
    }
}

fn heal_imported_view(state: &AppState) {
    let home = state.signing_dir();
    let changed = (|| {
        let mut guard = state.persisted.lock().ok()?;
        if guard.signing_source.as_deref() != Some("imported") {
            return None;
        }
        let before = (
            guard.imported_version.clone(),
            guard.imported_key_alias.clone(),
            guard.imported_key_fingerprint.clone(),
            guard.imported_cert_expires_at,
            guard.imported_profile_expires_at,
            guard.imported_verified,
        );
        crate::state::reconcile_imported_meta(&home, &mut guard);
        let after = (
            guard.imported_version.clone(),
            guard.imported_key_alias.clone(),
            guard.imported_key_fingerprint.clone(),
            guard.imported_cert_expires_at,
            guard.imported_profile_expires_at,
            guard.imported_verified,
        );
        Some(before != after)
    })();
    if changed == Some(true) {
        let _ = state.save_persisted();
    }
}

fn online_account_matches(state: &AppState) -> bool {
    let tag = current_online_auth_tag(state);
    if tag.contains("unknown") {
        return false;
    }
    let guard = match state.persisted.lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };
    match (&guard.prepared_auth, &guard.prepared_app_id) {
        (Some(auth), Some(app_id)) => {
            !auth.contains("unknown")
                && auth == &tag
                && (auth.starts_with("oauth:")
                    || guard.agc_app_id.as_deref() == Some(app_id.as_str()))
        }
        _ => false,
    }
}

/// 旧快照兼容判断（仅回归测试）：目标设备不一致或历史明文快照一律不匹配。
#[cfg(test)]
fn online_device_matches(state: &AppState, udid: &str) -> bool {
    let guard = match state.persisted.lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };
    // 新快照存设备 UDID 的不可逆哈希；历史明文快照自动不匹配，保守拒绝复用。
    let expected = crate::sign::sha256_hex(udid.as_bytes());
    match &guard.prepared_device_udid {
        Some(prepared) => prepared == &expected,
        None => false,
    }
}

/// 账号 / appId / 认证方式变化后清除在线材料归属快照并立即落盘。
/// 磁盘上的旧证书与 Profile 保留不动，等待重新申请覆盖；调用方随后按需 save 其它字段即可。
fn reset_online_material_identity(state: &AppState) {
    if let Ok(mut guard) = state.persisted.lock() {
        guard.prepared_auth = None;
        guard.prepared_app_id = None;
        guard.prepared_device_udid = None;
    }
    let _ = state.save_persisted();
}

#[derive(Debug)]
struct OnlineSnapshot {
    principal: String,
    auth_mode: String,
    app_id: String,
    device_hash: String,
}

fn online_snapshot(state: &AppState, device: &DeviceInfo) -> AppResult<OnlineSnapshot> {
    require_device(device)?;
    let principal = current_online_auth_tag(state);
    if principal.contains("unknown") {
        return Err(AppError::Other(
            "无法可靠识别当前登录账号，请重新登录或重新导入 Service Account 后再申请；旧材料已保留。".into(),
        ));
    }
    let app_id = if current_auth_mode(state) == "oauth" {
        state
            .persisted
            .lock()
            .ok()
            .and_then(|p| p.prepared_app_id.clone())
            .ok_or_else(|| AppError::Other("请先选择应用进行签名。".into()))?
    } else {
        require_app_id(state)?
    };
    Ok(OnlineSnapshot {
        principal,
        auth_mode: current_auth_mode(state),
        app_id,
        device_hash: crate::sign::sha256_hex(device.udid.as_bytes()),
    })
}

fn apply_online_meta(
    persisted: &mut crate::state::PersistedState,
    meta: &crate::online_store::OnlineMeta,
) {
    crate::state::apply_online_meta_fields(persisted, meta);
}

struct UsableOnline {
    paths: SigningPaths,
    password: String,
    expires_at: i64,
    verified: bool,
}

fn validate_stored_online(
    resolved: &crate::online_store::ResolvedOnline,
    password: &str,
    meta: &crate::online_store::OnlineMeta,
    now: i64,
) -> AppResult<()> {
    let check = crate::sign::verify_imported_keystore(
        &resolved.keystore,
        KEY_ALIAS,
        password,
        &resolved.cert,
    )
    .map_err(|_| {
        AppError::Other(
            "已保存在线版本的口令、私钥或证书校验失败；旧材料未删除，请重试或重新申请。".into(),
        )
    })?;
    if check.public_key_sha256 != meta.public_key_sha256 || check.not_after != meta.cert_not_after {
        return Err(AppError::Other(
            "已保存在线版本的证书与版本元数据不一致；旧材料未删除，请重新申请。".into(),
        ));
    }
    if check.not_after <= now {
        return Err(AppError::Other(
            "已保存在线版本的调试证书已过期；旧材料未删除，请重新申请。".into(),
        ));
    }
    let profile = std::fs::read(&resolved.profile).map_err(|_| {
        AppError::Other("无法读取已保存在线版本的 Profile；旧材料未删除，请重新申请。".into())
    })?;
    let parsed = crate::sign::validate_profile_bytes(&profile, now).map_err(|_| {
        AppError::Other(
            "已保存在线版本的 Profile 无法解析或已过期；旧材料未删除，请重新申请。".into(),
        )
    })?;
    if parsed != meta.profile_expires_at {
        return Err(AppError::Other(
            "已保存在线版本的 Profile 有效期与版本元数据不一致；旧材料未删除，请重新申请。".into(),
        ));
    }
    Ok(())
}

/// 只有版本元数据完整绑定当前认证主体、认证方式、appId、目标设备且本地
/// 密钥/证书/Profile 实际通过校验时才返回缓存；任何不确定情况都不复用。
fn usable_online(state: &AppState, snapshot: &OnlineSnapshot) -> AppResult<Option<UsableOnline>> {
    let home = state.signing_dir();
    let Some(meta) = crate::online_store::read_online_meta(&home) else {
        return Ok(None);
    };
    if meta.principal != snapshot.principal
        || meta.auth_mode != snapshot.auth_mode
        || meta.app_id != snapshot.app_id
        || meta.device_udid != snapshot.device_hash
    {
        return Ok(None);
    }
    let now = now_unix();
    if meta.cert_not_after <= now || meta.profile_expires_at <= now {
        return Ok(None);
    }
    let resolved = crate::online_store::resolve_online(&home)
        .filter(|r| r.version.as_deref() == Some(meta.version.as_str()))
        .ok_or_else(|| {
            AppError::Other("在线签名材料版本不完整；旧材料未删除，请重新申请。".into())
        })?;
    let password = crate::state::load_online_key_password_for(&meta.version)?.ok_or_else(|| {
        AppError::Other(
            "系统钥匙串中缺少当前在线版本的密钥库口令；旧材料未删除，请重试或重新申请。".into(),
        )
    })?;
    validate_stored_online(&resolved, &password, &meta, now)?;
    Ok(Some(UsableOnline {
        paths: SigningPaths {
            keystore: resolved.keystore,
            csr: resolved.csr,
            cert: resolved.cert,
            profile: resolved.profile,
            dir: resolved.dir,
        },
        password,
        expires_at: meta.profile_expires_at,
        verified: meta.verified,
    }))
}

/// 仅当接口错误明确指向“证书已失效/被吊销/已过期”且不属于认证、配额、
/// 参数、Profile 或网络等类别时才允许换证一次。真实 AGC 业务码未在本次验证，
/// 因此宁可不换证：未知错误一律保留旧材料，绝不因超时/500/权限重签。
fn is_certificate_explicitly_invalid(err: &AppError) -> bool {
    let AppError::Agc { code, message } = err else {
        return false;
    };
    let code = code.trim().to_ascii_lowercase();
    if code.len() == 3 && (code.starts_with('4') || code.starts_with('5')) {
        return false;
    }
    let text = format!("{} {}", code, message).to_ascii_lowercase();
    let excluded = [
        "profile",
        "appid",
        "app_id",
        "app id",
        "bundle",
        "device",
        "udid",
        "token",
        "signature",
        "param",
        "missing",
        "permission",
        "quota",
        "limit",
        "timeout",
        "network",
        "cancel",
        "login",
        "unauthorized",
        "forbidden",
        "server error",
        "internal error",
        "配置",
        "参数",
        "权限",
        "配额",
        "网络",
        "超时",
        "取消",
        "设备",
        "应用",
        "登录",
        "服务器",
    ];
    if excluded.iter().any(|word| text.contains(word)) {
        return false;
    }
    let mentions_cert = text.contains("cert") || text.contains("证书");
    let invalid = [
        "invalid",
        "revoked",
        "expired",
        "已过期",
        "已吊销",
        "无效",
        "失效",
    ]
    .iter()
    .any(|word| text.contains(word));
    mentions_cert && invalid
}

struct ReusableCert {
    password: String,
    csr: String,
    cert_id: String,
    public_key_sha256: String,
    cert_not_after: i64,
}

fn find_reusable_certificate(
    state: &AppState,
    snapshot: &OnlineSnapshot,
    now: i64,
) -> AppResult<Option<ReusableCert>> {
    let home = state.signing_dir();
    let Some(meta) = crate::online_store::read_online_meta(&home) else {
        return Ok(None);
    };
    if meta.principal != snapshot.principal
        || meta.auth_mode != snapshot.auth_mode
        || (meta.app_id != snapshot.app_id
            && !(snapshot.principal.starts_with("oauth:deveco.")
                && yopu_hdc_bridge::deveco::same_certificate_team(&meta.app_id, &snapshot.app_id)))
        || meta.cert_not_after <= now
        || meta.cert_id.trim().is_empty()
    {
        return Ok(None);
    }
    let resolved = crate::online_store::resolve_online(&home)
        .filter(|r| r.version.as_deref() == Some(meta.version.as_str()))
        .ok_or_else(|| {
            AppError::Other("现有在线证书版本不完整；旧材料未删除，请重新申请。".into())
        })?;
    let password = crate::state::load_online_key_password_for(&meta.version)?.ok_or_else(|| {
        AppError::Other(
            "系统钥匙串中缺少现有在线证书的密钥库口令；旧材料未删除，请重试或重新申请。".into(),
        )
    })?;
    let check = crate::sign::verify_imported_keystore(
        &resolved.keystore,
        KEY_ALIAS,
        &password,
        &resolved.cert,
    )
    .map_err(|_| {
        AppError::Other("现有在线证书或私钥校验失败；旧材料未删除，请重新申请。".into())
    })?;
    if check.public_key_sha256 != meta.public_key_sha256 || check.not_after != meta.cert_not_after {
        return Err(AppError::Other(
            "现有在线证书与版本元数据不一致；旧材料未删除，请重新申请。".into(),
        ));
    }
    let csr = std::fs::read_to_string(&resolved.csr).map_err(|_| {
        AppError::Other("现有在线证书的 CSR 不可读；旧材料未删除，请重新申请。".into())
    })?;
    if !csr.contains("CERTIFICATE REQUEST") {
        return Err(AppError::Other(
            "现有在线证书的 CSR 内容异常；旧材料未删除，请重新申请。".into(),
        ));
    }
    Ok(Some(ReusableCert {
        password,
        csr,
        cert_id: meta.cert_id,
        public_key_sha256: meta.public_key_sha256,
        cert_not_after: meta.cert_not_after,
    }))
}

struct IssuedCert {
    cert_id: String,
    public_key_sha256: String,
    not_after: i64,
}

async fn issue_fresh_certificate(
    paths: &SigningPaths,
    password: &str,
    client: &ConnectClient,
    csr: &str,
    now: i64,
) -> AppResult<IssuedCert> {
    let cert = client.request_debug_cert(csr).await?;
    if cert.cert_content.is_empty() || cert.cert_id.trim().is_empty() {
        return Err(AppError::Other(
            "AGC 返回的调试证书为空或缺少证书 ID；旧材料未改动。".into(),
        ));
    }
    std::fs::write(&paths.cert, &cert.cert_content)?;
    let check =
        crate::sign::verify_imported_keystore(&paths.keystore, KEY_ALIAS, password, &paths.cert)
            .map_err(|_| {
                AppError::Other("新申请的调试证书与候选私钥不匹配或无法解析；旧材料未改动。".into())
            })?;
    if check.not_after <= now {
        return Err(AppError::Other(
            "AGC 返回的调试证书已过期；旧材料未改动。".into(),
        ));
    }
    Ok(IssuedCert {
        cert_id: cert.cert_id,
        public_key_sha256: check.public_key_sha256,
        not_after: check.not_after,
    })
}

fn reset_candidate_material(paths: &SigningPaths) -> AppResult<()> {
    // 仅删除本次 staging 候选中的副本；旧版本目录与签名根 debug.* 永不在这里出现。
    for path in [&paths.keystore, &paths.csr, &paths.cert, &paths.profile] {
        if path.exists() {
            std::fs::remove_file(path)?;
        }
    }
    Ok(())
}

async fn generate_online_candidate(
    state: &AppState,
    client: &ConnectClient,
    staged: &SigningPaths,
    snapshot: &OnlineSnapshot,
    device: &DeviceInfo,
    bundle: &str,
    tool: &SignTool,
    now: i64,
) -> AppResult<(crate::online_store::OnlineMeta, String)> {
    let home = state.signing_dir();
    let reusable = find_reusable_certificate(state, snapshot, now)?;
    let device_id = client.ensure_device(&device.udid, &device.model).await?;

    let (mut key_password, mut issued, mut used_reused_cert) = if let Some(old) = reusable {
        let resolved = crate::online_store::resolve_online(&home)
            .ok_or_else(|| AppError::Other("现有在线证书版本不可用；旧材料未删除。".into()))?;
        std::fs::write(&staged.keystore, std::fs::read(&resolved.keystore)?)?;
        std::fs::write(&staged.csr, old.csr.as_bytes())?;
        std::fs::write(&staged.cert, std::fs::read(&resolved.cert)?)?;
        (
            old.password,
            IssuedCert {
                cert_id: old.cert_id,
                public_key_sha256: old.public_key_sha256,
                not_after: old.cert_not_after,
            },
            true,
        )
    } else {
        let password = new_random_password();
        let csr = tool
            .ensure_keypair_and_csr(staged, KEY_ALIAS, &password)
            .await?;
        let issued = issue_fresh_certificate(staged, &password, client, &csr, now).await?;
        (password, issued, false)
    };

    let profile = match client
        .request_debug_profile(&issued.cert_id, &snapshot.app_id, &device_id)
        .await
    {
        Ok(profile) => profile,
        Err(err) if used_reused_cert && is_certificate_explicitly_invalid(&err) => {
            // 只确认旧证书失效才换证一次；先丢弃候选副本，绝不触碰旧版本。
            reset_candidate_material(staged)?;
            key_password = new_random_password();
            let csr = tool
                .ensure_keypair_and_csr(staged, KEY_ALIAS, &key_password)
                .await?;
            issued = issue_fresh_certificate(staged, &key_password, &client, &csr, now).await?;
            used_reused_cert = false;
            client
                .request_debug_profile(&issued.cert_id, &snapshot.app_id, &device_id)
                .await?
        }
        Err(err) => return Err(err),
    };
    let _ = used_reused_cert;
    let check = crate::sign::verify_imported_keystore(
        &staged.keystore, KEY_ALIAS, &key_password, &staged.cert,
    )?;
    yopu_hdc_bridge::signing::check_profile_identity(
        &profile.profile_content, &check.leaf_der, Some(&device.udid),
    ).map_err(AppError::SignFailed)?;
    yopu_hdc_bridge::signing::check_profile_bundle(&profile.profile_content, bundle)
        .map_err(AppError::SignFailed)?;
    finish_online_candidate(staged, snapshot, profile, issued, key_password, now)
}

fn finish_online_candidate(
    staged: &SigningPaths,
    snapshot: &OnlineSnapshot,
    profile: crate::agc::DebugProfile,
    issued: IssuedCert,
    key_password: String,
    now: i64,
) -> AppResult<(crate::online_store::OnlineMeta, String)> {
    if profile.profile_content.is_empty() {
        return Err(AppError::Other(
            "AGC 返回的 Profile 为空；旧材料未改动。".into(),
        ));
    }
    std::fs::write(&staged.profile, &profile.profile_content)?;
    let parsed_expiry = crate::sign::validate_profile_bytes(&profile.profile_content, now)
        .map_err(|_| {
            AppError::Other(
                "新下载的 Profile 不是完整的 CMS 文件、无法解析有效期或已过期；旧材料未改动。"
                    .into(),
            )
        })?;
    let meta = crate::online_store::OnlineMeta {
        schema: 1,
        version: String::new(),
        cert_id: issued.cert_id,
        public_key_sha256: issued.public_key_sha256,
        cert_not_after: issued.not_after,
        profile_expires_at: parsed_expiry,
        verified: profile.verified,
        principal: snapshot.principal.clone(),
        auth_mode: snapshot.auth_mode.clone(),
        app_id: snapshot.app_id.clone(),
        device_udid: snapshot.device_hash.clone(),
        created_at: now,
    };
    Ok((meta, key_password))
}

async fn prepare_signing_locked(
    state: &AppState,
    device: &DeviceInfo,
    force_refresh: bool,
    bundle: &str,
    expected_account: Option<&str>,
) -> AppResult<SigningMaterial> {
    require_device(device)?;
    let tool = sign_tool(state)?;
    tool.preflight().await?;
    let mut client = connect_client_for(state).await?;
    let principal = current_online_auth_tag(state);
    let auth_mode = current_auth_mode(state);
    if principal.contains("unknown") {
        return Err(AppError::NotLoggedIn);
    }
    let app_id = if auth_mode == "oauth" {
        client.resolve_app(bundle).await?
    } else {
        require_app_id(state)?
    };
    if principal != current_online_auth_tag(state) || auth_mode != current_auth_mode(state) {
        return Err(AppError::Other(
            "查询期间账号已变化，请重新确认安装。".into(),
        ));
    }
    let snapshot = OnlineSnapshot {
        principal,
        auth_mode,
        app_id,
        device_hash: crate::sign::sha256_hex(device.udid.as_bytes()),
    };
    if force_refresh && expected_account != Some(&history_binding(&snapshot)) {
        return Err(AppError::Other("账号或应用授权已变化，请重新选择安装包。".into()));
    }
    if hdc_client(state, None)?.device_info(&device.target).await?.udid != device.udid {
        return Err(AppError::Other("设备已变化，已停止申请。".into()));
    }
    // 普通调用允许复用已校验缓存；用户明确点击“立即续期”时跳过命中，
    // 重新申请 Profile（仍可复用同一账号/应用下仍有效的证书与密钥）。
    if !force_refresh {
        if let Some(usable) = usable_online(state, &snapshot)? {
            return Ok(SigningMaterial {
                cert_path: usable.paths.cert.to_string_lossy().to_string(),
                profile_path: usable.paths.profile.to_string_lossy().to_string(),
                profile_expires_at: usable.expires_at,
                verified: usable.verified,
                source: "oauth".into(),
                self_signed: false,
            });
        }
    }
    let home = state.signing_dir();
    let stage = crate::online_store::stage_online(&home)?;
    let staged = SigningPaths {
        keystore: stage.join("key.p12"),
        csr: stage.join("csr.pem"),
        cert: stage.join("cert.cer"),
        profile: stage.join("profile.p7b"),
        dir: stage.clone(),
    };
    let now = now_unix();
    let generated =
        generate_online_candidate(state, &client, &staged, &snapshot, device, bundle, &tool, now).await;
    let (meta, key_password) = match generated {
        Ok(value) => value,
        Err(err) => {
            crate::online_store::remove_candidate(&stage);
            return Err(err);
        }
    };
    let committed = crate::online_store::commit_online_version(
        &home,
        &crate::online_store::StagedOnline {
            keystore: staged.keystore.clone(),
            csr: staged.csr.clone(),
            cert: staged.cert.clone(),
            profile: staged.profile.clone(),
        },
        meta,
        &key_password,
        now_unix(),
        &|saved| {
            // 提交前复核主体/认证方式/appId：异步申请期间配置若已变化，绝不把
            // 旧账号主体申请的材料发布成当前生效版本；失败由提交层回滚指针。
            let mode_now = current_auth_mode(state);
            let principal_now = current_online_auth_tag(state);
            let app_now = state
                .persisted
                .lock()
                .map_err(|_| AppError::Other("内部状态锁异常".into()))?
                .agc_app_id
                .clone();
            if mode_now != saved.auth_mode
                || principal_now != saved.principal
                || (mode_now != "oauth"
                    && app_now.as_deref().map(str::trim) != Some(saved.app_id.as_str()))
            {
                return Err(AppError::Other(
                    "申请期间登录账号、认证方式或 AGC 应用 ID 已变更，本次新材料未提交，原有材料保持不变。"
                        .into(),
                ));
            }
            let mut persisted = state
                .persisted
                .lock()
                .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
            let old = persisted.clone();
            apply_online_meta(&mut persisted, saved);
            drop(persisted);
            if let Err(err) = state.save_persisted() {
                // 文件指针会由 commit_online_version 回滚；内存态也必须回到旧快照。
                if let Ok(mut guard) = state.persisted.lock() {
                    *guard = old;
                }
                return Err(err);
            }
            Ok(())
        },
    );
    crate::online_store::remove_candidate(&stage);
    let committed = committed?;
    let dir = crate::online_store::online_root(&home)
        .join("versions")
        .join(&committed.version);
    Ok(SigningMaterial {
        cert_path: dir.join("cert.cer").to_string_lossy().to_string(),
        profile_path: dir.join("profile.p7b").to_string_lossy().to_string(),
        profile_expires_at: committed.profile_expires_at,
        verified: committed.verified,
        source: "oauth".into(),
        self_signed: false,
    })
}

/// 选包时只读取元数据，用户确认安装后才申请。
#[tauri::command]
pub fn parse_hap(path: String) -> AppResult<HapInfo> {
    parse_hap_file(&path)
}

/// 按选定的 HAP 自动准备签名并安装，进度通过 install-progress 事件推送。
fn history_binding(snapshot: &OnlineSnapshot) -> String {
    crate::sign::sha256_hex(format!("history-v2|{}|{}|{}", snapshot.principal,
        snapshot.app_id, snapshot.device_hash).as_bytes())
}

async fn require_personal_session(state: &AppState) -> AppResult<String> {
    if current_auth_mode(state) != "oauth" {
        return Err(AppError::NotLoggedIn);
    }
    let client = oauth_config(state)?;
    let token = ensure_oauth_token(state, false).await?;
    if token.access_token.trim().is_empty() || token.expires_at <= now_unix() {
        return Err(AppError::NotLoggedIn);
    }
    let tag = oauth_principal_tag(&client.client_id, &token);
    Ok(crate::sign::sha256_hex(tag.as_bytes()))
}

// Use a content-addressed private copy for installation and subsequent renewals.
// Never overwrite the user's download, even if an old cache entry is corrupt.
fn retained_package(dir: &Path, source: &str, hap: &HapInfo) -> AppResult<String> {
    let cache = dir.join("packages");
    std::fs::create_dir_all(&cache)?;
    let saved = cache.join(format!("{}.hap", hap.sha256));
    let path = saved.to_string_lossy().into_owned();
    if saved.is_file() && parse_hap_file(&path).is_ok_and(|cached| cached.sha256 == hap.sha256) {
        return Ok(path);
    }
    let temp = cache.join(format!("{}.hap", generate_oauth_state()));
    let result = (|| -> AppResult<()> {
        std::fs::copy(source, &temp)?;
        if parse_hap_file(&temp.to_string_lossy())?.sha256 != hap.sha256 {
            return Err(AppError::InvalidHap("原安装包已变化，请重新选择。".into()));
        }
        std::fs::rename(&temp, &saved)?;
        Ok(())
    })();
    if result.is_err() { let _ = std::fs::remove_file(&temp); }
    result.map(|_| path)
}

#[tauri::command]
pub async fn sign_and_install(
    app: AppHandle,
    state: State<'_, AppState>,
    device: DeviceInfo,
    hap_path: String,
    expected_hash: String,
    force_refresh: Option<bool>,
    expected_account: Option<String>,
) -> AppResult<InstallResult> {
    // 防重入：申请、签名和安装共享同一操作锁；重复点击不会重复提交安装/远程申请。
    let _operation = state.inner().operations.try_lock().map_err(|_| {
        AppError::Other("已有签名申请、签名或安装任务正在进行，请等待完成后再试。".into())
    })?;
    // 先校验包、设备与登录态，避免签到一半才发现问题
    let account_binding = require_personal_session(state.inner()).await?;
    let renewing = force_refresh.unwrap_or(false);
    if renewing && expected_account.is_none() {
        return Err(AppError::Other("无法确认原安装账号，请重新选择安装包。".into()));
    }
    require_device(&device)?;
    let mut hap = parse_hap_file(&hap_path)?;
    if hap.sha256 != expected_hash {
        return Err(AppError::InvalidHap(
            "原安装包已变化，请重新选择并确认版本。".into(),
        ));
    }
    let hdc = hdc_client(&state, None)?;
    if hdc.device_info(&device.target).await?.udid != device.udid {
        return Err(AppError::Other("目标设备已变化，请重新连接。".into()));
    }
    let hap_path = retained_package(&state.data_dir, &hap_path, &hap)?;
    hap.path.clone_from(&hap_path);
    if !renewing && yopu_hdc_bridge::signing::use_original_signature(&hap_path, &device.udid)
        .map_err(AppError::InvalidHap)? {
        emit_progress(&app, "install", 60, "正在保留原签名安装…");
        if require_personal_session(state.inner()).await? != account_binding
            || hdc.device_info(&device.target).await?.udid != device.udid
            || parse_hap_file(&hap_path)? != hap {
            return Err(AppError::Other("账号、设备或文件已变化，请重新确认。".into()));
        }
        hdc.install(&device.target, &hap_path).await?;
        emit_progress(&app, "done", 100, "安装完成");
        return Ok(InstallResult {
            original_path: hap_path.clone(), signed_hap_path: hap_path, account_binding,
            expires_at: 0, message: format!("已保留原签名安装到 {}。", device.model),
        });
    }
    let (source, imported_alias) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        (
            persisted
                .signing_source
                .clone()
                .unwrap_or_else(|| "oauth".into()),
            persisted.imported_key_alias.clone(),
        )
    };
    let imported = source == "imported";
    if imported && renewing {
        return Err(AppError::Other("导入的签名不能在线续签。".into()));
    }
    // 在线签名只能读取已原子提交且实际通过校验的版本；后端独立复核账号、
    // 认证方式、appId、目标设备、证书/私钥和 Profile，不依赖前端按钮状态。
    let mut history_account = String::new();
    let verified_online = if imported {
        None
    } else {
        emit_progress(&app, "prepare", 5, "正在检查账号和应用授权…");
        let prepared = prepare_signing_locked(
            state.inner(),
            &device,
            force_refresh.unwrap_or(false),
            &hap.bundle_name,
            expected_account.as_deref(),
        )
        .await?;
        let snapshot = online_snapshot(state.inner(), &device)?;
        history_account = history_binding(&snapshot);
        if parse_hap_file(&hap_path)? != hap || prepared.profile_expires_at <= now_unix() {
            return Err(AppError::Other(
                "安装包已变化或签名已过期，请重新选择。".into(),
            ));
        }
        Some(usable_online(state.inner(), &snapshot)?.ok_or_else(|| {
            AppError::Other(
                "当前账号、认证方式、应用 ID 或目标设备没有可用的在线签名材料，请重新确认安装（旧材料已保留）。"
                    .into(),
            )
        })?)
    };
    let (paths, alias, key_password) = if imported {
        let alias = imported_alias
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| {
                AppError::Other("尚未配置导入的密钥别名，请在设置中重新导入签名材料。".into())
            })?;
        // 版本指针优先，legacy 旧文件回退；口令按版本条目读取。
        let resolved = crate::import_store::resolve_imported(&state.signing_dir())
            .ok_or_else(|| AppError::Other("未找到导入的签名材料，请在设置中重新导入。".into()))?;
        let password = match resolved.version.as_deref() {
            Some(version) => crate::state::load_imported_password_for(version)?,
            None => load_imported_password()?,
        }
        .ok_or_else(|| {
            AppError::Other("未找到导入的密钥库口令，请在设置中重新导入签名材料。".into())
        })?;
        let dir = state.signing_dir();
        (
            SigningPaths {
                keystore: resolved.keystore,
                csr: dir.join("imported.csr"),
                cert: resolved.cert,
                profile: resolved.profile,
                dir,
            },
            alias,
            password,
        )
    } else {
        let usable = verified_online
            .ok_or_else(|| AppError::Other("在线签名材料未通过校验，请重新申请。".into()))?;
        (usable.paths, KEY_ALIAS.to_string(), usable.password)
    };
    let tool = if crate::sign::is_embedded_key(&paths.keystore)? {
        SignTool::embedded()
    } else {
        let configured = state
            .persisted
            .lock()
            .ok()
            .and_then(|s| s.sign_tool_path.clone());
        SignTool::discover(configured.as_deref())?
    };
    let out_path = fresh_signed_output_path(&hap_path);

    let verified_expiry =
        crate::sign::validate_profile_bytes(&std::fs::read(&paths.profile)?, now_unix())?;
    let check = crate::sign::validate_materials_for_use(&paths, &alias, &key_password, now_unix())?;
    yopu_hdc_bridge::signing::check_profile_identity(&std::fs::read(&paths.profile)?, &check.leaf_der, Some(&device.udid))
        .map_err(AppError::SignFailed)?;
    emit_progress(&app, "sign", 20, "正在签名…");
    tool.sign_hap(&paths, &alias, &key_password, &hap_path, &out_path)
        .await?;

    if require_personal_session(state.inner()).await? != account_binding {
        return Err(AppError::NotLoggedIn);
    }
    emit_progress(&app, "install", 60, "正在安装到设备…");
    if hdc.device_info(&device.target).await?.udid != device.udid {
        return Err(AppError::Other("目标设备已变化，未发送安装包。".into()));
    }
    hdc.install(&device.target, &out_path.to_string_lossy())
        .await?;

    emit_progress(&app, "done", 100, "安装完成");
    Ok(InstallResult {
        original_path: hap_path,
        account_binding: history_account,
        expires_at: verified_expiry,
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
    renewal_view(state.inner())
}

fn renewal_view(state: &AppState) -> AppResult<RenewalStatus> {
    heal_imported_view(state);
    let (expires_at, verified, source) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        let source = persisted
            .signing_source
            .clone()
            .unwrap_or_else(|| "oauth".into());
        // 在线/导入视图彻底分离：导入不再覆盖共享字段，在线只读 online_*。
        // 共享字段仅作历史版本兼容回退。
        let (expires_at, verified) = if source == "imported" {
            // 新流程优先独立字段；历史版本只有共享字段时回退共享值。
            if persisted.imported_profile_expires_at.is_some() {
                (
                    persisted.imported_profile_expires_at,
                    persisted.imported_verified,
                )
            } else {
                (persisted.profile_expires_at, persisted.verified)
            }
        } else {
            (
                persisted
                    .online_profile_expires_at
                    .or(persisted.profile_expires_at),
                persisted.online_verified || persisted.verified,
            )
        };
        (expires_at, verified, source)
    };
    let (days_left, mut needs_renewal) = renewal_status(expires_at, verified, now_unix());
    if source != "imported" && !online_account_matches(state) {
        // 账号/appId 变化或历史版本缺少快照：旧到期时间不可信，引导重新申请。
        needs_renewal = true;
    }
    Ok(RenewalStatus {
        profile_expires_at: expires_at,
        days_left,
        needs_renewal,
        source,
    })
}

/// 保存 AGC 应用 ID：在线签名（OAuth / Service Account 共用）的独立入口配置。
/// 只做本地校验与落盘，不产生远程调用。
#[tauri::command]
pub fn save_agc_app_id(
    state: State<'_, AppState>,
    app_id: String,
) -> AppResult<ServiceAccountView> {
    let _operation = begin_operation(
        state.inner(),
        "签名申请、签名、安装或材料变更正在进行，请完成后再修改 AGC 应用 ID。",
    )?;
    let app_id = app_id.trim().to_string();
    if app_id.is_empty() {
        return Err(AppError::Other(
            "请填写 AGC 应用 ID（appId），可在 AGC 控制台的应用信息中查看。".into(),
        ));
    }
    // 未实际变化时不清除快照，避免无意义地强制用户重新申请。
    let app_id_unchanged = state
        .persisted
        .lock()
        .ok()
        .and_then(|p| p.agc_app_id.clone())
        == Some(app_id.clone());
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        let old = persisted.clone();
        persisted.agc_app_id = Some(app_id);
        drop(persisted);
        if let Err(err) = state.save_persisted() {
            if let Ok(mut guard) = state.persisted.lock() {
                *guard = old;
            }
            return Err(err);
        }
    }
    if !app_id_unchanged {
        // P1-02：appId 变化后旧在线材料归属失效，引导重新申请。
        reset_online_material_identity(state.inner());
    }
    service_account_view(state.inner())
}

/// 切换到在线申请入口：只把 signing_source 置空，不删除已导入的材料文件、
/// 钥匙串口令与版本元数据，用户可随时切回离线继续使用。
/// 删除材料必须走 clear_imported_signing（前端需先让用户明确确认）。
/// 本地操作，不产生远程调用。
#[tauri::command]
pub fn switch_to_online_source(state: State<'_, AppState>) -> AppResult<RenewalStatus> {
    switch_to_online_source_inner(state.inner())
}

fn switch_to_online_source_inner(state: &AppState) -> AppResult<RenewalStatus> {
    // 切换只改当前选择的来源：导入版本、口令、元数据全部保留，可随时切回。
    let _operation = state
        .operations
        .try_lock()
        .map_err(|_| AppError::Other("签名或安装任务正在进行，完成后再切换签名来源。".into()))?;
    let meta = crate::online_store::read_online_meta(&state.signing_dir());
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        let old = persisted.clone();
        if let Some(meta) = meta.as_ref() {
            apply_online_meta(&mut persisted, meta);
        } else {
            // 没有版本化在线材料时保持中性：不复用归属未知的历史在线材料。
            persisted.signing_source = None;
            persisted.verified = false;
            persisted.profile_expires_at = None;
            persisted.prepared_auth = None;
            persisted.prepared_app_id = None;
            persisted.prepared_device_udid = None;
        }
        drop(persisted);
        if let Err(err) = state.save_persisted() {
            if let Ok(mut guard) = state.persisted.lock() {
                *guard = old;
            }
            return Err(err);
        }
    }
    renewal_view(state)
}

/// 无副作用地读取磁盘上仍保留的离线导入版本摘要，供在线视图直接提供
/// “切回已保存的离线版本”入口；是否可切回由 switch_to_imported_source 完整校验。
fn saved_imported_version(state: &AppState) -> AppResult<Option<SavedImportedVersion>> {
    let dir = state.signing_dir();
    let Some(resolved) = crate::import_store::resolve_imported(&dir) else {
        return Ok(None);
    };
    let persisted = state
        .persisted
        .lock()
        .map_err(|_| AppError::Other("内部状态锁异常".into()))?
        .clone();
    if let Some(version) = resolved.version {
        let meta = crate::import_store::read_version_meta(&dir, &version);
        return Ok(Some(SavedImportedVersion {
            alias: meta.as_ref().map(|m| m.alias.clone()).or_else(|| {
                persisted
                    .imported_key_alias
                    .as_deref()
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(str::to_string)
            }),
            profile_expires_at: meta
                .as_ref()
                .map(|m| m.profile_expires_at)
                .or(persisted.imported_profile_expires_at),
            legacy: false,
            version: Some(version),
        }));
    }
    Ok(Some(SavedImportedVersion {
        version: None,
        alias: persisted
            .imported_key_alias
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_string),
        profile_expires_at: persisted
            .imported_profile_expires_at
            .or(persisted.profile_expires_at),
        legacy: true,
    }))
}

/// 列出当前可尝试恢复的离线版本摘要。只读本机磁盘与状态，不访问网络、不改材料或口令。
#[tauri::command]
pub fn get_saved_imported_version(
    state: State<'_, AppState>,
) -> AppResult<Option<SavedImportedVersion>> {
    saved_imported_version(state.inner())
}

fn imported_restore_error(reason: impl AsRef<str>) -> AppError {
    AppError::Other(format!(
        "无法切回已保存的离线版本：{}。当前在线状态、在线材料和口令均未改动。",
        reason.as_ref()
    ))
}

/// 从在线视图切回磁盘上已有且当前有效的离线导入版本。
/// 前端提交的 version 只用于匹配后端解析到的版本，不能凭它指定任意路径或跳过校验；
/// 口令、证书、Profile、元数据或持久化任一失败均保留原在线来源与全部材料。
/// 本地操作，不产生远程调用。
#[tauri::command]
pub fn switch_to_imported_source(
    state: State<'_, AppState>,
    version: Option<String>,
) -> AppResult<ImportedSourceView> {
    switch_to_imported_source_inner(state.inner(), version)
}

fn switch_to_imported_source_inner(
    state: &AppState,
    requested_version: Option<String>,
) -> AppResult<ImportedSourceView> {
    let _operation = state
        .operations
        .try_lock()
        .map_err(|_| imported_restore_error("签名或安装任务正在进行，请完成后再切换签名来源"))?;
    let requested_version = requested_version
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let dir = state.signing_dir();
    let resolved = crate::import_store::resolve_imported(&dir)
        .ok_or_else(|| imported_restore_error("本机没有已保存的离线版本"))?;
    // 版本化材料必须显式匹配磁盘 current 指向的版本；历史 legacy 材料只能以 None 选择，
    // 不允许前端用状态字符串指定任意版本目录。
    if resolved.version != requested_version {
        return Err(imported_restore_error(
            "所选版本不是当前保存的离线版本，请刷新后重试",
        ));
    }
    let persisted_before = state
        .persisted
        .lock()
        .map_err(|_| imported_restore_error("内部状态锁异常"))?
        .clone();
    let meta = if let Some(version) = resolved.version.as_deref() {
        Some(
            crate::import_store::read_version_meta(&dir, version)
                .ok_or_else(|| imported_restore_error("离线版本的元数据缺失或已损坏"))?,
        )
    } else {
        None
    };
    let alias = match meta.as_ref() {
        Some(m) => m.alias.clone(),
        None => persisted_before
            .imported_key_alias
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::to_string)
            .ok_or_else(|| imported_restore_error("历史离线版本缺少可用的密钥别名"))?,
    };
    let password = match resolved.version.as_deref() {
        Some(version) => crate::state::load_imported_password_for(version)
            .map_err(|e| imported_restore_error(format!("读取钥匙串口令失败（{e}）")))?,
        None => crate::state::load_imported_password()
            .map_err(|e| imported_restore_error(format!("读取历史钥匙串口令失败（{e}）")))?,
    }
    .filter(|p| !p.is_empty())
    .ok_or_else(|| imported_restore_error("未找到已保存的离线版本钥匙串口令"))?;
    let paths = SigningPaths {
        keystore: resolved.keystore,
        csr: dir.join("imported.csr"),
        cert: resolved.cert,
        profile: resolved.profile,
        dir: dir.clone(),
    };
    let now = now_unix();
    let profile_bytes = std::fs::read(&paths.profile)
        .map_err(|e| imported_restore_error(format!("无法读取 Profile（{e}）")))?;
    let profile_expires_at = crate::sign::validate_profile_bytes(&profile_bytes, now)
        .map_err(|e| imported_restore_error(format!("Profile 无法解析或已过期（{e}）")))?;
    let check =
        crate::sign::verify_imported_keystore(&paths.keystore, &alias, &password, &paths.cert)
            .map_err(|e| imported_restore_error(format!("口令、私钥或证书校验失败（{e}）")))?;
    if check.not_after <= now {
        return Err(imported_restore_error("证书已过期或到达到期边界"));
    }
    if let Some(m) = meta.as_ref() {
        if check.public_key_sha256 != m.public_key_sha256 {
            return Err(imported_restore_error(
                "版本元数据记录的公钥与证书/私钥不一致",
            ));
        }
        if check.not_after != m.cert_not_after {
            return Err(imported_restore_error(
                "版本元数据记录的证书有效期与证书不一致",
            ));
        }
        if profile_expires_at != m.profile_expires_at {
            return Err(imported_restore_error(
                "版本元数据记录的 Profile 有效期与 Profile 不一致",
            ));
        }
    }
    // 上面所有读取与校验均不修改状态；只有全部通过后才一次性切换来源。
    // 不写 shared profile_expires_at/verified（导入流程同样只写 imported_*），
    // 不触碰 online_*、prepared_* 以外的在线字段，也不删除任何文件或口令。
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| imported_restore_error("内部状态锁异常"))?;
        let old = persisted.clone();
        persisted.signing_source = Some("imported".into());
        persisted.imported_key_alias = Some(alias);
        persisted.imported_key_fingerprint = Some(check.public_key_sha256.clone());
        persisted.imported_cert_expires_at = Some(check.not_after);
        persisted.imported_profile_expires_at = Some(profile_expires_at);
        persisted.imported_version = resolved.version.clone();
        persisted.imported_verified = false;
        // 导入材料不隶属于当前在线账号/设备/应用快照。
        persisted.prepared_auth = None;
        persisted.prepared_app_id = None;
        persisted.prepared_device_udid = None;
        drop(persisted);
        if let Err(err) = state.save_persisted() {
            // 持久化失败回滚内存，当前在线视图与磁盘 state.json 保持一致。
            if let Ok(mut guard) = state.persisted.lock() {
                *guard = old;
            }
            return Err(imported_restore_error(format!("保存来源状态失败（{err}）")));
        }
    }
    let (days_left, needs_renewal) = renewal_status(Some(profile_expires_at), false, now);
    Ok(ImportedSourceView {
        material: SigningMaterial {
            cert_path: paths.cert.to_string_lossy().into_owned(),
            profile_path: paths.profile.to_string_lossy().into_owned(),
            profile_expires_at,
            verified: false,
            source: "imported".into(),
            self_signed: check.self_signed,
        },
        renewal: RenewalStatus {
            profile_expires_at: Some(profile_expires_at),
            days_left,
            needs_renewal,
            source: "imported".into(),
        },
    })
}

/// 明确清除导入的签名材料：删除导入文件与钥匙串口令，
/// 重置 signing_source / 别名 / 指纹 / 到期时间，不可恢复。
/// 前端必须在调用前让用户明确确认，不得把“切回在线”与“删除材料”混为一键。
/// 本地操作，不产生远程调用。
#[tauri::command]
pub fn clear_imported_signing(state: State<'_, AppState>) -> AppResult<RenewalStatus> {
    clear_imported_signing_inner(state.inner())
}

fn clear_imported_signing_inner(state: &AppState) -> AppResult<RenewalStatus> {
    let dir = state.signing_dir();
    // 删除操作也必须等签名/安装结束，不能移走正在使用的材料。
    let _operation = state
        .operations
        .try_lock()
        .map_err(|_| AppError::Other("签名或安装任务正在进行，完成后再清除导入材料。".into()))?;
    // clear_all_imported 只清 imported.* 与导入版本，不触碰 online.*、debug.* 或在线口令。
    crate::import_store::clear_all_imported(&dir)?;
    let online = crate::online_store::read_online_meta(&dir);
    {
        let mut persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        persisted.imported_key_alias = None;
        persisted.imported_key_fingerprint = None;
        persisted.imported_cert_expires_at = None;
        persisted.imported_profile_expires_at = None;
        persisted.imported_verified = false;
        persisted.imported_version = None;
        // 若已有独立在线版本，恢复在线视图与归属快照；否则只撤下导入视图。
        if let Some(meta) = online.as_ref() {
            apply_online_meta(&mut persisted, meta);
        } else {
            persisted.signing_source = None;
            persisted.profile_expires_at = None;
            persisted.online_profile_expires_at = None;
            persisted.online_verified = false;
            persisted.prepared_auth = None;
            persisted.prepared_app_id = None;
            persisted.prepared_device_udid = None;
        }
    }
    // 导入文件已不可恢复地删除：即使本次 state.json 写入失败，内存也必须保持
    // “已清除”视图，不能继续显示旧来源；磁盘旧状态由下次启动对账纠正。
    state.save_persisted()?;
    renewal_view(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_defaults_to_ide_and_respects_explicit_clients() {
        let default = ("deveco.1007".to_owned(), "builtin");
        assert_eq!(login_client(None, None), default);
        let placeholder = Some("TODO_REPLACE_WITH_CLIENT_ID".to_owned());
        assert_eq!(login_client(Some(" ".into()), placeholder), default);
        let saved = Some(" saved ".to_owned());
        assert_eq!(login_client(None, saved.clone()), ("saved".into(), "settings"));
        assert_eq!(login_client(Some("custom".into()), saved), ("custom".into(), "env"));
    }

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
        assert!(validate_project_link("https://github.com/LanceC417/yopu-helper").is_ok());
        assert!(validate_project_link("https://github.com/sponsors/LanceC417").is_ok());
        assert!(validate_project_link("https://github.com/LanceC417/yopu-helper?x=1").is_err());
        assert!(validate_project_link("http://github.com/LanceC417/yopu-helper").is_err());
        assert!(validate_project_link("https://example.com/LanceC417/yopu-helper").is_err());
        assert!(validate_project_link("https://github.com/other/repo").is_err());
    }

    /// P1-01 回归：设备无效时直接报错（本地预检，不触网）。
    #[test]
    fn retained_hap_survives_removing_the_download_and_checks_hash() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(generate_oauth_state());
        std::fs::create_dir_all(&dir).unwrap();
        let source = dir.join("download.hap");
        let mut zip = zip::ZipWriter::new(std::fs::File::create(&source).unwrap());
        zip.start_file("module.json", zip::write::SimpleFileOptions::default()).unwrap();
        zip.write_all(br#"{"app":{"bundleName":"com.example.sample"},"module":{"name":"entry"}}"#).unwrap();
        zip.finish().unwrap();
        let path = source.to_str().unwrap();
        let hap = parse_hap_file(path).unwrap();
        let saved = retained_package(&dir, path, &hap).unwrap();
        std::fs::remove_file(source).unwrap();
        let copy = parse_hap_file(&saved).unwrap();
        assert_eq!(copy.sha256, hap.sha256);
        assert_eq!(retained_package(&dir, &saved, &copy).unwrap(), saved);
        std::fs::write(&saved, b"not a package").unwrap();
        assert!(retained_package(&dir, &saved, &hap).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn device_precheck_rejects_blank_target() {
        let bad = DeviceInfo {
            target: String::new(),
            udid: String::new(),
            model: String::new(),
            os_version: String::new(),
            connection: String::new(),
        };
        assert!(require_device(&bad).is_err());
        let ok = DeviceInfo {
            target: "192.168.1.10:5555".into(),
            udid: "udid-1".into(),
            model: "ALN-AL00".into(),
            os_version: "5.0".into(),
            connection: "wireless".into(),
        };
        assert!(require_device(&ok).is_ok());
    }

    #[test]
    fn loopback_callback_rejects_remote_or_https() {
        assert!(parse_loopback_callback("https://127.0.0.1:17840/callback").is_none());
        assert!(parse_loopback_callback("http://192.168.1.10:17840/callback").is_none());
        assert!(parse_loopback_callback("http://example.com/callback").is_none());
        assert!(parse_loopback_callback("http://127.0.0.1/callback").is_none());
        assert!(parse_loopback_callback("http://127.0.0.1:17840/callback?x=1").is_none());
    }

    /// P0-02 回归：错误口令导入失败时，旧签名材料（文件内容 + 元数据）保持完整。
    /// 条件测试：需要 JDK keytool；缺失时跳过（不计入通过的功能验证）。
    #[test]
    fn failed_import_keeps_old_materials_intact() {
        if std::process::Command::new("keytool")
            .arg("-help")
            .output()
            .is_err()
        {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-import-txn-{nanos}"));
        let signing = dir.join("signing");
        std::fs::create_dir_all(&signing).unwrap();
        std::fs::write(signing.join("imported.p12"), b"OLD-KEYSTORE-BYTES").unwrap();
        std::fs::write(signing.join("imported.cer"), b"OLD-CERT-BYTES").unwrap();
        std::fs::write(signing.join("imported.p7b"), b"OLD-PROFILE-BYTES").unwrap();
        let state = AppState::new(dir.clone());
        {
            let mut persisted = state.persisted.lock().unwrap();
            persisted.signing_source = Some("imported".into());
            persisted.imported_key_alias = Some("old-alias".into());
            persisted.profile_expires_at = Some(9_999_999_999);
        }
        state.save_persisted().unwrap();
        let bad_p12 = signing.join("new.p12");
        let new_cer = signing.join("new.cer");
        let new_p7b = signing.join("new.p7b");
        std::fs::write(&bad_p12, b"NOT-A-REAL-KEYSTORE").unwrap();
        std::fs::write(&new_cer, b"--BEGIN CERTIFICATE--FAKE--END CERTIFICATE--").unwrap();
        std::fs::write(&new_p7b, b"PROFILE-BYTES").unwrap();
        let err = import_signing_materials_inner(
            &state,
            bad_p12.to_str().unwrap(),
            new_cer.to_str().unwrap(),
            new_p7b.to_str().unwrap(),
            "new-alias",
            "wrong-password",
        )
        .expect_err("invalid import must fail");
        let msg = format!("{err}");
        assert!(msg.contains("口令") || msg.contains("密钥库"));
        assert!(!msg.contains("wrong-password"));
        assert_eq!(
            std::fs::read(signing.join("imported.p12")).unwrap(),
            b"OLD-KEYSTORE-BYTES"
        );
        assert_eq!(
            std::fs::read(signing.join("imported.cer")).unwrap(),
            b"OLD-CERT-BYTES"
        );
        assert_eq!(
            std::fs::read(signing.join("imported.p7b")).unwrap(),
            b"OLD-PROFILE-BYTES"
        );
        let staging_left = std::fs::read_dir(&signing).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("import.staging")
        });
        assert!(!staging_left);
        let persisted = state.persisted.lock().unwrap();
        assert_eq!(persisted.signing_source.as_deref(), Some("imported"));
        assert_eq!(persisted.imported_key_alias.as_deref(), Some("old-alias"));
        assert_eq!(persisted.profile_expires_at, Some(9_999_999_999));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P1-06 回归：切回在线入口只切换来源，不删除已导入的材料文件、
    /// 钥匙串口令与版本元数据；只有明确清除才会删除。
    #[test]
    fn switch_to_online_keeps_imported_materials() {
        let _guard = crate::state::lock_test_keychain();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-p106-switch-{nanos}"));
        let signing = dir.join("signing");
        std::fs::create_dir_all(&signing).unwrap();
        std::fs::write(signing.join("imported.p12"), b"KEEP-KEYSTORE").unwrap();
        std::fs::write(signing.join("imported.cer"), b"KEEP-CERT").unwrap();
        std::fs::write(signing.join("imported.p7b"), b"KEEP-PROFILE").unwrap();
        crate::state::store_imported_password("keep-secret").unwrap();
        let state = AppState::new(dir.clone());
        {
            let mut persisted = state.persisted.lock().unwrap();
            persisted.signing_source = Some("imported".into());
            persisted.imported_key_alias = Some("keep-alias".into());
            persisted.imported_key_fingerprint = Some("KEEPFP".into());
            persisted.imported_cert_expires_at = Some(9_999_999_999);
            persisted.profile_expires_at = Some(9_999_999_999);
        }
        state.save_persisted().unwrap();
        // 切换来源：不删除任何材料。
        switch_to_online_source_inner(&state).unwrap();
        assert_eq!(
            std::fs::read(signing.join("imported.p12")).unwrap(),
            b"KEEP-KEYSTORE"
        );
        assert_eq!(
            crate::state::load_imported_password().unwrap().as_deref(),
            Some("keep-secret")
        );
        let persisted = state.persisted.lock().unwrap();
        assert_eq!(persisted.signing_source, None);
        assert_eq!(persisted.imported_key_alias.as_deref(), Some("keep-alias"));
        assert_eq!(
            persisted.imported_key_fingerprint.as_deref(),
            Some("KEEPFP")
        );
        assert_eq!(persisted.imported_cert_expires_at, Some(9_999_999_999));
        drop(persisted);
        // 明确清除：文件与口令一起删除。
        clear_imported_signing_inner(&state).unwrap();
        assert!(!signing.join("imported.p12").exists());
        assert!(!signing.join("imported.cer").exists());
        assert!(!signing.join("imported.p7b").exists());
        assert_eq!(crate::state::load_imported_password().unwrap(), None);
        let persisted = state.persisted.lock().unwrap();
        assert_eq!(persisted.imported_key_alias, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P1-02 回归：历史版本缺少快照但留有在线到期记录时，视为归属未知，拒绝沿用。
    #[test]
    fn legacy_snapshot_missing_with_expiry_is_stale() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-identity-legacy-{nanos}"));
        let state = AppState::new(dir.clone());
        {
            let mut p = state.persisted.lock().unwrap();
            p.signing_source = Some("oauth".into());
            p.profile_expires_at = Some(9_999_999_999);
            p.agc_app_id = Some("test-app-id".into());
        }
        assert!(!online_account_matches(&state));
        assert!(!online_device_matches(&state, "udid-1"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// P1-02 回归：主体/凭据指纹、认证方式、appId、目标设备任一变化后拒绝沿用旧快照；
    /// 相同主体与应用仍可匹配，重置只撤销归属判断，不删除任何磁盘材料。
    #[test]
    fn identity_snapshot_gates_reuse() {
        let _keychain = crate::state::lock_test_keychain();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-identity-gate-{nanos}"));
        let state = AppState::new(dir.clone());
        let synthetic_sa =
            r#"{"keyId":"kid-1","subAccount":"sub-1","privateKey":"SYNTHETIC-NOT-A-REAL-KEY"}"#;
        crate::state::store_service_account_json(synthetic_sa).unwrap();
        {
            let mut p = state.persisted.lock().unwrap();
            p.auth_mode = Some("service_account".into());
            p.service_account_key_id = Some("kid-1".into());
            p.service_account_sub_account = Some("sub-1".into());
        }
        let tag = current_online_auth_tag(&state);
        assert!(
            tag.starts_with("sa:kid-1:sub-1:"),
            "unexpected tag shape: {tag}"
        );
        assert!(!tag.contains("unknown") && !tag.contains("SYNTHETIC"));
        assert!(online_snapshot(&state, &valid_test_device("udid-1"))
            .unwrap_err()
            .to_string()
            .contains("应用 ID"));
        {
            let mut p = state.persisted.lock().unwrap();
            p.signing_source = Some("oauth".into());
            p.profile_expires_at = Some(9_999_999_999);
            p.agc_app_id = Some("app-1".into());
            p.prepared_auth = Some(tag.clone());
            p.prepared_app_id = Some("app-1".into());
            p.prepared_device_udid = Some(crate::sign::sha256_hex(b"udid-1"));
        }
        assert!(online_account_matches(&state));
        assert!(online_device_matches(&state, "udid-1"));
        let snap_a = online_snapshot(&state, &valid_test_device("udid-1")).unwrap();
        assert_eq!(snap_a.principal, tag);
        assert_eq!(snap_a.app_id, "app-1");
        // 切换 appId：账号归属失效，设备项不受影响；实际命令快照拒绝缺少/错误的配置组合。
        state.persisted.lock().unwrap().agc_app_id = Some("app-2".into());
        assert!(!online_account_matches(&state));
        assert!(online_device_matches(&state, "udid-1"));
        // 恢复 appId、切换设备：设备哈希绑定失效。
        state.persisted.lock().unwrap().agc_app_id = Some("app-1".into());
        assert!(online_account_matches(&state));
        assert!(!online_device_matches(&state, "udid-2"));
        assert_ne!(
            snap_a.device_hash,
            online_snapshot(&state, &valid_test_device("udid-2"))
                .unwrap()
                .device_hash
        );
        // 同 keyId 重新导入不同私钥 JSON：凭据内容指纹变化，旧缓存主体不再匹配。
        crate::state::store_service_account_json(
            r#"{"keyId":"kid-1","subAccount":"sub-1","privateKey":"SYNTHETIC-ROTATED-KEY"}"#,
        )
        .unwrap();
        assert_ne!(current_online_auth_tag(&state), tag);
        assert!(!online_account_matches(&state));
        // 切换认证方式至 OAuth（仅合成 token，非真实凭据）：即使 keyId 相同也不沿用 SA 材料。
        crate::state::store_token(&crate::agc::OAuthToken {
            access_token: "synthetic-access-a".into(),
            refresh_token: Some("synthetic-refresh-a".into()),
            expires_at: 9_999_999_999,
            session_id: Some("synthetic-session-a".into()),
        })
        .unwrap();
        state.persisted.lock().unwrap().auth_mode = Some("oauth".into());
        assert!(current_online_auth_tag(&state).starts_with("oauth:"));
        assert_ne!(current_online_auth_tag(&state), tag);
        // 重置后：到期记录仍在，快照缺失，一律视为不一致。
        state.persisted.lock().unwrap().auth_mode = Some("service_account".into());
        crate::state::store_service_account_json(synthetic_sa).unwrap();
        assert!(online_account_matches(&state));
        reset_online_material_identity(&state);
        assert!(!online_account_matches(&state));
        assert!(!online_device_matches(&state, "udid-1"));
        crate::state::clear_token().unwrap();
        crate::state::clear_service_account_json().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oauth_session_identity_survives_token_rotation_and_separates_new_login() {
        use crate::agc::OAuthToken;
        let original = OAuthToken {
            access_token: "synthetic-access-one".into(),
            refresh_token: Some("synthetic-refresh-one".into()),
            expires_at: 1,
            session_id: Some("synthetic-session-one".into()),
        };
        // 官方续期可能同时轮换 access 与 refresh：同一登录会话的主体必须保持不变。
        let refreshed = OAuthToken {
            access_token: "synthetic-access-two".into(),
            refresh_token: Some("synthetic-refresh-two".into()),
            expires_at: 2,
            session_id: original.session_id.clone(),
        };
        let first = oauth_principal_tag("cid-1", &original);
        assert_eq!(first, oauth_principal_tag("cid-1", &refreshed));
        for secret in [
            "synthetic-access-one",
            "synthetic-refresh-one",
            "synthetic-session-one",
        ] {
            assert!(!first.contains(secret));
        }
        // 同一 clientId 再次授权/换号：新会话不复用旧材料。
        let new_login = OAuthToken {
            session_id: Some(crate::agc::new_oauth_session_id()),
            ..original.clone()
        };
        assert_ne!(first, oauth_principal_tag("cid-1", &new_login));
        assert_ne!(first, oauth_principal_tag("cid-2", &refreshed));
        // 未登录/无任何 token 不可形成可命中主体。
        let empty = OAuthToken {
            access_token: String::new(),
            refresh_token: None,
            expires_at: 0,
            session_id: None,
        };
        assert_eq!(oauth_principal_tag("cid-1", &empty), "oauth:unknown");
        // 历史记录（无会话字段）仍可读取并生成旧标签；下次读取/续期升级为会话标识。
        let legacy: OAuthToken = serde_json::from_str(
            r#"{"access_token":"synthetic-access-one","refresh_token":"synthetic-refresh-one","expires_at":1}"#,
        )
        .unwrap();
        assert!(legacy.session_id.is_none());
        assert!(oauth_principal_tag("cid-1", &legacy).starts_with("oauth:cid-1:"));
    }

    #[test]
    fn only_explicit_certificate_invalid_allows_rekey() {
        // 仅官方业务响应中明确的无歧义证书失效描述允许换证；传输/认证/服务器/
        // 配额/设备/应用/参数/Profile 类错误和未知错误绝不能触发密钥轮换。
        for err in [
            AppError::Agc {
                code: "CERT_REVOKED".into(),
                message: "certificate revoked".into(),
            },
            AppError::Agc {
                code: "11012005".into(),
                message: "调试证书已过期，请重新申请".into(),
            },
            AppError::Agc {
                code: "cert.expired".into(),
                message: "certificate has expired".into(),
            },
            AppError::Agc {
                code: "CERT_INVALID".into(),
                message: "certificate is invalid".into(),
            },
        ] {
            assert!(
                is_certificate_explicitly_invalid(&err),
                "should allow: {err}"
            );
        }
        for err in [
            AppError::Network("operation timed out".into()),
            AppError::Timeout {
                what: "AGC 请求".into(),
            },
            AppError::NotLoggedIn,
            AppError::OauthFailed("user cancelled".into()),
            AppError::CertQuotaFull,
            AppError::DeviceLimitReached,
            AppError::RegionRejected,
            AppError::SignFailed("certificate expired".into()),
            AppError::Agc {
                code: "500".into(),
                message: "certificate invalid".into(),
            },
            AppError::Agc {
                code: "401".into(),
                message: "certificate expired".into(),
            },
            AppError::Agc {
                code: "403".into(),
                message: "certificate revoked".into(),
            },
            AppError::Agc {
                code: "11013003".into(),
                message: "invalid appId for certificate".into(),
            },
            AppError::Agc {
                code: "11013004".into(),
                message: "invalid parameter: certificate bundle".into(),
            },
            AppError::Agc {
                code: "cert_quota".into(),
                message: "certificate quota limit exceeded".into(),
            },
            AppError::Agc {
                code: "cert_device".into(),
                message: "certificate invalid for device".into(),
            },
            AppError::Agc {
                code: "profile_invalid".into(),
                message: "certificate invalid for profile".into(),
            },
            AppError::Agc {
                code: "11013009".into(),
                message: "server error: certificate expired".into(),
            },
            AppError::Agc {
                code: "UNKNOWN_NEW".into(),
                message: "something went wrong".into(),
            },
        ] {
            assert!(
                !is_certificate_explicitly_invalid(&err),
                "must preserve old key: {err}"
            );
        }
    }

    const RESTORE_IMPORT_PW: &str = "restore-import-secret-pw";
    const RESTORE_ONLINE_PW: &str = "restore-online-secret-pw";
    const RESTORE_LEGACY_PW: &str = "restore-legacy-secret-pw";
    const RESTORE_DEVICE_UDID: &str = "restore-test-device-udid";

    struct RestoreMaterialFiles {
        keystore: std::path::PathBuf,
        csr: std::path::PathBuf,
        cert: std::path::PathBuf,
        profile: std::path::PathBuf,
    }

    fn restore_kt_available() -> bool {
        std::process::Command::new("keytool")
            .arg("-help")
            .output()
            .is_ok()
    }

    /// 为切回离线版本回归真实生成一套 EC 密钥与证书；Profile 为测试 CMS。
    fn restore_make_material_files(
        dir: &std::path::Path,
        alias: &str,
        password: &str,
        profile_not_after: i64,
    ) -> RestoreMaterialFiles {
        std::fs::create_dir_all(dir).unwrap();
        let keystore = dir.join(format!("{alias}.p12"));
        let cert = dir.join(format!("{alias}.cer"));
        let profile = dir.join(format!("{alias}.p7b"));
        let csr = dir.join(format!("{alias}.csr"));
        let generated = std::process::Command::new("keytool")
            .args([
                "-genkeypair",
                "-alias",
                alias,
                "-keyalg",
                "EC",
                "-groupname",
                "secp256r1",
                "-validity",
                "3650",
                "-keystore",
                keystore.to_str().unwrap(),
                "-storepass",
                password,
                "-storetype",
                "PKCS12",
                "-dname",
                "CN=T",
            ])
            .output()
            .unwrap();
        assert!(generated.status.success(), "keytool -genkeypair failed");
        let exported = std::process::Command::new("keytool")
            .args([
                "-exportcert",
                "-rfc",
                "-alias",
                alias,
                "-keystore",
                keystore.to_str().unwrap(),
                "-storepass",
                password,
                "-file",
                cert.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(exported.status.success(), "keytool -exportcert failed");
        let json = serde_json::json!({
            "type":"debug", "validity":{"not-before":1,"not-after":profile_not_after},
            "bundle-info":{"development-certificate":std::fs::read_to_string(&cert).unwrap()}
        }).to_string();
        std::fs::write(&profile, crate::sign::cms_wrap(json.as_bytes())).unwrap();
        std::fs::write(&csr, b"SYNTHETIC-TEST-CSR").unwrap();
        RestoreMaterialFiles {
            keystore,
            csr,
            cert,
            profile,
        }
    }

    fn restore_configure_online_identity(state: &AppState) {
        crate::state::store_service_account_json(
            r#"{"keyId":"restore-kid","subAccount":"restore-sub","privateKey":"SYNTHETIC-NOT-A-REAL-KEY"}"#,
        )
        .unwrap();
        {
            let mut persisted = state.persisted.lock().unwrap();
            persisted.auth_mode = Some("service_account".into());
            persisted.service_account_configured = true;
            persisted.service_account_key_id = Some("restore-kid".into());
            persisted.service_account_sub_account = Some("restore-sub".into());
            persisted.agc_app_id = Some("restore-app".into());
        }
        state.save_persisted().unwrap();
    }

    /// 提交一套真实可用的在线版本并切到在线来源，供失败回归验证在线仍可用。
    fn restore_commit_and_activate_online(
        state: &AppState,
        fixture_dir: &std::path::Path,
    ) -> crate::online_store::OnlineMeta {
        let now = now_unix();
        let files = restore_make_material_files(
            fixture_dir,
            KEY_ALIAS,
            RESTORE_ONLINE_PW,
            now + 365 * 86_400,
        );
        let profile_bytes = std::fs::read(&files.profile).unwrap();
        let profile_expires_at = crate::sign::validate_profile_bytes(&profile_bytes, now).unwrap();
        let check = crate::sign::verify_imported_keystore(
            &files.keystore,
            KEY_ALIAS,
            RESTORE_ONLINE_PW,
            &files.cert,
        )
        .unwrap();
        let snapshot = online_snapshot(state, &valid_test_device(RESTORE_DEVICE_UDID)).unwrap();
        let meta = crate::online_store::OnlineMeta {
            schema: 1,
            version: String::new(),
            cert_id: "restore-online-cert".into(),
            public_key_sha256: check.public_key_sha256,
            cert_not_after: check.not_after,
            profile_expires_at,
            verified: true,
            principal: snapshot.principal,
            auth_mode: snapshot.auth_mode,
            app_id: snapshot.app_id,
            device_udid: snapshot.device_hash,
            created_at: now,
        };
        let staged = crate::online_store::StagedOnline {
            keystore: files.keystore,
            csr: files.csr,
            cert: files.cert,
            profile: files.profile,
        };
        let committed = crate::online_store::commit_online_version(
            &state.signing_dir(),
            &staged,
            meta,
            RESTORE_ONLINE_PW,
            now,
            &|_| Ok(()),
        )
        .unwrap();
        let online_view = switch_to_online_source_inner(state).unwrap();
        assert_eq!(online_view.source, "oauth");
        let snapshot = online_snapshot(state, &valid_test_device(RESTORE_DEVICE_UDID)).unwrap();
        assert!(
            usable_online(state, &snapshot).unwrap().is_some(),
            "online fixture must be genuinely usable"
        );
        committed
    }

    fn restore_unique_dir(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "yopu-restore-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 真实导入版本 → 真实在线版本，返回临时目录、在线状态的 AppState 与两份元数据。
    fn restore_setup_fixture(
        label: &str,
    ) -> (
        std::path::PathBuf,
        AppState,
        crate::import_store::VersionMeta,
        crate::online_store::OnlineMeta,
    ) {
        let dir = restore_unique_dir(label);
        let state = AppState::new(dir.clone());
        restore_configure_online_identity(&state);
        let now = now_unix();
        let files = restore_make_material_files(
            &dir.join("fixture-import"),
            "restore-alias",
            RESTORE_IMPORT_PW,
            now + 180 * 86_400,
        );
        import_signing_materials_inner(
            &state,
            files.keystore.to_str().unwrap(),
            files.cert.to_str().unwrap(),
            files.profile.to_str().unwrap(),
            "restore-alias",
            RESTORE_IMPORT_PW,
        )
        .unwrap();
        let resolved = crate::import_store::resolve_imported(&state.signing_dir()).unwrap();
        let version = resolved.version.expect("import must be versioned");
        let saved_meta =
            crate::import_store::read_version_meta(&state.signing_dir(), &version).unwrap();
        let online = restore_commit_and_activate_online(&state, &dir.join("fixture-online"));
        (dir, state, saved_meta, online)
    }

    fn restore_clear_test_keychain(imported_version: &str, online_version: &str) {
        let _ = crate::state::clear_imported_password_for(imported_version);
        let _ = crate::state::clear_imported_password();
        let _ = crate::state::clear_online_key_password_for(online_version);
        let _ = crate::state::clear_service_account_json();
        let _ = crate::state::clear_token();
    }

    fn assert_restore_online_intact(
        state: &AppState,
        online: &crate::online_store::OnlineMeta,
        baseline_persisted: &serde_json::Value,
        context: &str,
    ) {
        let persisted_json = serde_json::to_value(&*state.persisted.lock().unwrap()).unwrap();
        assert_eq!(
            &persisted_json, baseline_persisted,
            "{context}: 失败必须保持切换前的在线持久化状态完全不变"
        );
        let persisted = state.persisted.lock().unwrap().clone();
        assert_eq!(
            persisted.signing_source.as_deref(),
            Some("oauth"),
            "{context}"
        );
        assert_eq!(
            persisted.online_version.as_deref(),
            Some(online.version.as_str()),
            "{context}"
        );
        assert_eq!(
            crate::online_store::read_online_meta(&state.signing_dir()).as_ref(),
            Some(online),
            "{context}"
        );
        assert_eq!(
            crate::state::load_online_key_password_for(&online.version)
                .unwrap()
                .as_deref(),
            Some(RESTORE_ONLINE_PW),
            "{context}: 在线口令不得被改动或删除"
        );
        let snapshot = online_snapshot(state, &valid_test_device(RESTORE_DEVICE_UDID)).unwrap();
        assert!(
            usable_online(state, &snapshot).unwrap().is_some(),
            "{context}: 在线材料在失败后仍必须可通过校验"
        );
    }

    /// 回归：导入版本 → 在线 → 模拟重启 → 直接选择已保存离线版本，无需原文件。
    /// 成功后响应、持久化与磁盘材料/口令一致，在线材料保留，重启仍保持离线来源。
    #[test]
    fn restore_imported_version_after_restart_and_keep_online_materials() {
        let _keychain = crate::state::lock_test_keychain();
        if !restore_kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let _ = crate::state::clear_imported_password();
        let _ = crate::state::clear_service_account_json();
        let _ = crate::state::clear_token();
        let (dir, state, saved_meta, online) = restore_setup_fixture("success");
        let version = saved_meta.version.clone();
        let signing_home = state.signing_dir();
        let resolved_before = crate::import_store::resolve_imported(&signing_home).unwrap();
        let keystore_before = std::fs::read(&resolved_before.keystore).unwrap();
        let cert_before = std::fs::read(&resolved_before.cert).unwrap();
        let profile_before = std::fs::read(&resolved_before.profile).unwrap();
        // 在线激活后，导入版本仍在但来源为在线。
        {
            let persisted = state.persisted.lock().unwrap();
            assert_eq!(persisted.signing_source.as_deref(), Some("oauth"));
            assert_eq!(
                persisted.imported_version.as_deref(),
                Some(version.as_str())
            );
        }
        drop(state);

        let restarted = AppState::new(dir.clone());
        {
            let persisted = restarted.persisted.lock().unwrap();
            assert_eq!(persisted.signing_source.as_deref(), Some("oauth"));
            assert_eq!(
                persisted.imported_version.as_deref(),
                Some(version.as_str())
            );
        }
        let candidate = saved_imported_version(&restarted)
            .unwrap()
            .expect("重启后应能从磁盘发现已保存离线版本");
        assert_eq!(candidate.version.as_deref(), Some(version.as_str()));
        assert_eq!(candidate.alias.as_deref(), Some("restore-alias"));
        assert_eq!(
            candidate.profile_expires_at,
            Some(saved_meta.profile_expires_at)
        );
        assert!(!candidate.legacy);

        // 前端只传后端列出的版本号；后端独立读取磁盘并复核。
        let selected = candidate.version.clone().unwrap();
        let view = switch_to_imported_source_inner(&restarted, Some(selected.clone())).unwrap();
        let resolved_after =
            crate::import_store::resolve_imported(&restarted.signing_dir()).unwrap();
        assert_eq!(resolved_after.version.as_deref(), Some(selected.as_str()));
        assert_eq!(view.material.source, "imported");
        assert_eq!(
            view.material.cert_path,
            resolved_after.cert.to_string_lossy()
        );
        assert_eq!(
            view.material.profile_path,
            resolved_after.profile.to_string_lossy()
        );
        assert_eq!(
            view.material.profile_expires_at,
            saved_meta.profile_expires_at
        );
        assert!(!view.material.verified);
        assert_eq!(view.renewal.source, "imported");
        assert_eq!(
            view.renewal.profile_expires_at,
            Some(saved_meta.profile_expires_at)
        );
        assert!(!view.renewal.needs_renewal);
        {
            let persisted = restarted.persisted.lock().unwrap();
            assert_eq!(persisted.signing_source.as_deref(), Some("imported"));
            assert_eq!(
                persisted.imported_version.as_deref(),
                Some(selected.as_str())
            );
            assert_eq!(
                persisted.imported_key_alias.as_deref(),
                Some("restore-alias")
            );
            assert_eq!(
                persisted.imported_key_fingerprint.as_deref(),
                Some(saved_meta.public_key_sha256.as_str())
            );
            assert_eq!(
                persisted.imported_cert_expires_at,
                Some(saved_meta.cert_not_after)
            );
            assert_eq!(
                persisted.imported_profile_expires_at,
                Some(saved_meta.profile_expires_at)
            );
            assert!(!persisted.imported_verified);
            assert_eq!(persisted.prepared_auth, None);
            assert_eq!(persisted.prepared_app_id, None);
            assert_eq!(persisted.prepared_device_udid, None);
            // 在线字段保留，未被离线切换清除。
            assert_eq!(
                persisted.online_version.as_deref(),
                Some(online.version.as_str())
            );
            assert_eq!(
                persisted.online_cert_fingerprint.as_deref(),
                Some(online.public_key_sha256.as_str())
            );
            assert_eq!(
                persisted.online_profile_expires_at,
                Some(online.profile_expires_at)
            );
            assert_eq!(persisted.agc_app_id.as_deref(), Some("restore-app"));
        }
        // 文件与口令原样保留；在线材料也仍真实可用。
        assert_eq!(
            std::fs::read(&resolved_after.keystore).unwrap(),
            keystore_before
        );
        assert_eq!(std::fs::read(&resolved_after.cert).unwrap(), cert_before);
        assert_eq!(
            std::fs::read(&resolved_after.profile).unwrap(),
            profile_before
        );
        assert_eq!(
            crate::state::load_imported_password_for(&selected)
                .unwrap()
                .as_deref(),
            Some(RESTORE_IMPORT_PW)
        );
        assert_eq!(
            crate::state::load_online_key_password_for(&online.version)
                .unwrap()
                .as_deref(),
            Some(RESTORE_ONLINE_PW)
        );
        let snapshot =
            online_snapshot(&restarted, &valid_test_device(RESTORE_DEVICE_UDID)).unwrap();
        assert!(usable_online(&restarted, &snapshot).unwrap().is_some());
        let renewal = renewal_view(&restarted).unwrap();
        assert_eq!(renewal.source, "imported");
        assert_eq!(
            renewal.profile_expires_at,
            Some(saved_meta.profile_expires_at)
        );
        // 以恢复后的持久化别名/口令复核同一套签名材料，确认签名实际使用的输入有效。
        let (restored_alias, restored_version) = {
            let persisted = restarted.persisted.lock().unwrap();
            (
                persisted.imported_key_alias.clone().unwrap(),
                persisted.imported_version.clone().unwrap(),
            )
        };
        let restored_password = crate::state::load_imported_password_for(&restored_version)
            .unwrap()
            .unwrap();
        let checked = crate::sign::validate_materials_for_use(
            &SigningPaths {
                keystore: resolved_after.keystore.clone(),
                csr: resolved_after
                    .keystore
                    .parent()
                    .unwrap()
                    .join("imported.csr"),
                cert: resolved_after.cert.clone(),
                profile: resolved_after.profile.clone(),
                dir: resolved_after.keystore.parent().unwrap().to_path_buf(),
            },
            &restored_alias,
            &restored_password,
            now_unix(),
        )
        .unwrap();
        assert_eq!(checked.public_key_sha256, saved_meta.public_key_sha256);
        // 切回离线后再模拟重启：来源仍为 imported，元数据不被对账改回在线。
        let restarted_again = AppState::new(dir.clone());
        {
            let persisted = restarted_again.persisted.lock().unwrap();
            assert_eq!(persisted.signing_source.as_deref(), Some("imported"));
            assert_eq!(
                persisted.imported_version.as_deref(),
                Some(selected.as_str())
            );
            assert_eq!(
                persisted.imported_key_alias.as_deref(),
                Some("restore-alias")
            );
        }
        restore_clear_test_keychain(&selected, &online.version);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：口令错误/缺失、证书/密钥库/Profile 损坏或过期、元数据不匹配、
    /// 版本参数不匹配等失败均不破坏当前在线状态、在线材料/口令或离线保存材料。
    #[test]
    fn restore_imported_failures_keep_online_usable_and_materials_recoverable() {
        let _keychain = crate::state::lock_test_keychain();
        if !restore_kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let _ = crate::state::clear_imported_password();
        let _ = crate::state::clear_service_account_json();
        let _ = crate::state::clear_token();
        let (dir, state, saved_meta, online) = restore_setup_fixture("failures");
        let version = saved_meta.version.clone();
        let baseline = serde_json::to_value(&*state.persisted.lock().unwrap()).unwrap();
        let resolved = crate::import_store::resolve_imported(&state.signing_dir()).unwrap();
        let cert_original = std::fs::read(&resolved.cert).unwrap();
        let profile_original = std::fs::read(&resolved.profile).unwrap();
        let keystore_original = std::fs::read(&resolved.keystore).unwrap();
        let restored_dir = resolved.keystore.parent().unwrap().to_path_buf();
        let meta_path = restored_dir.join("meta.json");
        let meta_original = std::fs::read(&meta_path).unwrap();

        // 0) 错误/缺失版本参数在任何材料修改前即拒绝；legacy None 不可选择版本化材料。
        for wrong in [Some("v-not-the-saved-version".to_string()), None] {
            let err = switch_to_imported_source_inner(&state, wrong)
                .expect_err("wrong version must be rejected");
            let msg = err.to_string();
            assert!(msg.contains("无法切回已保存的离线版本"), "{msg}");
            assert!(msg.contains("不是当前保存的离线版本"), "{msg}");
            assert_restore_online_intact(&state, &online, &baseline, "wrong version");
        }

        // 1) 口令错误：拒绝、在线仍可用、错误口令与离线材料均保留。
        crate::state::store_imported_password_for(&version, "WRONG-restore-password").unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("wrong password must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("无法切回已保存的离线版本"), "{msg}");
        assert!(msg.contains("口令、私钥或证书校验失败"), "{msg}");
        assert!(
            !msg.contains("WRONG-restore-password"),
            "error leaked password: {msg}"
        );
        assert!(
            !msg.contains(RESTORE_IMPORT_PW),
            "error leaked password: {msg}"
        );
        assert!(
            !msg.contains(RESTORE_ONLINE_PW),
            "error leaked password: {msg}"
        );
        assert_restore_online_intact(&state, &online, &baseline, "wrong password");
        assert_eq!(resolved.cert, restored_dir.join("cert.cer"));
        assert!(
            resolved.keystore.is_file() && resolved.cert.is_file() && resolved.profile.is_file()
        );
        assert_eq!(
            crate::state::load_imported_password_for(&version)
                .unwrap()
                .as_deref(),
            Some("WRONG-restore-password"),
            "失败不得删除或覆盖已有钥匙串条目"
        );
        crate::state::store_imported_password_for(&version, RESTORE_IMPORT_PW).unwrap();

        // 2) 口令条目缺失。
        crate::state::clear_imported_password_for(&version).unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("missing password must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("未找到已保存的离线版本钥匙串口令"), "{msg}");
        assert_restore_online_intact(&state, &online, &baseline, "missing password");
        crate::state::store_imported_password_for(&version, RESTORE_IMPORT_PW).unwrap();

        // 3) 证书损坏。
        std::fs::write(&resolved.cert, b"BROKEN-CERTIFICATE").unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("broken cert must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("口令、私钥或证书校验失败"), "{msg}");
        assert_restore_online_intact(&state, &online, &baseline, "broken cert");
        assert_eq!(
            std::fs::read(&resolved.cert).unwrap(),
            b"BROKEN-CERTIFICATE"
        );
        std::fs::write(&resolved.cert, &cert_original).unwrap();

        // 4) Profile 不可解析。
        std::fs::write(&resolved.profile, b"BROKEN-PROFILE").unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("broken profile must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("Profile 无法解析或已过期"), "{msg}");
        assert_restore_online_intact(&state, &online, &baseline, "broken profile");
        assert_eq!(std::fs::read(&resolved.profile).unwrap(), b"BROKEN-PROFILE");
        std::fs::write(&resolved.profile, &profile_original).unwrap();

        // 5) Profile 已过期（结构有效但有效期早于当前时间）。
        let expired_profile = crate::sign::cms_wrap(
            format!("{{\"validity\":{{\"not-after\":{}}}}}", now_unix() - 60).as_bytes(),
        );
        std::fs::write(&resolved.profile, &expired_profile).unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("expired profile must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("Profile 无法解析或已过期"), "{msg}");
        assert_restore_online_intact(&state, &online, &baseline, "expired profile");
        std::fs::write(&resolved.profile, &profile_original).unwrap();

        // 6) 密钥库损坏。
        std::fs::write(&resolved.keystore, b"BROKEN-KEYSTORE").unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("broken keystore must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("口令、私钥或证书校验失败"), "{msg}");
        assert_restore_online_intact(&state, &online, &baseline, "broken keystore");
        assert_eq!(
            std::fs::read(&resolved.keystore).unwrap(),
            b"BROKEN-KEYSTORE"
        );
        std::fs::write(&resolved.keystore, &keystore_original).unwrap();

        // 7) 版本元数据与真实材料不一致（Profile 到期被篡改）。
        let mut tampered: crate::import_store::VersionMeta =
            serde_json::from_slice(&meta_original).unwrap();
        tampered.profile_expires_at += 1;
        std::fs::write(&meta_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("metadata mismatch must be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains("版本元数据记录的 Profile 有效期与 Profile 不一致"),
            "{msg}"
        );
        assert_restore_online_intact(&state, &online, &baseline, "metadata mismatch");
        std::fs::write(&meta_path, &meta_original).unwrap();

        // 8) 元数据损坏。
        std::fs::write(&meta_path, b"{not-json").unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("broken metadata must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("离线版本的元数据缺失或已损坏"), "{msg}");
        assert_restore_online_intact(&state, &online, &baseline, "broken metadata");
        std::fs::write(&meta_path, &meta_original).unwrap();

        // 全部修复后无需重新选原文件，离线版本可恢复；在线材料仍在。
        let view = switch_to_imported_source_inner(&state, Some(version.clone())).unwrap();
        assert_eq!(view.material.source, "imported");
        assert_eq!(
            state.persisted.lock().unwrap().signing_source.as_deref(),
            Some("imported")
        );
        assert!(usable_online(
            &state,
            &online_snapshot(&state, &valid_test_device(RESTORE_DEVICE_UDID)).unwrap()
        )
        .unwrap()
        .is_some());

        restore_clear_test_keychain(&version, &online.version);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 回归：来源状态持久化失败时内存回滚到在线，在线仍可用，修复后重试成功。
    #[test]
    fn restore_imported_persist_failure_rolls_back_to_online() {
        let _keychain = crate::state::lock_test_keychain();
        if !restore_kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let _ = crate::state::clear_imported_password();
        let _ = crate::state::clear_service_account_json();
        let _ = crate::state::clear_token();
        let (dir, state, saved_meta, online) = restore_setup_fixture("persist-fail");
        let version = saved_meta.version.clone();
        let baseline = serde_json::to_value(&*state.persisted.lock().unwrap()).unwrap();
        let state_path = dir.join("state.json");
        let backup = dir.join("state.backup");
        assert!(state_path.is_file());
        std::fs::rename(&state_path, &backup).unwrap();
        // 以非空目录占住 state.json，使原子重命名持久化失败；不改材料与口令。
        std::fs::create_dir(&state_path).unwrap();
        std::fs::write(state_path.join("occupied"), b"not-a-state-file").unwrap();
        let err = switch_to_imported_source_inner(&state, Some(version.clone()))
            .expect_err("persist failure must roll back");
        let msg = err.to_string();
        assert!(msg.contains("无法切回已保存的离线版本"), "{msg}");
        assert!(msg.contains("保存来源状态失败"), "{msg}");
        assert_restore_online_intact(&state, &online, &baseline, "persist failure");
        assert!(std::fs::read(resolved_keystore_for_test(&state)).is_ok());
        std::fs::remove_dir_all(&state_path).unwrap();
        std::fs::rename(&backup, &state_path).unwrap();
        // 持久化恢复后同一已保存版本可以切回，证明失败没有损坏材料或口令。
        let view = switch_to_imported_source_inner(&state, Some(version.clone())).unwrap();
        assert_eq!(view.material.source, "imported");
        assert_eq!(
            state.persisted.lock().unwrap().signing_source.as_deref(),
            Some("imported")
        );
        restore_clear_test_keychain(&version, &online.version);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn resolved_keystore_for_test(state: &AppState) -> std::path::PathBuf {
        crate::import_store::resolve_imported(&state.signing_dir())
            .expect("imported version must remain")
            .keystore
    }

    /// 历史兼容：仅遗留 signing/imported.* 与旧口令条目、没有版本目录时，
    /// 仍可直接切回；验证后写回指纹与到期字段，失败时在线保持可用。
    #[test]
    fn restore_legacy_imported_materials_without_reselecting_files() {
        let _keychain = crate::state::lock_test_keychain();
        if !restore_kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let _ = crate::state::clear_imported_password();
        let _ = crate::state::clear_service_account_json();
        let _ = crate::state::clear_token();
        let dir = restore_unique_dir("legacy");
        let state = AppState::new(dir.clone());
        restore_configure_online_identity(&state);
        let now = now_unix();
        let files = restore_make_material_files(
            &dir.join("fixture-legacy"),
            "legacy-alias",
            RESTORE_LEGACY_PW,
            now + 120 * 86_400,
        );
        let profile_expires_at =
            crate::sign::validate_profile_bytes(&std::fs::read(&files.profile).unwrap(), now)
                .unwrap();
        let check = crate::sign::verify_imported_keystore(
            &files.keystore,
            "legacy-alias",
            RESTORE_LEGACY_PW,
            &files.cert,
        )
        .unwrap();
        let signing = state.signing_dir();
        std::fs::create_dir_all(&signing).unwrap();
        std::fs::copy(&files.keystore, signing.join("imported.p12")).unwrap();
        std::fs::copy(&files.cert, signing.join("imported.cer")).unwrap();
        std::fs::copy(&files.profile, signing.join("imported.p7b")).unwrap();
        crate::state::store_imported_password(RESTORE_LEGACY_PW).unwrap();
        {
            let mut persisted = state.persisted.lock().unwrap();
            persisted.imported_key_alias = Some("legacy-alias".into());
            persisted.imported_profile_expires_at = Some(profile_expires_at);
            persisted.imported_version = Some("stale-legacy-version-marker".into());
        }
        state.save_persisted().unwrap();
        let online = restore_commit_and_activate_online(&state, &dir.join("fixture-online"));
        let baseline = serde_json::to_value(&*state.persisted.lock().unwrap()).unwrap();
        let candidate = saved_imported_version(&state)
            .unwrap()
            .expect("legacy materials must be discoverable");
        assert_eq!(candidate.version, None);
        assert!(candidate.legacy);
        assert_eq!(candidate.alias.as_deref(), Some("legacy-alias"));
        assert_eq!(candidate.profile_expires_at, Some(profile_expires_at));

        // 旧口令条目错误：不切来源，在线仍可用。
        crate::state::store_imported_password("WRONG-legacy-password").unwrap();
        let err = switch_to_imported_source_inner(&state, None)
            .expect_err("wrong legacy password must be rejected");
        assert!(err.to_string().contains("口令、私钥或证书校验失败"));
        assert!(!err.to_string().contains("WRONG-legacy-password"));
        assert_restore_online_intact(&state, &online, &baseline, "legacy wrong password");
        crate::state::store_imported_password(RESTORE_LEGACY_PW).unwrap();

        let view = switch_to_imported_source_inner(&state, None).unwrap();
        assert_eq!(view.material.source, "imported");
        assert_eq!(
            view.material.cert_path,
            signing.join("imported.cer").to_string_lossy()
        );
        assert_eq!(
            view.material.profile_path,
            signing.join("imported.p7b").to_string_lossy()
        );
        assert_eq!(view.material.profile_expires_at, profile_expires_at);
        assert_eq!(view.renewal.source, "imported");
        assert_eq!(view.renewal.profile_expires_at, Some(profile_expires_at));
        {
            let persisted = state.persisted.lock().unwrap();
            assert_eq!(persisted.signing_source.as_deref(), Some("imported"));
            assert_eq!(persisted.imported_version, None);
            assert_eq!(
                persisted.imported_key_alias.as_deref(),
                Some("legacy-alias")
            );
            assert_eq!(
                persisted.imported_key_fingerprint.as_deref(),
                Some(check.public_key_sha256.as_str())
            );
            assert_eq!(persisted.imported_cert_expires_at, Some(check.not_after));
            assert_eq!(
                persisted.imported_profile_expires_at,
                Some(profile_expires_at)
            );
            assert!(!persisted.imported_verified);
            assert_eq!(persisted.prepared_auth, None);
        }
        assert!(signing.join("imported.p12").is_file());
        assert!(signing.join("imported.cer").is_file());
        assert!(signing.join("imported.p7b").is_file());
        assert_eq!(
            crate::state::load_imported_password().unwrap().as_deref(),
            Some(RESTORE_LEGACY_PW)
        );
        assert!(usable_online(
            &state,
            &online_snapshot(&state, &valid_test_device(RESTORE_DEVICE_UDID)).unwrap()
        )
        .unwrap()
        .is_some());
        // 重启后仍识别为离线来源；legacy 版本标记保持为空。
        let restarted = AppState::new(dir.clone());
        {
            let persisted = restarted.persisted.lock().unwrap();
            assert_eq!(persisted.signing_source.as_deref(), Some("imported"));
            assert_eq!(persisted.imported_version, None);
            assert_eq!(
                persisted.imported_key_alias.as_deref(),
                Some("legacy-alias")
            );
        }
        assert!(saved_imported_version(&restarted).unwrap().unwrap().legacy);
        restore_clear_test_keychain("none", &online.version);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn valid_test_device(udid: &str) -> DeviceInfo {
        DeviceInfo {
            target: "192.0.2.10:5555".into(),
            udid: udid.into(),
            model: "SYNTHETIC-DEVICE".into(),
            os_version: "TEST".into(),
            connection: "wireless".into(),
        }
    }
}
