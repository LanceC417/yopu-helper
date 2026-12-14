//! Tauri commands：前端四步向导与后端模块之间的唯一入口。

use crate::agc::{now_unix, AgcClient};
use crate::error::{AppError, AppResult};
use crate::hap::{parse_hap as parse_hap_file, HapInfo};
use crate::hdc::{DeviceInfo, HdcClient};
use crate::sign::{signed_output_path, SignTool, SigningPaths};
use crate::state::{load_token, renewal_status, store_token, AppState};
use serde::Serialize;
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
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RenewalStatus {
    pub profile_expires_at: Option<i64>,
    pub days_left: Option<i64>,
    pub needs_renewal: bool,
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
    let configured = override_path.or_else(|| {
        state
            .persisted
            .lock()
            .ok()
            .and_then(|s| s.hdc_path.clone())
    });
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

/// 第 1 步：发现已连接设备。
#[tauri::command]
pub async fn discover_devices(
    state: State<'_, AppState>,
    hdc_path: Option<String>,
) -> AppResult<Vec<DeviceInfo>> {
    let hdc = hdc_client(&state, hdc_path)?;
    hdc.list_devices().await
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

/// 第 2 步：在系统浏览器打开华为 OAuth 授权页。
#[tauri::command]
pub fn open_oauth_page(app: AppHandle) -> AppResult<()> {
    use tauri_plugin_opener::OpenerExt;
    let url = AgcClient::new()?.authorize_url();
    app.opener()
        .open_url(url, None::<&str>)
        .map_err(|e| AppError::Other(format!("无法在系统浏览器中打开登录页：{e}")))?;
    Ok(())
}

/// 第 2 步：用授权 code 换 token 并存入系统钥匙串。
#[tauri::command]
pub async fn exchange_oauth_code(code: String) -> AppResult<()> {
    let client = AgcClient::new()?;
    let token = client.exchange_code(&code).await?;
    store_token(&token)
}

/// 是否已有有效登录态。
#[tauri::command]
pub fn has_session() -> AppResult<bool> {
    Ok(load_token()?.is_some())
}

/// 第 2 步：注册设备 → 本地生成 CSR → 申请调试证书 → 申请 Profile。
/// 证书与 Profile 落盘到应用数据目录 signing/ 下。
#[tauri::command]
pub async fn prepare_signing(
    state: State<'_, AppState>,
    device: DeviceInfo,
) -> AppResult<SigningMaterial> {
    let token = load_token()?.ok_or(AppError::NotLoggedIn)?;
    let client = AgcClient::new()?;
    let tool = sign_tool(&state)?;
    let paths = SigningPaths::in_dir(state.signing_dir());
    paths.ensure_dir()?;

    // 1) 注册设备（重复注册的幂等行为待真机验证，见 agc.rs）
    client
        .register_device(&token, &device.udid, &device.model)
        .await?;

    // 2) 本地密钥对 + CSR
    let csr = tool
        .ensure_keypair_and_csr(&paths, KEY_ALIAS, KEY_PASSWORD)
        .await?;

    // 3) 申请调试证书并落盘
    let cert = client.request_debug_cert(&token, &csr).await?;
    std::fs::write(&paths.cert, &cert.cert_content)?;

    // 4) 申请 Profile（bundleName 先用通配占位，见下方 TODO）
    // TODO(真机验证): 调试 Profile 是否绑定具体 bundleName。
    // 若绑定，需把申请 Profile 推迟到选包之后（第 3 步后）按包名申请；
    // 若可通配，此处保持现状。真机验证后二选一并删除本注释。
    let profile = client
        .request_debug_profile(
            &token,
            &cert.cert_id,
            std::slice::from_ref(&device.udid),
            "*",
        )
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
    }
    state.save_persisted()?;

    Ok(SigningMaterial {
        cert_path: paths.cert.to_string_lossy().to_string(),
        profile_path: paths.profile.to_string_lossy().to_string(),
        profile_expires_at: profile.expires_at,
        verified: profile.verified,
    })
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
    if load_token()?.is_none() {
        return Err(AppError::NotLoggedIn);
    }
    let paths = SigningPaths::in_dir(state.signing_dir());
    let tool = sign_tool(&state)?;
    let out_path = signed_output_path(&hap_path);

    emit_progress(&app, "sign", 20, "正在签名…");
    tool.sign_hap(&paths, KEY_ALIAS, KEY_PASSWORD, &hap_path, &out_path)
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
    let (expires_at, verified) = {
        let persisted = state
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        (persisted.profile_expires_at, persisted.verified)
    };
    let (days_left, needs_renewal) = renewal_status(expires_at, verified, now_unix());
    Ok(RenewalStatus {
        profile_expires_at: expires_at,
        days_left,
        needs_renewal,
    })
}
