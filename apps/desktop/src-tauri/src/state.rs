//! 会话状态与本地持久化。
//!
//! - OAuth token 存系统钥匙串（macOS Keychain / Windows 凭据管理器 /
//!   Linux Secret Service），通过 keyring crate 访问，绝不明文落盘。
//! - 非敏感状态（Profile 到期时间、实名标志、工具路径）存应用数据目录
//!   的 JSON 文件，用于续期提醒。

use crate::agc::OAuthToken;
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

const KEYRING_SERVICE: &str = "com.youpu.helper";
const KEYRING_USER: &str = "huawei-oauth-token";
const KEYRING_IMPORTED_KEY_PASSWORD: &str = "imported-keystore-password";
const KEYRING_OAUTH_CLIENT_SECRET: &str = "oauth-client-secret";
const KEYRING_SERVICE_ACCOUNT: &str = "agc-service-account-key";

/// 非敏感持久化状态
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    pub profile_expires_at: Option<i64>,
    pub verified: bool,
    pub hdc_path: Option<String>,
    pub sign_tool_path: Option<String>,
    /// 开源发行版不内置 OAuth 应用标识，由使用者配置。
    pub oauth_client_id: Option<String>,
    pub oauth_redirect_uri: Option<String>,
    /// 签名材料来源："oauth"（华为账号自动申请）或 "imported"（导入 DevEco 生成的 p12/cer/p7b）
    pub signing_source: Option<String>,
    /// 导入的 p12 密钥别名（非秘密）
    pub imported_key_alias: Option<String>,
    /// AGC Service Account 凭据（私钥只存系统钥匙串，这里只保存非敏感账号标识）
    pub service_account_configured: bool,
    /// Service Account 凭据中的 key_id / sub_account（非秘密，用于界面展示）
    pub service_account_key_id: Option<String>,
    pub service_account_sub_account: Option<String>,
    /// AGC 应用 ID，官方 Connect API 申请调试 Profile 时需要
    pub agc_app_id: Option<String>,
    /// 认证方式："oauth"（默认）或 "service_account"
    pub auth_mode: Option<String>,
}

pub struct AppState {
    pub persisted: Mutex<PersistedState>,
    pub data_dir: PathBuf,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let persisted = load_persisted(&data_dir).unwrap_or_default();
        Self {
            persisted: Mutex::new(persisted),
            data_dir,
        }
    }

    pub fn signing_dir(&self) -> PathBuf {
        self.data_dir.join("signing")
    }

    pub fn save_persisted(&self) -> AppResult<()> {
        let state = self
            .persisted
            .lock()
            .map_err(|_| AppError::Other("内部状态锁异常".into()))?;
        std::fs::create_dir_all(&self.data_dir)?;
        let text = serde_json::to_string_pretty(&*state)
            .map_err(|e| AppError::Other(format!("状态序列化失败：{e}")))?;
        std::fs::write(state_file(&self.data_dir), text)?;
        Ok(())
    }
}

fn state_file(data_dir: &PathBuf) -> PathBuf {
    data_dir.join("state.json")
}

fn load_persisted(data_dir: &PathBuf) -> AppResult<PersistedState> {
    let file = state_file(data_dir);
    if !file.is_file() {
        return Ok(PersistedState::default());
    }
    let text = std::fs::read_to_string(&file)?;
    // 状态文件损坏时回退默认值，不阻塞启动
    Ok(serde_json::from_str(&text).unwrap_or_default())
}

/// 把 token 存入系统钥匙串。
pub fn store_token(token: &OAuthToken) -> AppResult<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    let text = serde_json::to_string(token)
        .map_err(|e| AppError::Other(format!("token 序列化失败：{e}")))?;
    entry
        .set_password(&text)
        .map_err(|e| AppError::Keyring(e.to_string()))
}

/// 从系统钥匙串读 token；已过期也返回，供 refresh_token 自动续期使用。
pub fn load_raw_token() -> AppResult<Option<OAuthToken>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.get_password() {
        Ok(text) => {
            let token: OAuthToken = serde_json::from_str(&text)
                .map_err(|e| AppError::Keyring(format!("钥匙串中 token 损坏：{e}")))?;
            Ok(Some(token))
        }
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

/// 从系统钥匙串读 token；不存在或已过期返回 None（只读场景）。
pub fn load_token() -> AppResult<Option<OAuthToken>> {
    Ok(load_raw_token()?.filter(|token| token.expires_at > crate::agc::now_unix()))
}

/// 保存/读取导入的 p12 密钥库口令，只存系统钥匙串，不明文落盘。
pub fn store_imported_password(password: &str) -> AppResult<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_IMPORTED_KEY_PASSWORD)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    entry
        .set_password(password)
        .map_err(|e| AppError::Keyring(e.to_string()))
}

pub fn load_imported_password() -> AppResult<Option<String>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_IMPORTED_KEY_PASSWORD)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.get_password() {
        Ok(password) => Ok(Some(password)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

pub fn clear_imported_password() -> AppResult<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_IMPORTED_KEY_PASSWORD)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}


/// 保存/读取/清除 OAuth client_secret（refresh_token 续期时华为要求提供）。
pub fn store_oauth_client_secret(secret: &str) -> AppResult<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_OAUTH_CLIENT_SECRET)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    entry
        .set_password(secret)
        .map_err(|e| AppError::Keyring(e.to_string()))
}

pub fn load_oauth_client_secret() -> AppResult<Option<String>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_OAUTH_CLIENT_SECRET)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.get_password() {
        Ok(secret) => Ok(Some(secret)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

pub fn clear_oauth_client_secret() -> AppResult<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_OAUTH_CLIENT_SECRET)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

/// 保存/读取 AGC Service Account 凭据（完整 JSON 含私钥，只存系统钥匙串）。
pub fn store_service_account_json(json: &str) -> AppResult<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SERVICE_ACCOUNT)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    entry
        .set_password(json)
        .map_err(|e| AppError::Keyring(e.to_string()))
}

pub fn load_service_account_json() -> AppResult<Option<String>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SERVICE_ACCOUNT)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.get_password() {
        Ok(json) => Ok(Some(json)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

pub fn clear_service_account_json() -> AppResult<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SERVICE_ACCOUNT)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

/// 退出登录：删除钥匙串中的 token。
pub fn clear_token() -> AppResult<()> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

/// 续期判断：剩余天数与是否需要续期（提前 7 天提醒；14 天有效期的
/// 未实名 Profile 提前 3 天，避免一申请就告警）。
pub fn renewal_status(expires_at: Option<i64>, verified: bool, now: i64) -> (Option<i64>, bool) {
    match expires_at {
        None => (None, false),
        Some(exp) => {
            let days_left = (exp - now).div_euclid(86_400);
            let threshold = if verified { 7 } else { 3 };
            (Some(days_left), days_left <= threshold)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_verified_threshold() {
        let now = 1_700_000_000;
        // 还剩 30 天：不提醒
        let (_, need) = renewal_status(Some(now + 30 * 86_400), true, now);
        assert!(!need);
        // 还剩 5 天：提醒
        let (days, need) = renewal_status(Some(now + 5 * 86_400), true, now);
        assert_eq!(days, Some(5));
        assert!(need);
        // 已过期：提醒
        let (_, need) = renewal_status(Some(now - 86_400), true, now);
        assert!(need);
    }

    #[test]
    fn renewal_unverified_threshold() {
        let now = 1_700_000_000;
        // 未实名刚申请（14 天）：不提醒
        let (_, need) = renewal_status(Some(now + 14 * 86_400), false, now);
        assert!(!need);
        // 还剩 2 天：提醒
        let (_, need) = renewal_status(Some(now + 2 * 86_400), false, now);
        assert!(need);
    }

    #[test]
    fn renewal_none() {
        let (days, need) = renewal_status(None, true, 0);
        assert_eq!(days, None);
        assert!(!need);
    }
}
