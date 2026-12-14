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

/// 非敏感持久化状态
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    pub profile_expires_at: Option<i64>,
    pub verified: bool,
    pub hdc_path: Option<String>,
    pub sign_tool_path: Option<String>,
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

/// 从系统钥匙串读 token；不存在或已过期返回 None。
pub fn load_token() -> AppResult<Option<OAuthToken>> {
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.get_password() {
        Ok(text) => {
            let token: OAuthToken = serde_json::from_str(&text)
                .map_err(|e| AppError::Keyring(format!("钥匙串中 token 损坏：{e}")))?;
            if token.expires_at <= crate::agc::now_unix() {
                Ok(None)
            } else {
                Ok(Some(token))
            }
        }
        Err(keyring::Error::NoEntry) => Ok(None),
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
