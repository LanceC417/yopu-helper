//! 会话状态与本地持久化。
//!
//! - OAuth token 存系统钥匙串（macOS Keychain / Windows 凭据管理器 /
//!   Linux Secret Service），通过 keyring crate 访问，绝不明文落盘。
//! - 非敏感状态（Profile 到期时间、实名标志、工具路径）存应用数据目录
//!   的 JSON 文件，用于续期提醒。

use crate::agc::OAuthToken;
use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const KEYRING_SERVICE: &str = "com.yopu.helper";
const KEYRING_USER: &str = "huawei-oauth-token";
/// 旧版单条目口令账号（lead 钥匙串收尾时评估去留，暂保留）。
#[allow(dead_code)]
const KEYRING_IMPORTED_KEY_PASSWORD: &str = "imported-keystore-password";
const KEYRING_OAUTH_CLIENT_SECRET: &str = "oauth-client-secret";
const KEYRING_SERVICE_ACCOUNT: &str = "agc-service-account-key";

/// 非敏感持久化状态
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedState {
    pub profile_expires_at: Option<i64>,
    pub verified: bool,
    /// 在线材料归属快照：最近一次在线申请成功时的认证主体/应用/设备。
    /// 账号、appId、目标设备任一变化后，后端拒绝沿用旧材料并引导重新申请
    /// （P1-02）。历史版本缺失这些字段时为 None，按归属未知同样拒绝沿用。
    #[serde(default)]
    pub prepared_auth: Option<String>,
    #[serde(default)]
    pub prepared_app_id: Option<String>,
    #[serde(default)]
    pub prepared_device_udid: Option<String>,
    pub hdc_path: Option<String>,
    pub sign_tool_path: Option<String>,
    /// 开源发行版不内置 OAuth 应用标识，由使用者配置。
    pub oauth_client_id: Option<String>,
    pub oauth_redirect_uri: Option<String>,
    /// 签名材料来源："oauth"（华为账号自动申请）或 "imported"（导入 DevEco 生成的 p12/cer/p7b）
    pub signing_source: Option<String>,
    /// 导入的 p12 密钥别名（非秘密）
    pub imported_key_alias: Option<String>,
    /// 导入证书的公钥 SHA-256（十六进制，非秘密）：同一密钥续期/重签后
    /// 证书变化但公钥不变，以此识别“同钥材料”，避免要求用户删库重建。
    /// 历史版本缺失时为 None。
    #[serde(default)]
    pub imported_key_fingerprint: Option<String>,
    /// 导入证书有效期结束（Unix 秒，非秘密），用于续期提醒。
    #[serde(default)]
    pub imported_cert_expires_at: Option<i64>,
    /// 当前生效的导入版本（versions/<v>），None 表示 legacy imported.*。
    /// 历史版本缺失时为 None。
    #[serde(default)]
    pub imported_version: Option<String>,
    /// AGC Service Account 凭据（私钥只存系统钥匙串，这里只保存非敏感账号标识）
    pub service_account_configured: bool,
    /// Service Account 凭据中的 key_id / sub_account（非秘密，用于界面展示）
    pub service_account_key_id: Option<String>,
    pub service_account_sub_account: Option<String>,
    /// AGC 应用 ID，官方 Connect API 申请调试 Profile 时需要
    pub agc_app_id: Option<String>,
    /// 认证方式："oauth"（默认）或 "service_account"
    pub auth_mode: Option<String>,
    #[serde(default)]
    pub online_profile_expires_at: Option<i64>,
    #[serde(default)]
    pub online_verified: bool,
    #[serde(default)]
    pub online_cert_fingerprint: Option<String>,
    #[serde(default)]
    pub online_cert_id: Option<String>,
    #[serde(default)]
    pub online_version: Option<String>,
    #[serde(default)]
    pub imported_profile_expires_at: Option<i64>,
    #[serde(default)]
    pub imported_verified: bool,
    #[serde(default)]
    pub local_key_format: Option<String>,
}

/// 把磁盘上已提交的在线版本元数据同步到内存/待持久化状态。
/// 只改在线视图与归属快照，不改任何 imported_* 字段，也不触碰文件或密钥。
pub(crate) fn apply_online_meta_fields(
    persisted: &mut PersistedState,
    meta: &crate::online_store::OnlineMeta,
) {
    persisted.signing_source = Some("oauth".into());
    persisted.profile_expires_at = Some(meta.profile_expires_at);
    persisted.verified = meta.verified;
    persisted.online_profile_expires_at = Some(meta.profile_expires_at);
    persisted.online_verified = meta.verified;
    persisted.online_cert_fingerprint = Some(meta.public_key_sha256.clone());
    persisted.online_cert_id = Some(meta.cert_id.clone());
    persisted.online_version = Some(meta.version.clone());
    persisted.prepared_auth = Some(meta.principal.clone());
    persisted.prepared_app_id = Some(meta.app_id.clone());
    persisted.prepared_device_udid = Some(meta.device_udid.clone());
}

/// 用版本存储对账 state.json 的导入元数据。
/// 仅当来源标记为 imported 时对账：用户切回在线后保留的材料不复活标记。
/// 对账依据是版本目录的 meta.json（不可变），指针翻转后即使状态未落盘也能恢复。
pub(crate) fn reconcile_imported_meta(signing_home: &Path, persisted: &mut PersistedState) {
    if persisted.signing_source.as_deref() != Some("imported") {
        return;
    }
    let resolved = match crate::import_store::resolve_imported(signing_home) {
        Some(r) => r,
        None => {
            // 已无任何导入材料（例如明确清除后 state.json 写入失败/进程退出）：
            // 不能继续把旧 imported_* 元数据当作可用材料展示；在线版本独立保留。
            persisted.imported_version = None;
            persisted.imported_key_alias = None;
            persisted.imported_key_fingerprint = None;
            persisted.imported_cert_expires_at = None;
            persisted.imported_profile_expires_at = None;
            persisted.imported_verified = false;
            if let Some(online) = crate::online_store::read_online_meta(signing_home) {
                apply_online_meta_fields(persisted, &online);
            } else {
                persisted.signing_source = None;
                persisted.profile_expires_at = None;
                persisted.prepared_auth = None;
                persisted.prepared_app_id = None;
                persisted.prepared_device_udid = None;
            }
            return;
        }
    };
    match resolved.version {
        Some(version) => {
            if let Some(meta) = crate::import_store::read_version_meta(signing_home, &version) {
                persisted.imported_version = Some(version);
                persisted.imported_key_alias = Some(meta.alias);
                persisted.imported_key_fingerprint = Some(meta.public_key_sha256);
                persisted.imported_cert_expires_at = Some(meta.cert_not_after);
                persisted.imported_profile_expires_at = Some(meta.profile_expires_at);
            }
        }
        None => {
            // legacy 材料：只清版本标记，其余沿用旧值。
            persisted.imported_version = None;
        }
    }
}

fn is_unknown_subject(tag: &Option<String>) -> bool {
    tag.as_deref()
        .map(|t| t.trim().is_empty() || t.contains("unknown"))
        .unwrap_or(true)
}

pub fn scrub_unknown_subject(persisted: &mut PersistedState) {
    if is_unknown_subject(&persisted.prepared_auth) {
        persisted.prepared_auth = None;
        persisted.prepared_app_id = None;
        persisted.prepared_device_udid = None;
    }
}

pub struct AppState {
    pub persisted: Mutex<PersistedState>,
    pub data_dir: PathBuf,
    /// P0-3/P2-03：在线申请与签名安装的异步互斥，防重复点击/并发提交产生远程副作用。
    /// 只使用 try_lock：已有任务时立即拒绝新请求，不排队重复申请。
    pub operations: tokio::sync::Mutex<()>,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let mut persisted = load_persisted(&data_dir).unwrap_or_default();
        scrub_unknown_subject(&mut persisted);
        // 启动恢复：先补完/回滚遗留的导入提交（进程重启）。
        // 前滚（指针已翻转但 state.json 仍旧）时用版本元数据认领并落盘：
        // 旧版在恢复中已被清理，不认领则状态悬空；journal 已清，
        // 此分支是唯一能把 pending 变成已提交状态的机会。
        let signing_home = data_dir.join("signing");
        let mut adopted = false;
        let outcome = crate::import_store::recover_pending_commit(&signing_home);
        if let Ok(crate::import_store::RecoverOutcome::RolledForward { version }) = outcome {
            if let Some(meta) = crate::import_store::read_version_meta(&signing_home, &version) {
                persisted.signing_source = Some("imported".into());
                persisted.imported_version = Some(meta.version);
                persisted.imported_key_alias = Some(meta.alias);
                persisted.imported_key_fingerprint = Some(meta.public_key_sha256);
                persisted.imported_cert_expires_at = Some(meta.cert_not_after);
                persisted.imported_profile_expires_at = Some(meta.profile_expires_at);
                adopted = true;
            }
        } else if let Err(e) = outcome {
            eprintln!("启动恢复导入材料提交记录失败（旧版本仍保留）：{e}");
        }
        // 在线材料有独立 journal/指针：已翻转为提交点。崩溃在指针翻转后、
        // state.json 落盘前时，以不可变版本 meta.json 认领并立即落盘，避免
        // 已提交的新版成为不可见缓存或重启后误用旧元数据。回滚分支不改状态。
        match crate::online_store::recover_pending_commit(&signing_home) {
            Ok(crate::import_store::RecoverOutcome::RolledForward { .. }) => {
                if let Some(meta) = crate::online_store::read_online_meta(&signing_home) {
                    apply_online_meta_fields(&mut persisted, &meta);
                    adopted = true;
                } else {
                    eprintln!("启动认领在线版本失败：当前指针不完整，旧材料未被删除。");
                }
            }
            Ok(_) => {}
            Err(e) => eprintln!("启动恢复在线材料提交记录失败（旧版本仍保留）：{e}"),
        }
        reconcile_imported_meta(&signing_home, &mut persisted);
        let state = Self {
            persisted: Mutex::new(persisted),
            data_dir,
            operations: tokio::sync::Mutex::new(()),
        };
        if adopted {
            // 认领结果落盘失败只记录，不阻塞启动（内存态已是新版，材料仍在磁盘）。
            if let Err(e) = state.save_persisted() {
                eprintln!("启动认领签名版本后落盘失败：{e}");
            }
        }
        state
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
        let target = state_file(&self.data_dir);
        let tmp = target.with_extension(format!("json.tmp.{}", std::process::id()));
        if let Err(e) = (|| -> AppResult<()> {
            std::fs::write(&tmp, &text)?;
            std::fs::rename(&tmp, &target)?;
            Ok(())
        })() {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

fn state_file(data_dir: &Path) -> PathBuf {
    data_dir.join("state.json")
}

fn load_persisted(data_dir: &Path) -> AppResult<PersistedState> {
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
    #[cfg(test)]
    {
        let text = serde_json::to_string(token)
            .map_err(|e| AppError::Other(format!("token 序列化失败：{e}")))?;
        test_keychain::token_store(Some(&text));
        return Ok(());
    }
    #[allow(unreachable_code)]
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
    #[cfg(test)]
    {
        return test_keychain::token_load()
            .map(|text| {
                serde_json::from_str(&text)
                    .map_err(|e| AppError::Keyring(format!("测试钥匙串中 token 损坏：{e}")))
            })
            .unwrap_or(Ok(None));
    }
    #[allow(unreachable_code)]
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

/// 测试钥匙串替身：单元测试不触碰真实系统钥匙串；支持故障注入，
/// 用于证明“钥匙串写失败不得切换版本”（P0-2）。仅 cfg(test) 生效。
#[cfg(test)]
mod test_keychain {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    };

    static IMPORTED_PW: Mutex<Option<String>> = Mutex::new(None);
    static VERSIONED_PW: std::sync::LazyLock<Mutex<std::collections::HashMap<String, String>>> =
        std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));
    static FAIL_STORE: AtomicBool = AtomicBool::new(false);
    static SA_JSON: Mutex<Option<String>> = Mutex::new(None);
    static TOKEN_JSON: Mutex<Option<String>> = Mutex::new(None);

    pub fn sa_store(value: Option<&str>) {
        if let Ok(mut g) = SA_JSON.lock() {
            *g = value.map(str::to_string);
        }
    }

    pub fn sa_load() -> Option<String> {
        SA_JSON.lock().ok().and_then(|g| g.clone())
    }

    pub fn token_store(value: Option<&str>) {
        if let Ok(mut g) = TOKEN_JSON.lock() {
            *g = value.map(str::to_string);
        }
    }

    pub fn token_load() -> Option<String> {
        TOKEN_JSON.lock().ok().and_then(|g| g.clone())
    }

    pub fn failing() -> bool {
        FAIL_STORE.load(Ordering::SeqCst)
    }

    pub fn load() -> Option<String> {
        IMPORTED_PW.lock().ok().and_then(|g| g.clone())
    }

    pub fn store(password: &str) {
        if let Ok(mut g) = IMPORTED_PW.lock() {
            *g = Some(password.to_string());
        }
    }

    pub fn clear() {
        if let Ok(mut g) = IMPORTED_PW.lock() {
            *g = None;
        }
    }

    pub fn set_fail_store(fail: bool) {
        FAIL_STORE.store(fail, Ordering::SeqCst);
    }

    pub fn vload(version: &str) -> Option<String> {
        VERSIONED_PW
            .lock()
            .ok()
            .and_then(|g| g.get(version).cloned())
    }

    pub fn vstore(version: &str, password: &str) {
        if let Ok(mut g) = VERSIONED_PW.lock() {
            g.insert(version.to_string(), password.to_string());
        }
    }

    pub fn vclear(version: &str) {
        if let Ok(mut g) = VERSIONED_PW.lock() {
            g.remove(version);
        }
    }

    static ONLINE_VERSIONED_PW: std::sync::LazyLock<
        Mutex<std::collections::HashMap<String, String>>,
    > = std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

    pub fn oload(version: &str) -> Option<String> {
        ONLINE_VERSIONED_PW
            .lock()
            .ok()
            .and_then(|g| g.get(version).cloned())
    }

    pub fn ostore(version: &str, password: &str) {
        if let Ok(mut g) = ONLINE_VERSIONED_PW.lock() {
            g.insert(version.to_string(), password.to_string());
        }
    }

    pub fn oclear(version: &str) {
        if let Ok(mut g) = ONLINE_VERSIONED_PW.lock() {
            g.remove(version);
        }
    }
}

/// 测试故障注入开关：为 true 时 store_imported_password 返回钥匙串错误。
/// 用于 P0-2 回滚证明；测试结束必须调回 false。
#[cfg(test)]
pub fn test_set_keychain_fail_store(fail: bool) {
    test_keychain::set_fail_store(fail);
}

/// 测试钥匙串串行锁：凡触碰测试钥匙串（含故障开关）的测试必须持有，
/// 避免并行测试互相注入故障。返回的 guard 在测试全程持有。
#[cfg(test)]
static TEST_KEYCHAIN_SERIAL: std::sync::LazyLock<std::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(()));

#[cfg(test)]
pub fn lock_test_keychain() -> std::sync::MutexGuard<'static, ()> {
    // 失败测试可能毒化锁：取内部值继续，不级联失败。
    TEST_KEYCHAIN_SERIAL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// 保存/读取导入的 p12 密钥库口令，只存系统钥匙串，不明文落盘。
/// 旧版单条目入口（版本化条目已接管提交路径；lead 钥匙串收尾时评估去留）。
#[allow(dead_code)]
pub fn store_imported_password(password: &str) -> AppResult<()> {
    #[cfg(test)]
    {
        if test_keychain::failing() {
            return Err(AppError::Keyring("injected keychain failure".into()));
        }
        test_keychain::store(password);
        Ok(())
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_IMPORTED_KEY_PASSWORD)
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        entry
            .set_password(password)
            .map_err(|e| AppError::Keyring(e.to_string()))
    }
}

pub fn load_imported_password() -> AppResult<Option<String>> {
    #[cfg(test)]
    {
        Ok(test_keychain::load())
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_IMPORTED_KEY_PASSWORD)
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(password) => Ok(Some(password)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(AppError::Keyring(e.to_string())),
        }
    }
}

/// 版本化口令条目：每个已提交版本独立条目，旧版口令在提交完成前不删。
/// 账号名为固定前缀 + 版本号（版本号只含时间/pid/序号字符，可安全拼接）。
#[allow(dead_code)]
fn imported_password_account(version: &str) -> String {
    format!("{KEYRING_IMPORTED_KEY_PASSWORD}.{version}")
}

pub fn store_imported_password_for(version: &str, password: &str) -> AppResult<()> {
    #[cfg(test)]
    {
        if test_keychain::failing() {
            return Err(AppError::Keyring("injected keychain failure".into()));
        }
        test_keychain::vstore(version, password);
        Ok(())
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, &imported_password_account(version))
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        entry
            .set_password(password)
            .map_err(|e| AppError::Keyring(e.to_string()))
    }
}

pub fn load_imported_password_for(version: &str) -> AppResult<Option<String>> {
    #[cfg(test)]
    {
        Ok(test_keychain::vload(version))
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, &imported_password_account(version))
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(password) => Ok(Some(password)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(AppError::Keyring(e.to_string())),
        }
    }
}

pub fn clear_imported_password_for(version: &str) -> AppResult<()> {
    #[cfg(test)]
    {
        test_keychain::vclear(version);
        Ok(())
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, &imported_password_account(version))
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(AppError::Keyring(e.to_string())),
        }
    }
}

pub fn clear_imported_password() -> AppResult<()> {
    #[cfg(test)]
    {
        test_keychain::clear();
        Ok(())
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_IMPORTED_KEY_PASSWORD)
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(AppError::Keyring(e.to_string())),
        }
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
    #[cfg(test)]
    {
        test_keychain::sa_store(Some(json));
        return Ok(());
    }
    #[allow(unreachable_code)]
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SERVICE_ACCOUNT)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    entry
        .set_password(json)
        .map_err(|e| AppError::Keyring(e.to_string()))
}

pub fn load_service_account_json() -> AppResult<Option<String>> {
    #[cfg(test)]
    {
        return Ok(test_keychain::sa_load());
    }
    #[allow(unreachable_code)]
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SERVICE_ACCOUNT)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.get_password() {
        Ok(json) => Ok(Some(json)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

pub fn clear_service_account_json() -> AppResult<()> {
    #[cfg(test)]
    {
        test_keychain::sa_store(None);
        return Ok(());
    }
    #[allow(unreachable_code)]
    let entry = keyring::Entry::new(KEYRING_SERVICE, KEYRING_SERVICE_ACCOUNT)
        .map_err(|e| AppError::Keyring(e.to_string()))?;
    match entry.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(e) => Err(AppError::Keyring(e.to_string())),
    }
}

// 本地密钥库（debug.p12）按设计永不删除（见 sign.rs），误删钥匙串口令
// 会导致已有密钥库变砖，因此不提供与之配对的口令清除函数。

/// P0-3/P1-04：每个在线版本使用独立随机口令，按版本保存到系统钥匙串。
/// 新版本在指针翻转前写入；旧版本条目在提交完成或回滚回收时删除。
#[cfg(not(test))]
fn online_password_account(version: &str) -> String {
    format!("local-keystore-password.online.{version}")
}

pub fn store_online_key_password_for(version: &str, password: &str) -> AppResult<()> {
    #[cfg(test)]
    {
        if test_keychain::failing() {
            Err(AppError::Keyring("injected keychain failure".into()))
        } else {
            test_keychain::ostore(version, password);
            Ok(())
        }
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, &online_password_account(version))
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        entry
            .set_password(password)
            .map_err(|e| AppError::Keyring(e.to_string()))
    }
}

pub fn load_online_key_password_for(version: &str) -> AppResult<Option<String>> {
    #[cfg(test)]
    {
        Ok(test_keychain::oload(version))
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, &online_password_account(version))
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(password) => Ok(Some(password)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(AppError::Keyring(e.to_string())),
        }
    }
}

pub fn clear_online_key_password_for(version: &str) -> AppResult<()> {
    #[cfg(test)]
    {
        test_keychain::oclear(version);
        Ok(())
    }
    #[cfg(not(test))]
    {
        let entry = keyring::Entry::new(KEYRING_SERVICE, &online_password_account(version))
            .map_err(|e| AppError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(AppError::Keyring(e.to_string())),
        }
    }
}

/// 生成自动密钥库的随机口令（32 位字母数字）。调用方负责存入钥匙串，
/// 不得写入配置文件或日志。
pub fn new_random_password() -> String {
    use rand::distributions::Alphanumeric;
    use rand::Rng;
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(32)
        .map(char::from)
        .collect()
}

/// 退出登录：删除钥匙串中的 token。
pub fn clear_token() -> AppResult<()> {
    #[cfg(test)]
    {
        test_keychain::token_store(None);
        return Ok(());
    }
    #[allow(unreachable_code)]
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

    /// P0-2 回归：state.json 损坏不影响启动；版本元数据对账仅在来源为
    /// imported 时进行（切回在线后保留的材料不复活标记）。
    #[test]
    fn corrupt_state_still_boots_and_reconciles() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-state-corrupt-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("signing")).unwrap();
        std::fs::write(dir.join("state.json"), b"{CORRUPT-JSON").unwrap();
        // 启动不 panic，来源标记缺失时不对账、不复活。
        let state = AppState::new(dir.clone());
        let persisted = state.persisted.lock().unwrap();
        assert_eq!(persisted.signing_source, None);
        drop(persisted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// m00961 回归：首次导入崩溃在指针翻转后（state.json 仍旧、无来源标记），
    /// 启动前滚必须认领新版并落盘——旧版已被清理，不认领则状态悬空。
    #[test]
    fn boot_adopts_rolled_forward_first_import() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-adopt-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        let signing = dir.join("signing");
        let vdir = signing.join("versions").join("w1");
        std::fs::create_dir_all(&vdir).unwrap();
        for n in ["keystore.p12", "cert.cer", "profile.p7b"] {
            std::fs::write(vdir.join(n), b"W1").unwrap();
        }
        std::fs::write(
            vdir.join("meta.json"),
            r#"{"version":"w1","alias":"a","public_key_sha256":"FPW","cert_not_after":1900000000,"profile_expires_at":1900000000,"created_at":1700000000,"self_signed":false}"#,
        )
        .unwrap();
        std::fs::write(signing.join("current"), b"w1").unwrap();
        std::fs::write(
            signing.join("commit.json"),
            r#"{"pending":"w1","prev":null}"#,
        )
        .unwrap();
        // state.json 无来源标记（首次导入、崩溃在 persist 前）。
        let state = AppState::new(dir.clone());
        let p = state.persisted.lock().unwrap();
        assert_eq!(p.signing_source.as_deref(), Some("imported"));
        assert_eq!(p.imported_version.as_deref(), Some("w1"));
        assert_eq!(p.imported_key_alias.as_deref(), Some("a"));
        assert_eq!(p.imported_key_fingerprint.as_deref(), Some("FPW"));
        drop(p);
        // 认领结果已落盘：重读 state.json 可见。
        let text = std::fs::read_to_string(dir.join("state.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            v["signingSource"],
            serde_json::Value::String("imported".into())
        );
        assert_eq!(v["importedVersion"], serde_json::Value::String("w1".into()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P0-3 回归：未知认证主体不得跨会话复用——启动即清洗归属快照。
    /// 修前 state.json 里残留的 oauth:unknown 会被当作有效快照继续沿用旧材料。
    #[test]
    fn unknown_subject_scrubbed_on_boot() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-scrub-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("state.json"),
            r#"{"preparedAuth":"oauth:unknown","preparedAppId":"a","preparedDeviceUdid":"d","profileExpiresAt":1999999999}"#,
        )
        .unwrap();
        let state = AppState::new(dir.clone());
        let p = state.persisted.lock().unwrap();
        assert_eq!(p.prepared_auth, None);
        assert_eq!(p.prepared_app_id, None);
        assert_eq!(p.prepared_device_udid, None);
        drop(p);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// save_persisted 原子落盘：目标有效且不残留 tmp 文件。
    #[test]
    fn atomic_save_leaves_no_tmp() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-atomic-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        let state = AppState::new(dir.clone());
        state.save_persisted().unwrap();
        let text = std::fs::read_to_string(dir.join("state.json")).unwrap();
        let _: serde_json::Value = serde_json::from_str(&text).unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains("tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P1-04 回归：随机口令 32 位字母数字、每次不同（不含固定口令）。
    #[test]
    fn random_password_shape() {
        let a = new_random_password();
        let b = new_random_password();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_ne!(a, b);
    }
}
