//! 在线申请签名材料的版本化存储（P0-3 / P1-02）。
//!
//! 与导入材料（`signing/versions`、`signing/current`）完全分离：
//! 不可变版本存于 `online/versions/<v>/`，包含钥匙库、CSR、证书、Profile 和非秘密 `meta.json`。
//! `online/current` 为原子文本指针，`online/commit.json` 为提交 journal。
//! 本次申请的独立候选目录为 `online/staging-<pid>-<seq>-<epoch>/`。
//! 新密钥与新 Profile 只写候选目录；全部下载与本地校验通过后，才 rename 为不可变版本。
//! 提交顺序：候选转正、随机口令写入系统钥匙串、翻转指针、同步 state.json。
//! 任何失败只清理本次候选或未生效版本；旧版本的文件、口令与元数据保持不动。
//! 只有未发现任何已提交版本时才只读回退历史 `signing/debug.*`，不迁移、不覆盖。

use crate::error::{AppError, AppResult};
use crate::import_store::RecoverOutcome;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static COMMIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static VERSION_SEQ: AtomicU64 = AtomicU64::new(0);
pub const STAGING_MAX_AGE_SECS: i64 = 3600;
const ONLINE_SUBDIR: &str = "online";
const LEGACY_ONLINE_FILES: [&str; 4] = ["debug.p12", "debug.csr", "debug.cer", "debug.p7b"];

/// 不可变版本的元数据（非秘密）。schema 显式版本化，新增字段须保持旧数据可读。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct OnlineMeta {
    #[serde(default = "schema_v1")]
    pub schema: u32,
    pub version: String,
    pub cert_id: String,
    pub public_key_sha256: String,
    pub cert_not_after: i64,
    pub profile_expires_at: i64,
    pub verified: bool,
    /// 认证主体标签（SA key_id/sub_account，或 OAuth client_id + 令牌不可逆指纹）。
    pub principal: String,
    pub auth_mode: String,
    pub app_id: String,
    pub device_udid: String,
    pub created_at: i64,
}
fn schema_v1() -> u32 {
    1
}

/// 待提交的一套已校验在线材料。
pub struct StagedOnline {
    pub keystore: PathBuf,
    pub csr: PathBuf,
    pub cert: PathBuf,
    pub profile: PathBuf,
}

/// 解析出的在线材料（不含口令；口令按版本从钥匙串读取）。
pub struct ResolvedOnline {
    pub version: Option<String>,
    pub dir: PathBuf,
    pub keystore: PathBuf,
    pub csr: PathBuf,
    pub cert: PathBuf,
    pub profile: PathBuf,
}

fn lock_commit() -> AppResult<std::sync::MutexGuard<'static, ()>> {
    COMMIT_LOCK
        .lock()
        .map_err(|_| AppError::Other("在线签名材料锁异常，请重启应用后重试。".into()))
}

pub fn online_root(signing_home: &Path) -> PathBuf {
    signing_home.join(ONLINE_SUBDIR)
}

fn versions_dir(root: &Path) -> PathBuf {
    root.join("versions")
}

fn valid_version_name(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 96
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn version_dir(root: &Path, version: &str) -> PathBuf {
    versions_dir(root).join(version)
}

fn meta_path(root: &Path, version: &str) -> PathBuf {
    version_dir(root, version).join("meta.json")
}

fn journal_path(root: &Path) -> PathBuf {
    root.join("commit.json")
}

fn current_path(root: &Path) -> PathBuf {
    root.join("current")
}

fn version_complete(root: &Path, version: &str) -> bool {
    if !valid_version_name(version) {
        return false;
    }
    let dir = version_dir(root, version);
    ["key.p12", "csr.pem", "cert.cer", "profile.p7b", "meta.json"]
        .iter()
        .all(|n| dir.join(n).is_file())
}

/// 在独立候选目录生成新材料。只创建本次唯一的 staging 目录。
pub fn stage_online(signing_home: &Path) -> AppResult<PathBuf> {
    let root = online_root(signing_home);
    std::fs::create_dir_all(&root)?;
    let now = crate::agc::now_unix();
    let seq = VERSION_SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = root.join(format!("staging-{}-{}-{}", std::process::id(), seq, now));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// 清理长时间失联的候选；仅删除名称与时间戳均可解析且超龄的目录。
pub fn sweep_stale_staging(root: &Path, max_age_secs: i64, now: i64) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("staging-") {
            continue;
        }
        let Some(epoch) = name.rsplit('-').next().and_then(|s| s.parse::<i64>().ok()) else {
            continue;
        };
        if now.saturating_sub(epoch) > max_age_secs
            && entry.file_type().map(|t| t.is_dir()).unwrap_or(false)
            && std::fs::remove_dir_all(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

fn write_atomic(path: &Path, bytes: &[u8]) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    if let Err(e) = std::fs::write(&tmp, bytes) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn write_current(root: &Path, version: &str) -> AppResult<()> {
    write_atomic(&current_path(root), version.as_bytes())
}

fn read_current(root: &Path) -> Option<String> {
    std::fs::read_to_string(current_path(root))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| valid_version_name(s))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CommitJournal {
    pending: String,
    prev: Option<String>,
}

fn write_journal(root: &Path, pending: &str, prev: Option<&str>) -> AppResult<()> {
    let journal = CommitJournal {
        pending: pending.to_string(),
        prev: prev.map(str::to_string),
    };
    let text = serde_json::to_string(&journal)
        .map_err(|e| AppError::Other(format!("在线材料提交记录序列化失败：{e}")))?;
    write_atomic(&journal_path(root), text.as_bytes())
}

fn read_journal(root: &Path) -> Option<CommitJournal> {
    let text = std::fs::read_to_string(journal_path(root)).ok()?;
    serde_json::from_str(&text).ok()
}

fn remove_journal(root: &Path) {
    let _ = std::fs::remove_file(journal_path(root));
}

fn remove_version(root: &Path, version: &str) {
    if valid_version_name(version) {
        let _ = std::fs::remove_dir_all(version_dir(root, version));
        let _ = crate::state::clear_online_key_password_for(version);
    }
}

/// 删除从未生效的候选；生产代码只在 finally 中传本次自己的目录。
pub fn remove_candidate(dir: &Path) {
    if let Some(name) = dir.file_name().and_then(|s| s.to_str()) {
        if name.starts_with("staging-") {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// 提交已校验候选并原子切换。persist 必须同步 state.json；失败则回滚。
pub fn commit_online_version(
    signing_home: &Path,
    staged: &StagedOnline,
    mut meta: OnlineMeta,
    key_password: &str,
    now: i64,
    persist: &dyn Fn(&OnlineMeta) -> AppResult<()>,
) -> AppResult<OnlineMeta> {
    let _guard = lock_commit()?;
    let root = online_root(signing_home);
    std::fs::create_dir_all(&root)?;
    recover_locked(&root)?;
    sweep_stale_staging(&root, STAGING_MAX_AGE_SECS, now);
    let seq = VERSION_SEQ.fetch_add(1, Ordering::SeqCst);
    let version = format!("o{}-{}-{}", now, std::process::id(), seq);
    meta.schema = 1;
    meta.version = version.clone();
    let dir = version_dir(&root, &version);
    std::fs::create_dir_all(&dir)?;
    let moved = (|| -> AppResult<()> {
        std::fs::rename(&staged.keystore, dir.join("key.p12"))?;
        std::fs::rename(&staged.csr, dir.join("csr.pem"))?;
        std::fs::rename(&staged.cert, dir.join("cert.cer"))?;
        std::fs::rename(&staged.profile, dir.join("profile.p7b"))?;
        Ok(())
    })();
    if let Err(e) = moved {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    let meta_text = serde_json::to_string_pretty(&meta)
        .map_err(|e| AppError::Other(format!("在线版本元数据序列化失败：{e}")))?;
    if let Err(e) = write_atomic(&meta_path(&root, &version), meta_text.as_bytes()) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    // 钥匙串必须在指针翻转前成功：失败只回滚本次新版，旧口令不碰。
    if let Err(e) = crate::state::store_online_key_password_for(&version, key_password) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    // 只把完整且元数据匹配的现有版本作为回滚/清理目标；损坏指针视为无旧版。
    let prev = read_current(&root)
        .filter(|p| version_complete(&root, p) && read_meta_in_dir(&root, p).is_some());
    if let Err(e) = write_journal(&root, &version, prev.as_deref()) {
        remove_version(&root, &version);
        return Err(e);
    }
    if let Err(e) = write_current(&root, &version) {
        remove_version(&root, &version);
        remove_journal(&root);
        return Err(e);
    }
    if let Err(e) = persist(&meta) {
        // 尽力恢复旧指针；失败则保留 journal 供下次启动恢复。
        let restored = match prev.as_deref() {
            Some(p) => write_current(&root, p).is_ok(),
            None => match std::fs::remove_file(current_path(&root)) {
                Ok(()) => true,
                Err(io) => io.kind() == std::io::ErrorKind::NotFound,
            },
        };
        if restored {
            remove_version(&root, &version);
            remove_journal(&root);
        }
        return Err(e);
    }
    remove_journal(&root);
    if let Some(prev) = prev.as_deref() {
        if prev != version {
            remove_version(&root, prev);
        }
    }
    // 新版本已完整提交后才清理历史 debug.*；失败路径永不执行到这里。
    for name in LEGACY_ONLINE_FILES {
        let _ = std::fs::remove_file(signing_home.join(name));
    }
    Ok(meta)
}

/// 读取当前版本元数据（对账与归属判断依据）。
pub fn read_online_meta(signing_home: &Path) -> Option<OnlineMeta> {
    let root = online_root(signing_home);
    let version = read_current(&root)?;
    if !version_complete(&root, &version) {
        return None;
    }
    read_meta_in_dir(&root, &version)
}

/// 解析在线材料：优先完整当前版本；无任何已提交版本时才回退历史 debug.*。
pub fn resolve_online(signing_home: &Path) -> Option<ResolvedOnline> {
    let root = online_root(signing_home);
    if let Some(version) = read_current(&root) {
        if version_complete(&root, &version) {
            let dir = version_dir(&root, &version);
            return Some(ResolvedOnline {
                keystore: dir.join("key.p12"),
                csr: dir.join("csr.pem"),
                cert: dir.join("cert.cer"),
                profile: dir.join("profile.p7b"),
                version: Some(version),
                dir,
            });
        }
    }
    // 指针损坏/悬空时不偷偷把 legacy 当成新版本；只有从未提交过版本才回退。
    if versions_dir(&root).exists() {
        return None;
    }
    let dir = signing_home.to_path_buf();
    let keystore = dir.join("debug.p12");
    let cert = dir.join("debug.cer");
    let profile = dir.join("debug.p7b");
    if keystore.is_file() && cert.is_file() && profile.is_file() {
        return Some(ResolvedOnline {
            keystore,
            csr: dir.join("debug.csr"),
            cert,
            profile,
            version: None,
            dir,
        });
    }
    None
}

/// 启动/提交前恢复未完成 journal：指针已翻转则前滚，否则回滚。
pub fn recover_pending_commit(signing_home: &Path) -> AppResult<RecoverOutcome> {
    let _guard = lock_commit()?;
    recover_locked(&online_root(signing_home))
}

fn recover_locked(root: &Path) -> AppResult<RecoverOutcome> {
    if !root.exists() {
        return Ok(RecoverOutcome::Idle);
    }
    let Some(journal) = read_journal(root) else {
        sweep_orphan_versions(root);
        return Ok(RecoverOutcome::Idle);
    };
    let pending_ok = version_complete(root, &journal.pending)
        && read_meta_in_dir(root, &journal.pending).is_some();
    if !pending_ok {
        remove_version(root, &journal.pending);
        if read_current(root).as_deref() == Some(journal.pending.as_str()) {
            match journal.prev.as_deref() {
                Some(prev) if version_complete(root, prev) => {
                    let _ = write_current(root, prev);
                }
                _ => {
                    let _ = std::fs::remove_file(current_path(root));
                }
            }
        }
        remove_journal(root);
        return Ok(RecoverOutcome::RolledBack);
    }
    if read_current(root).as_deref() == Some(journal.pending.as_str()) {
        if let Some(prev) = journal.prev.as_deref() {
            if prev != journal.pending {
                remove_version(root, prev);
            }
        }
        remove_journal(root);
        return Ok(RecoverOutcome::RolledForward {
            version: journal.pending,
        });
    }
    remove_version(root, &journal.pending);
    remove_journal(root);
    Ok(RecoverOutcome::RolledBack)
}

fn read_meta_in_dir(root: &Path, version: &str) -> Option<OnlineMeta> {
    if !valid_version_name(version) {
        return None;
    }
    let text = std::fs::read_to_string(meta_path(root, version)).ok()?;
    let meta: OnlineMeta = serde_json::from_str(&text).ok()?;
    (meta.version == version
        && meta.schema == 1
        && !meta.cert_id.trim().is_empty()
        && !meta.public_key_sha256.trim().is_empty()
        && !meta.principal.trim().is_empty()
        && !meta.auth_mode.trim().is_empty()
        && !meta.app_id.trim().is_empty()
        && !meta.device_udid.trim().is_empty()
        && meta.cert_not_after > 0
        && meta.profile_expires_at > 0)
        .then_some(meta)
}

/// 只回收既非当前指针、也非 journal 引用的孤儿版本。
fn sweep_orphan_versions(root: &Path) {
    let current = read_current(root);
    let journal = read_journal(root);
    let Ok(entries) = std::fs::read_dir(versions_dir(root)) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if current.as_deref() == Some(name.as_str()) {
            continue;
        }
        if journal
            .as_ref()
            .is_some_and(|j| j.pending == name || j.prev.as_deref() == Some(name.as_str()))
        {
            continue;
        }
        remove_version(root, &name);
    }
}

/// 用户明确清除在线申请材料：只操作 online/ 与历史 debug.*，绝不触碰导入材料。
/// 当前没有 UI 入口使用；保留为显式管理/测试 API，需调用方先确认。
#[allow(dead_code)]
pub fn clear_all_online(signing_home: &Path) -> AppResult<()> {
    let _guard = lock_commit()?;
    let root = online_root(signing_home);
    if root.exists() {
        if let Ok(entries) = std::fs::read_dir(versions_dir(&root)) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                remove_version(&root, &name);
            }
        }
        let _ = std::fs::remove_dir_all(versions_dir(&root));
        let _ = std::fs::remove_file(current_path(&root));
        let _ = std::fs::remove_file(journal_path(&root));
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("staging-") {
                    let _ = std::fs::remove_dir_all(entry.path());
                }
            }
        }
        let _ = std::fs::remove_file(
            root.join("current.tmp-".to_string() + &std::process::id().to_string()),
        );
    }
    for name in LEGACY_ONLINE_FILES {
        let _ = std::fs::remove_file(signing_home.join(name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn fresh_home(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let home = std::env::temp_dir().join(format!(
            "yopu-online-store-{}-{}-{}",
            name,
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&home).unwrap();
        home
    }

    fn staged(home: &Path, tag: &str) -> StagedOnline {
        let dir = stage_online(home).unwrap();
        let s = StagedOnline {
            keystore: dir.join("debug.p12"),
            csr: dir.join("debug.csr"),
            cert: dir.join("debug.cer"),
            profile: dir.join("debug.p7b"),
        };
        for (p, n) in [
            (&s.keystore, "key.p12"),
            (&s.csr, "csr.pem"),
            (&s.cert, "cert.cer"),
            (&s.profile, "profile.p7b"),
        ] {
            std::fs::write(p, format!("{tag}:{n}")).unwrap();
        }
        s
    }

    fn meta(app: &str, principal: &str, device: &str) -> OnlineMeta {
        OnlineMeta {
            schema: 1,
            version: String::new(),
            cert_id: "c1".into(),
            public_key_sha256: "fp".into(),
            cert_not_after: 1_900_000_000,
            profile_expires_at: 1_800_000_000,
            verified: false,
            principal: principal.into(),
            auth_mode: "oauth".into(),
            app_id: app.into(),
            device_udid: device.into(),
            created_at: 1_700_000_000,
        }
    }

    #[test]
    fn commit_switches_versions_and_keeps_only_new_password() {
        let _keychain = crate::state::lock_test_keychain();
        let home = fresh_home("switch");
        static SEEN: Mutex<Vec<OnlineMeta>> = Mutex::new(Vec::new());
        let a = commit_online_version(
            &home,
            &staged(&home, "A"),
            meta("appA", "prinA", "deviceA"),
            "pw-A-secret",
            1_700_000_000,
            &|m| {
                SEEN.lock().unwrap().push(m.clone());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            resolve_online(&home).unwrap().version.as_deref(),
            Some(a.version.as_str())
        );
        assert_eq!(
            crate::state::load_online_key_password_for(&a.version)
                .unwrap()
                .as_deref(),
            Some("pw-A-secret")
        );
        let b = commit_online_version(
            &home,
            &staged(&home, "B"),
            meta("appB", "prinB", "deviceB"),
            "pw-B-secret",
            1_700_000_001,
            &|m| {
                SEEN.lock().unwrap().push(m.clone());
                Ok(())
            },
        )
        .unwrap();
        assert_ne!(a.version, b.version);
        assert_eq!(read_online_meta(&home), Some(b.clone()));
        assert_eq!(
            crate::state::load_online_key_password_for(&a.version).unwrap(),
            None
        );
        assert_eq!(
            crate::state::load_online_key_password_for(&b.version)
                .unwrap()
                .as_deref(),
            Some("pw-B-secret")
        );
        assert_eq!(
            std::fs::read(resolve_online(&home).unwrap().keystore).unwrap(),
            b"B:key.p12"
        );
        assert!(!version_dir(&online_root(&home), &a.version).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn keychain_failure_keeps_old_current_and_password() {
        let _keychain = crate::state::lock_test_keychain();
        let home = fresh_home("keychain-fail");
        let old = commit_online_version(
            &home,
            &staged(&home, "OLD"),
            meta("A", "p", "d"),
            "old-pw",
            1,
            &|_| Ok(()),
        )
        .unwrap();
        crate::state::test_set_keychain_fail_store(true);
        let new_stage = staged(&home, "NEW");
        let err =
            commit_online_version(&home, &new_stage, meta("A", "p", "d"), "new-pw", 2, &|_| {
                Ok(())
            });
        crate::state::test_set_keychain_fail_store(false);
        assert!(matches!(err, Err(AppError::Keyring(_))));
        assert_eq!(read_online_meta(&home), Some(old.clone()));
        assert_eq!(
            std::fs::read(resolve_online(&home).unwrap().profile).unwrap(),
            b"OLD:profile.p7b"
        );
        // 候选已迁移到未生效版本目录，失败后整体回收；不会留在 current。
        assert!(!new_stage.profile.exists());
        assert_eq!(
            std::fs::read_dir(new_stage.profile.parent().unwrap())
                .unwrap()
                .count(),
            0
        );
        assert_eq!(
            crate::state::load_online_key_password_for(&old.version)
                .unwrap()
                .as_deref(),
            Some("old-pw")
        );
        assert!(!journal_path(&online_root(&home)).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn persist_failure_rolls_back_both_pointer_and_metadata() {
        let _keychain = crate::state::lock_test_keychain();
        let home = fresh_home("persist-fail");
        let old = commit_online_version(
            &home,
            &staged(&home, "OLD"),
            meta("A", "p", "d"),
            "old-pw",
            1,
            &|_| Ok(()),
        )
        .unwrap();
        let result = commit_online_version(
            &home,
            &staged(&home, "NEW"),
            meta("B", "q", "e"),
            "new-pw",
            2,
            &|_| Err(AppError::Other("disk full".into())),
        );
        assert!(result.is_err());
        assert_eq!(read_online_meta(&home), Some(old.clone()));
        assert_eq!(
            std::fs::read(resolve_online(&home).unwrap().keystore).unwrap(),
            b"OLD:key.p12"
        );
        let versions = std::fs::read_dir(versions_dir(&online_root(&home)))
            .unwrap()
            .count();
        assert_eq!(versions, 1);
        assert_eq!(
            crate::state::load_online_key_password_for(&old.version)
                .unwrap()
                .as_deref(),
            Some("old-pw")
        );
        assert!(!journal_path(&online_root(&home)).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn crash_before_pointer_flip_rolls_back_and_after_flip_rolls_forward() {
        let _keychain = crate::state::lock_test_keychain();
        let home = fresh_home("crash");
        let old = commit_online_version(
            &home,
            &staged(&home, "OLD"),
            meta("A", "p", "d"),
            "old-pw",
            1,
            &|_| Ok(()),
        )
        .unwrap();
        let root = online_root(&home);
        // 构造已落定但未翻转的 pending 版本。
        let pending = "v-pending-back";
        let pdir = version_dir(&root, pending);
        std::fs::create_dir_all(&pdir).unwrap();
        for (n, body) in [
            ("key.p12", "PKEY"),
            ("csr.pem", "PCSR"),
            ("cert.cer", "PCERT"),
            ("profile.p7b", "PPROFILE"),
        ] {
            std::fs::write(pdir.join(n), body).unwrap();
        }
        let mut pm = meta("A", "p", "d");
        pm.version = pending.into();
        pm.cert_id = "c2".into();
        std::fs::write(meta_path(&root, pending), serde_json::to_vec(&pm).unwrap()).unwrap();
        crate::state::store_online_key_password_for(pending, "pending-pw").unwrap();
        write_journal(&root, pending, Some(&old.version)).unwrap();
        assert_eq!(
            recover_pending_commit(&home).unwrap(),
            RecoverOutcome::RolledBack
        );
        assert_eq!(read_online_meta(&home), Some(old.clone()));
        assert_eq!(
            crate::state::load_online_key_password_for(pending).unwrap(),
            None
        );
        assert!(!pdir.exists());
        // 模拟翻转后、state.json 落盘前退出：必须前滚并保留新版供调用方认领。
        let pending = "v-pending-forward";
        let pdir = version_dir(&root, pending);
        std::fs::create_dir_all(&pdir).unwrap();
        for (n, body) in [
            ("key.p12", "FKEY"),
            ("csr.pem", "FCSR"),
            ("cert.cer", "FCERT"),
            ("profile.p7b", "FPROFILE"),
        ] {
            std::fs::write(pdir.join(n), body).unwrap();
        }
        let mut fm = meta("A", "p", "d");
        fm.version = pending.into();
        fm.cert_id = "c3".into();
        std::fs::write(meta_path(&root, pending), serde_json::to_vec(&fm).unwrap()).unwrap();
        crate::state::store_online_key_password_for(pending, "fwd-pw").unwrap();
        write_journal(&root, pending, Some(&old.version)).unwrap();
        write_current(&root, pending).unwrap();
        assert_eq!(
            recover_pending_commit(&home).unwrap(),
            RecoverOutcome::RolledForward {
                version: pending.into()
            }
        );
        let active = read_online_meta(&home).unwrap();
        assert_eq!(active.cert_id, "c3");
        assert_eq!(
            crate::state::load_online_key_password_for(pending)
                .unwrap()
                .as_deref(),
            Some("fwd-pw")
        );
        assert_eq!(
            crate::state::load_online_key_password_for(&old.version).unwrap(),
            None
        );
        assert!(!version_dir(&root, &old.version).exists());
        assert!(!journal_path(&root).exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn cleanup_never_touches_imported_or_fresh_staging() {
        let _keychain = crate::state::lock_test_keychain();
        let home = fresh_home("isolation");
        let _ = commit_online_version(
            &home,
            &staged(&home, "ON"),
            meta("A", "p", "d"),
            "opw",
            1,
            &|_| Ok(()),
        )
        .unwrap();
        let imported = home.join("versions").join("v-imported");
        std::fs::create_dir_all(&imported).unwrap();
        std::fs::write(imported.join("keystore.p12"), b"IMPORTED").unwrap();
        std::fs::write(home.join("current"), b"v-imported").unwrap();
        let fresh = staged(&home, "FRESH");
        let root = online_root(&home);
        assert_eq!(
            sweep_stale_staging(&root, STAGING_MAX_AGE_SECS, crate::agc::now_unix()),
            0
        );
        clear_all_online(&home).unwrap();
        assert!(!root.join("versions").exists());
        assert_eq!(
            std::fs::read(imported.join("keystore.p12")).unwrap(),
            b"IMPORTED"
        );
        assert_eq!(std::fs::read(home.join("current")).unwrap(), b"v-imported");
        // clear_all_online 也清除了 staging，这是用户显式清除路径；普通失败只删自身候选。
        assert!(!fresh.keystore.exists());
        let _ = std::fs::remove_dir_all(&home);
    }
}
