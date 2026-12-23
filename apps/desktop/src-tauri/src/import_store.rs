//! 导入签名材料的版本化存储（P0-2）。
//!
//! 布局（应用数据目录 signing/ 下）：
//! - `versions/<v>/{keystore.p12, cert.cer, profile.p7b, meta.json}`：已提交的不可变版本
//! - `current`：文本指针，内容为版本号，经临时文件原子切换
//! - `commit.json`：提交 journal，崩溃恢复用，完成后删除
//! - `import.staging-<pid>-<seq>-<epoch>/…`：本次导入暂存；只清理过期目录，
//!   不清理活跃暂存（并发导入互不删除对方目录）
//!   无有效指针时回退 legacy `imported.*`（来源不明保留旧文件，只读使用）。
//!
//! 提交顺序：校验全部通过 → 版本目录落定 → 钥匙串写入版本口令 → 写 journal →
//! 翻转指针 → 同步 state.json → 删 journal → 回收旧版。钥匙串/持久化失败
//! 一律回滚，不切换指针（见 commit_imported_version）。

use crate::error::{AppError, AppResult};
use std::path::{Path, PathBuf};

/// 已提交版本的元数据（非秘密，可落盘展示）。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VersionMeta {
    pub version: String,
    pub alias: String,
    pub public_key_sha256: String,
    pub cert_not_after: i64,
    pub profile_expires_at: i64,
    pub created_at: i64,
    /// 证书是否自签（verify 结论，影响续期提示口径）。
    #[serde(default)]
    pub self_signed: bool,
}

/// 暂存的一套待提交材料。
pub struct StagedSet {
    pub keystore: PathBuf,
    pub cert: PathBuf,
    pub profile: PathBuf,
}

/// 解析出的可用导入材料。
pub struct ResolvedImported {
    pub keystore: PathBuf,
    pub cert: PathBuf,
    pub profile: PathBuf,
    /// 版本号；legacy 回退时为 None。
    pub version: Option<String>,
}

/// 提交互斥：导入提交与明确清除之间互斥；暂存目录名全局唯一，
/// 并发导入互不删除对方目录（清理只针对过期暂存）。
static COMMIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static VERSION_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 暂存过期阈值（秒）：超过即视为崩溃残留，可安全清理。
pub const STAGING_MAX_AGE_SECS: i64 = 3600;

fn lock_commit() -> AppResult<std::sync::MutexGuard<'static, ()>> {
    COMMIT_LOCK
        .lock()
        .map_err(|_| AppError::Other("内部状态锁异常".into()))
}

/// 新建本次导入的暂存目录（名中带 pid/序号/秒级时间戳，全局唯一）。
pub fn stage_import(signing_home: &Path) -> AppResult<PathBuf> {
    let now = crate::agc::now_unix();
    let seq = VERSION_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = signing_home.join(format!(
        "import.staging-{}-{}-{}",
        std::process::id(),
        seq,
        now
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// 清理过期暂存：只删除名称可解析出时间戳且超期的目录；
/// 活跃暂存与不可解析名称一律保留。返回删除数量。
pub fn sweep_stale_staging(signing_home: &Path, max_age_secs: i64, now: i64) -> usize {
    let mut removed = 0;
    let entries = std::fs::read_dir(signing_home).map(|r| r.flatten().collect::<Vec<_>>());
    let entries = match entries {
        Ok(e) => e,
        Err(_) => return 0,
    };
    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("import.staging-") {
            continue;
        }
        let epoch: Option<i64> = name.rsplit('-').next().and_then(|s| s.parse().ok());
        if matches!(epoch, Some(t) if now - t > max_age_secs)
            && std::fs::remove_dir_all(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// 提交 journal。
#[derive(serde::Serialize, serde::Deserialize)]
struct CommitJournal {
    pending: String,
    prev: Option<String>,
}

fn versions_dir(signing_home: &Path) -> PathBuf {
    signing_home.join("versions")
}

fn valid_version_name(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 96
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn version_dir(signing_home: &Path, version: &str) -> PathBuf {
    versions_dir(signing_home).join(version)
}

fn version_complete(signing_home: &Path, version: &str) -> bool {
    if !valid_version_name(version) {
        return false;
    }
    let dir = version_dir(signing_home, version);
    dir.join("keystore.p12").is_file()
        && dir.join("cert.cer").is_file()
        && dir.join("profile.p7b").is_file()
}

fn journal_path(signing_home: &Path) -> PathBuf {
    signing_home.join("commit.json")
}

fn current_path(signing_home: &Path) -> PathBuf {
    signing_home.join("current")
}

/// 同目录临时文件 + 原子重命名写入。
fn write_atomic(path: &Path, bytes: &[u8]) -> AppResult<()> {
    let tmp = path.with_extension("tmp-new");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn write_current(signing_home: &Path, version: &str) -> AppResult<()> {
    write_atomic(&current_path(signing_home), version.as_bytes())
}

fn read_current(signing_home: &Path) -> Option<String> {
    std::fs::read_to_string(current_path(signing_home))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| valid_version_name(s))
}

fn write_journal(signing_home: &Path, pending: &str, prev: Option<&str>) -> AppResult<()> {
    let journal = CommitJournal {
        pending: pending.to_string(),
        prev: prev.map(|s| s.to_string()),
    };
    let text = serde_json::to_string(&journal)
        .map_err(|e| AppError::Other(format!("提交记录序列化失败：{e}")))?;
    write_atomic(&journal_path(signing_home), text.as_bytes())
}

fn read_journal(signing_home: &Path) -> Option<CommitJournal> {
    let text = std::fs::read_to_string(journal_path(signing_home)).ok()?;
    serde_json::from_str(&text).ok()
}

fn remove_version(signing_home: &Path, version: &str) {
    if !valid_version_name(version) {
        return;
    }
    let _ = std::fs::remove_dir_all(version_dir(signing_home, version));
    // 旧版口令回收尽力而为：失败不阻塞提交完成。
    let _ = crate::state::clear_imported_password_for(version);
}

fn remove_journal(signing_home: &Path) {
    let _ = std::fs::remove_file(journal_path(signing_home));
}

/// 提交一套暂存材料为新版本并原子切换。
/// 任意一步失败都不切换指针：版本目录/钥匙串/持久化任一失败即回滚，
/// 旧版文件、口令、指针、元数据保持可用，重试幂等。
pub fn commit_imported_version(
    signing_home: &Path,
    staged: &StagedSet,
    alias: &str,
    password: &str,
    now: i64,
    persist: &dyn Fn(&VersionMeta) -> AppResult<()>,
) -> AppResult<VersionMeta> {
    let _guard = lock_commit()?;
    // 先恢复历史遗留的提交（进程重启后的崩溃恢复），再开始本次提交。
    recover_pending_commit_locked(signing_home)?;
    sweep_stale_staging(signing_home, STAGING_MAX_AGE_SECS, now);
    // 全部校验在切换前完成：口令/别名/私钥-证书公钥匹配/证书有效期/Profile。
    let check =
        crate::sign::verify_imported_keystore(&staged.keystore, alias, password, &staged.cert)?;
    let profile = std::fs::read(&staged.profile)?;
    let profile_expires_at = crate::sign::validate_profile_bytes(&profile, now)?;
    yopu_hdc_bridge::signing::check_profile_identity(&profile, &check.leaf_der, None).map_err(AppError::Other)?;
    let seq = VERSION_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let version = format!("v{}-{}-{}", now, std::process::id(), seq);
    let dir = version_dir(signing_home, &version);
    std::fs::create_dir_all(&dir)?;
    // 版本落定：暂存文件移入版本目录（同盘 rename 原子）。
    let moved = (|| -> AppResult<()> {
        std::fs::rename(&staged.keystore, dir.join("keystore.p12"))?;
        std::fs::rename(&staged.cert, dir.join("cert.cer"))?;
        std::fs::rename(&staged.profile, dir.join("profile.p7b"))?;
        Ok(())
    })();
    if moved.is_err() {
        let _ = std::fs::remove_dir_all(&dir);
        moved?;
    }
    let meta = VersionMeta {
        version: version.clone(),
        alias: alias.to_string(),
        public_key_sha256: check.public_key_sha256,
        cert_not_after: check.not_after,
        profile_expires_at,
        created_at: now,
        self_signed: check.self_signed,
    };
    let meta_text = serde_json::to_string_pretty(&meta)
        .map_err(|e| AppError::Other(format!("版本元数据序列化失败：{e}")))?;
    if let Err(e) = write_atomic(&dir.join("meta.json"), meta_text.as_bytes()) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    // 版本口令独立条目：写失败不得切换，旧版口令原样保留。
    if let Err(e) = crate::state::store_imported_password_for(&version, password) {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(e);
    }
    // prev 必须是完整且元数据匹配的版本，损坏/悬空的旧指针不能作为回滚目标。
    let prev = read_current(signing_home).filter(|p| {
        version_complete(signing_home, p) && read_version_meta(signing_home, p).is_some()
    });
    if let Err(e) = write_journal(signing_home, &version, prev.as_deref()) {
        remove_version(signing_home, &version);
        return Err(e);
    }
    // 单指针切换：此后新版即生效。
    if let Err(e) = write_current(signing_home, &version) {
        remove_version(signing_home, &version);
        remove_journal(signing_home);
        return Err(e);
    }
    // 同步 state.json；失败则回滚指针与新版（journal 仍在，重启可再恢复）。
    if let Err(e) = persist(&meta) {
        // 只有旧指针确实恢复成功才可删除新版与 journal。若恢复写失败，
        // 保留完整 pending 版本和 journal，由下次启动按“指针是否已翻转”恢复；
        // 不能先删新版留下悬空指针，也不能清掉唯一的恢复记录。
        let restored = match prev.as_deref() {
            Some(p) => write_current(signing_home, p).is_ok(),
            None => match std::fs::remove_file(current_path(signing_home)) {
                Ok(()) => true,
                Err(io) => io.kind() == std::io::ErrorKind::NotFound,
            },
        };
        if restored {
            remove_version(signing_home, &version);
            remove_journal(signing_home);
        }
        return Err(e);
    }
    remove_journal(signing_home);
    // 回收旧版（提交完成后）：旧版本目录 + 口令 + legacy 旧文件，尽力而为。
    if let Some(p) = prev.as_deref() {
        if p != version {
            remove_version(signing_home, p);
        }
    }
    for name in [
        "imported.p12",
        "imported.cer",
        "imported.p7b",
        "imported.csr",
    ] {
        let _ = std::fs::remove_file(signing_home.join(name));
    }
    Ok(meta)
}

/// 解析当前可用的导入材料：优先版本指针，回退 legacy 旧文件
/// （来源不明时保留旧文件可用）。
pub fn resolve_imported(signing_home: &Path) -> Option<ResolvedImported> {
    if let Some(version) = read_current(signing_home) {
        if version_complete(signing_home, &version) {
            let dir = version_dir(signing_home, &version);
            return Some(ResolvedImported {
                keystore: dir.join("keystore.p12"),
                cert: dir.join("cert.cer"),
                profile: dir.join("profile.p7b"),
                version: Some(version),
            });
        }
    }
    let keystore = signing_home.join("imported.p12");
    let cert = signing_home.join("imported.cer");
    let profile = signing_home.join("imported.p7b");
    if keystore.is_file() && cert.is_file() && profile.is_file() {
        return Some(ResolvedImported {
            keystore,
            cert,
            profile,
            version: None,
        });
    }
    None
}

/// 读取版本元数据（state.json 与版本目录不一致时的对账依据）。
pub fn read_version_meta(signing_home: &Path, version: &str) -> Option<VersionMeta> {
    if !valid_version_name(version) {
        return None;
    }
    let text =
        std::fs::read_to_string(version_dir(signing_home, version).join("meta.json")).ok()?;
    let meta: VersionMeta = serde_json::from_str(&text).ok()?;
    (meta.version == version
        && !meta.alias.trim().is_empty()
        && !meta.public_key_sha256.trim().is_empty()
        && meta.cert_not_after > 0
        && meta.profile_expires_at > 0)
        .then_some(meta)
}

/// 崩溃恢复结果：调用方（启动）据此完成后滚/前滚的持久化对账。
/// - RolledForward：指针已指向新版但 state.json 可能仍旧，
///   启动必须用版本元数据认领并落盘（否则旧版已删、状态悬空）；
/// - RolledBack / Idle：指针与旧材料一致，无需对账。
#[derive(Debug, PartialEq, Eq)]
pub enum RecoverOutcome {
    Idle,
    RolledForward { version: String },
    RolledBack,
}

/// 崩溃恢复：journal 存在说明上次提交未完成。
/// - 指针已指向 pending（崩溃在翻转后）：完成提交，清理旧版；
/// - 否则（崩溃在翻转前）：删除未生效版本，回滚。
///   无 journal 时顺带回收无指针引用的孤儿版本目录。
pub fn recover_pending_commit(signing_home: &Path) -> AppResult<RecoverOutcome> {
    let _guard = lock_commit()?;
    recover_pending_commit_locked(signing_home)
}

fn recover_pending_commit_locked(signing_home: &Path) -> AppResult<RecoverOutcome> {
    let journal = match read_journal(signing_home) {
        Some(j) => j,
        None => {
            sweep_orphan_versions(signing_home);
            return Ok(RecoverOutcome::Idle);
        }
    };
    if !version_complete(signing_home, &journal.pending)
        || read_version_meta(signing_home, &journal.pending).is_none()
    {
        // 版本本身不完整：直接丢弃；若指针已悬空指向它，尝试恢复 prev，
        // 否则删除悬空指针以便回退 legacy（来源不明保留旧文件可用）。
        remove_version(signing_home, &journal.pending);
        if read_current(signing_home).as_deref() == Some(journal.pending.as_str()) {
            match journal.prev.as_deref() {
                Some(prev) if version_complete(signing_home, prev) => {
                    let _ = write_current(signing_home, prev);
                }
                _ => {
                    let _ = std::fs::remove_file(current_path(signing_home));
                }
            }
        }
        remove_journal(signing_home);
        return Ok(RecoverOutcome::RolledBack);
    }
    if read_current(signing_home).as_deref() == Some(journal.pending.as_str()) {
        // 已翻转：完成提交（清理旧版）。
        if let Some(prev) = journal.prev.as_deref() {
            if prev != journal.pending {
                remove_version(signing_home, prev);
            }
        }
    } else {
        // 未翻转：回滚未生效版本。
        remove_version(signing_home, &journal.pending);
        remove_journal(signing_home);
        return Ok(RecoverOutcome::RolledBack);
    }
    remove_journal(signing_home);
    Ok(RecoverOutcome::RolledForward {
        version: journal.pending,
    })
}

/// 回收无指针引用的版本目录（崩溃在 journal 落盘前留下的孤儿）。
/// 只在持有提交锁时调用；指针指向的版本一律保留。
fn sweep_orphan_versions(signing_home: &Path) {
    let current = read_current(signing_home);
    let Ok(entries) = std::fs::read_dir(versions_dir(signing_home)) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if current.as_deref() != Some(name.as_str()) {
            remove_version(signing_home, &name);
        }
    }
}

/// 明确清除全部导入材料（用户已确认）：版本、指针、journal、legacy 文件、
/// 暂存与版本口令。调用方需持有提交锁语义（本函数内部加锁）。
pub fn clear_all_imported(signing_home: &Path) -> AppResult<()> {
    let _guard = lock_commit()?;
    // 先枚举版本以便回收各自口令条目。
    let mut versions: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(versions_dir(signing_home)) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                versions.push(entry.file_name().to_string_lossy().to_string());
            }
        }
    }
    let _ = std::fs::remove_dir_all(versions_dir(signing_home));
    let _ = std::fs::remove_file(current_path(signing_home));
    remove_journal(signing_home);
    for name in [
        "imported.p12",
        "imported.cer",
        "imported.p7b",
        "imported.csr",
    ] {
        let _ = std::fs::remove_file(signing_home.join(name));
    }
    // 明确清除：目录下所有本次导入暂存一并清理（已加锁，无并发提交）。
    if let Ok(entries) = std::fs::read_dir(signing_home) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("import.staging-") {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
    }
    for v in versions {
        let _ = crate::state::clear_imported_password_for(&v);
    }
    crate::state::clear_imported_password()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn nanos() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    fn fresh_home(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("yopu-p02-{name}-{}", nanos()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("signing")).unwrap();
        dir.join("signing")
    }

    fn kt_available() -> bool {
        std::process::Command::new("keytool")
            .arg("-help")
            .output()
            .is_ok()
    }

    /// 用 keytool 合成一套配套材料（p12 + 导出的 cer + JSON profile）。
    fn make_materials(dir: &Path, alias: &str, pw: &str, profile_not_after: i64) -> StagedSet {
        let ks = dir.join(format!("{alias}.p12"));
        let cer = dir.join(format!("{alias}.cer"));
        let p7b = dir.join(format!("{alias}.p7b"));
        let args: Vec<&str> = vec![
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
            ks.to_str().unwrap(),
            "-storepass",
            pw,
            "-storetype",
            "PKCS12",
            "-dname",
            "CN=T",
        ];
        assert!(std::process::Command::new("keytool")
            .args(&args)
            .output()
            .unwrap()
            .status
            .success());
        let args: Vec<&str> = vec![
            "-exportcert",
            "-rfc",
            "-alias",
            alias,
            "-keystore",
            ks.to_str().unwrap(),
            "-storepass",
            pw,
            "-file",
            cer.to_str().unwrap(),
        ];
        assert!(std::process::Command::new("keytool")
            .args(&args)
            .output()
            .unwrap()
            .status
            .success());
        let json = serde_json::json!({
            "type":"debug", "validity":{"not-before":1,"not-after":profile_not_after},
            "bundle-info":{"development-certificate":std::fs::read_to_string(&cer).unwrap()}
        }).to_string();
        std::fs::write(&p7b, crate::sign::cms_wrap(json.as_bytes())).unwrap();
        StagedSet {
            keystore: ks,
            cert: cer,
            profile: p7b,
        }
    }

    fn persist_ok(_meta: &VersionMeta) -> AppResult<()> {
        Ok(())
    }

    /// P0-2：只清理过期暂存，不清理活跃暂存与不可解析名称。
    #[test]
    fn sweep_keeps_fresh_staging() {
        let home = fresh_home("sweep");
        let now = 1_700_000_000;
        let stale = home.join("import.staging-1-1-1");
        let fresh = home.join(format!("import.staging-1-2-{now}"));
        let junk = home.join("import.staging-junk");
        let other = home.join("versions");
        for d in [&stale, &fresh, &junk, &other] {
            std::fs::create_dir_all(d).unwrap();
        }
        let removed = sweep_stale_staging(&home, 3600, now);
        assert_eq!(removed, 1);
        assert!(!stale.exists());
        assert!(fresh.exists());
        assert!(junk.exists());
        assert!(other.exists());
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }

    /// P0-2：提交→解析往返，版本口令可用。
    #[test]
    fn commit_and_resolve_roundtrip() {
        let _guard = crate::state::lock_test_keychain();
        if !kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let home = fresh_home("roundtrip");
        let staged = make_materials(&home, "a", "pw123456", 1_900_000_000);
        let meta =
            commit_imported_version(&home, &staged, "a", "pw123456", 1_700_000_000, &persist_ok)
                .unwrap();
        let resolved = resolve_imported(&home).expect("must resolve committed version");
        assert_eq!(resolved.version.as_deref(), Some(meta.version.as_str()));
        assert_eq!(
            std::fs::read(&resolved.keystore).unwrap(),
            std::fs::read(
                home.join("versions")
                    .join(&meta.version)
                    .join("keystore.p12")
            )
            .unwrap()
        );
        assert_eq!(
            crate::state::load_imported_password_for(&meta.version)
                .unwrap()
                .as_deref(),
            Some("pw123456")
        );
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }

    /// P0-2：坏 Profile 提交失败，旧版文件/口令/指针保持可用。
    #[test]
    fn commit_rejects_bad_profile_keeps_old() {
        let _guard = crate::state::lock_test_keychain();
        if !kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let home = fresh_home("keepold");
        let good = make_materials(&home, "good", "pw123456", 1_900_000_000);
        let v1 =
            commit_imported_version(&home, &good, "good", "pw123456", 1_700_000_000, &persist_ok)
                .unwrap();
        let v1_bytes =
            std::fs::read(home.join("versions").join(&v1.version).join("keystore.p12")).unwrap();
        // 坏 Profile：密钥与证书配套，但 Profile 内容不可解析。
        let bad_dir = home.join("bad");
        std::fs::create_dir_all(&bad_dir).unwrap();
        let bad = make_materials(&bad_dir, "bad", "pw123456", 1_900_000_000);
        std::fs::write(&bad.profile, b"GARBAGE-NOT-A-PROFILE").unwrap();
        let err =
            commit_imported_version(&home, &bad, "bad", "pw123456", 1_700_000_000, &persist_ok)
                .expect_err("bad profile must reject");
        assert!(format!("{err}").contains("无法解析"));
        // 旧版保持可用：指针、文件、口令。
        let resolved = resolve_imported(&home).unwrap();
        assert_eq!(resolved.version.as_deref(), Some(v1.version.as_str()));
        assert_eq!(std::fs::read(&resolved.keystore).unwrap(), v1_bytes);
        assert_eq!(
            crate::state::load_imported_password_for(&v1.version)
                .unwrap()
                .as_deref(),
            Some("pw123456")
        );
        // 幂等重试：修好 Profile 后可提交。
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }

    /// P0-2：钥匙串写失败不得切换。
    #[test]
    fn commit_keychain_failure_no_switch() {
        let _guard = crate::state::lock_test_keychain();
        if !kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let home = fresh_home("kcfail");
        let v1m = make_materials(&home, "v1", "pw123456", 1_900_000_000);
        let v1 = commit_imported_version(&home, &v1m, "v1", "pw123456", 1_700_000_000, &persist_ok)
            .unwrap();
        let v2m = make_materials(&home, "v2", "pw654321", 1_900_000_000);
        crate::state::test_set_keychain_fail_store(true);
        let err =
            commit_imported_version(&home, &v2m, "v2", "pw654321", 1_700_000_001, &persist_ok)
                .expect_err("keychain failure must block switch");
        assert!(format!("{err}").contains("keychain") || format!("{err}").contains("钥匙串"));
        crate::state::test_set_keychain_fail_store(false);
        let resolved = resolve_imported(&home).unwrap();
        assert_eq!(resolved.version.as_deref(), Some(v1.version.as_str()));
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }

    /// P0-2：持久化失败回滚，不切换指针。
    #[test]
    fn commit_persist_failure_rolls_back() {
        let _guard = crate::state::lock_test_keychain();
        if !kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let home = fresh_home("persistfail");
        let v1m = make_materials(&home, "v1", "pw123456", 1_900_000_000);
        let v1 = commit_imported_version(&home, &v1m, "v1", "pw123456", 1_700_000_000, &persist_ok)
            .unwrap();
        let v2m = make_materials(&home, "v2", "pw654321", 1_900_000_000);
        let fail_persist = |_m: &VersionMeta| -> AppResult<()> {
            Err(AppError::Other("injected persist failure".into()))
        };
        let err =
            commit_imported_version(&home, &v2m, "v2", "pw654321", 1_700_000_001, &fail_persist)
                .expect_err("persist failure must roll back");
        assert!(format!("{err}").contains("persist"));
        let resolved = resolve_imported(&home).unwrap();
        assert_eq!(resolved.version.as_deref(), Some(v1.version.as_str()));
        assert_eq!(
            crate::state::load_imported_password_for(&v1.version)
                .unwrap()
                .as_deref(),
            Some("pw123456")
        );
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }

    /// P0-2：崩溃恢复 —— 指针已翻转则完成提交（清理旧版），否则回滚。
    #[test]
    fn crash_recovery_completes_or_rolls_back() {
        let home = fresh_home("crash");
        // v1 正常提交态。
        let v1dir = home.join("versions").join("v1");
        std::fs::create_dir_all(&v1dir).unwrap();
        for n in ["keystore.p12", "cert.cer", "profile.p7b"] {
            std::fs::write(v1dir.join(n), b"V1").unwrap();
        }
        std::fs::write(
            v1dir.join("meta.json"),
            serde_json::to_string(&VersionMeta {
                version: "v1".into(),
                alias: "a".into(),
                public_key_sha256: "FP".into(),
                cert_not_after: 1_900_000_000,
                profile_expires_at: 1_900_000_000,
                created_at: 1_700_000_000,
                self_signed: false,
            })
            .unwrap(),
        )
        .unwrap();
        write_current(&home, "v1").unwrap();
        // 场景 A：崩溃发生在指针翻转后 → 完成提交。
        let v2dir = home.join("versions").join("v2");
        std::fs::create_dir_all(&v2dir).unwrap();
        for n in ["keystore.p12", "cert.cer", "profile.p7b"] {
            std::fs::write(v2dir.join(n), b"V2").unwrap();
        }
        std::fs::write(
            v2dir.join("meta.json"),
            serde_json::to_string(&VersionMeta {
                version: "v2".into(),
                alias: "a".into(),
                public_key_sha256: "FP2".into(),
                cert_not_after: 1_900_000_000,
                profile_expires_at: 1_900_000_000,
                created_at: 1_700_000_000,
                self_signed: false,
            })
            .unwrap(),
        )
        .unwrap();
        write_journal(&home, "v2", Some("v1")).unwrap();
        write_current(&home, "v2").unwrap();
        // 崩溃在翻转后：前滚完成，调用方必须认领（state.rs 用版本元数据同步）。
        assert_eq!(
            recover_pending_commit(&home).unwrap(),
            RecoverOutcome::RolledForward {
                version: "v2".into()
            }
        );
        assert_eq!(read_current(&home).as_deref(), Some("v2"));
        assert!(!home.join("commit.json").exists());
        assert!(!v1dir.exists());
        // 场景 A2：首次导入（无旧版），崩溃在翻转后 → 同样前滚。
        let wdir = home.join("versions").join("w1");
        std::fs::create_dir_all(&wdir).unwrap();
        for n in ["keystore.p12", "cert.cer", "profile.p7b"] {
            std::fs::write(wdir.join(n), b"W1").unwrap();
        }
        std::fs::write(
            wdir.join("meta.json"),
            serde_json::to_string(&VersionMeta {
                version: "w1".into(),
                alias: "a".into(),
                public_key_sha256: "FPW".into(),
                cert_not_after: 1_900_000_000,
                profile_expires_at: 1_900_000_000,
                created_at: 1_700_000_000,
                self_signed: false,
            })
            .unwrap(),
        )
        .unwrap();
        write_journal(&home, "w1", None).unwrap();
        write_current(&home, "w1").unwrap();
        let _ = std::fs::remove_dir_all(home.join("versions").join("v2"));
        assert_eq!(
            recover_pending_commit(&home).unwrap(),
            RecoverOutcome::RolledForward {
                version: "w1".into()
            }
        );
        assert_eq!(read_current(&home).as_deref(), Some("w1"));
        // 场景 B：崩溃发生在指针翻转前 → 回滚。
        let v3dir = home.join("versions").join("v3");
        std::fs::create_dir_all(&v3dir).unwrap();
        for n in ["keystore.p12", "cert.cer", "profile.p7b"] {
            std::fs::write(v3dir.join(n), b"V3").unwrap();
        }
        write_journal(&home, "v3", Some("w1")).unwrap();
        assert_eq!(
            recover_pending_commit(&home).unwrap(),
            RecoverOutcome::RolledBack
        );
        assert_eq!(read_current(&home).as_deref(), Some("w1"));
        assert!(!v3dir.exists());
        assert!(!home.join("commit.json").exists());
        // 场景 C：无 journal 时孤儿版本被回收，指针版本保留。
        let odir = home.join("versions").join("orphan");
        std::fs::create_dir_all(&odir).unwrap();
        std::fs::write(odir.join("keystore.p12"), b"O").unwrap();
        assert_eq!(recover_pending_commit(&home).unwrap(), RecoverOutcome::Idle);
        assert!(!odir.exists());
        assert!(home.join("versions").join("w1").exists());
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }

    /// P0-2：并发提交互斥串行，旧版被回收，只剩一个生效版本。
    #[test]
    fn concurrent_commits_serialize() {
        let _guard = crate::state::lock_test_keychain();
        if !kt_available() {
            eprintln!("SKIP: keytool missing");
            return;
        }
        let home = fresh_home("concurrent");
        let home_ref = &home;
        std::thread::scope(|s| {
            for (alias, pw) in [("cc1", "pw111111"), ("cc2", "pw222222")] {
                s.spawn(move || {
                    let prep = home_ref.join(format!("prep-{alias}"));
                    std::fs::create_dir_all(&prep).unwrap();
                    let staged = make_materials(&prep, alias, pw, 1_900_000_000);
                    commit_imported_version(
                        home_ref,
                        &staged,
                        alias,
                        pw,
                        1_700_000_000,
                        &persist_ok,
                    )
                    .unwrap();
                });
            }
        });
        let resolved = resolve_imported(&home).expect("one version must win");
        let version = resolved.version.expect("must be versioned");
        assert!(std::fs::read(&resolved.keystore).is_ok());
        assert!(crate::state::load_imported_password_for(&version)
            .unwrap()
            .is_some());
        let entries: Vec<_> = std::fs::read_dir(home.join("versions"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }

    /// P0-2：指针损坏且来源不明时，保留并回退 legacy 旧文件。
    #[test]
    fn corrupt_pointer_falls_back_to_legacy() {
        let home = fresh_home("legacy");
        std::fs::write(home.join("imported.p12"), b"LEGACY-KS").unwrap();
        std::fs::write(home.join("imported.cer"), b"LEGACY-CER").unwrap();
        std::fs::write(home.join("imported.p7b"), b"LEGACY-P7B").unwrap();
        std::fs::write(home.join("current"), b"no-such-version").unwrap();
        let resolved = resolve_imported(&home).expect("legacy must stay usable");
        assert_eq!(resolved.version, None);
        assert_eq!(std::fs::read(&resolved.keystore).unwrap(), b"LEGACY-KS");
        let _ = std::fs::remove_dir_all(home.parent().unwrap());
    }
}
