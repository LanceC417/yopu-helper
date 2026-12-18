//! 签名：子进程调用开源 hap-sign-tool（OpenHarmony 官方签名工具）。
//!
//! 流程：本地生成密钥对（.p12）→ 生成 CSR → AGC 签发调试证书（.cer）
//! → AGC 签发 Profile（.p7b）→ hap-sign-tool sign-app 签名 HAP。
//! 密钥与证书只存在用户本机应用数据目录，绝不上传、绝不入库。

use crate::agc::truncate;
use crate::error::{AppError, AppResult};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::process::Command;
use tokio::time::timeout;

const SIGN_TIMEOUT: Duration = Duration::from_secs(120);

/// 签名材料在本地的落点（应用数据目录下 signing/ 子目录）。
#[derive(Debug, Clone)]
pub struct SigningPaths {
    pub dir: PathBuf,
    pub keystore: PathBuf,
    pub csr: PathBuf,
    pub cert: PathBuf,
    pub profile: PathBuf,
}

impl SigningPaths {
    #[cfg(test)]
    pub fn imported_in_dir(dir: PathBuf) -> Self {
        Self {
            keystore: dir.join("imported.p12"),
            csr: dir.join("imported.csr"),
            cert: dir.join("imported.cer"),
            profile: dir.join("imported.p7b"),
            dir,
        }
    }

    #[cfg(test)]
    pub fn in_dir(dir: PathBuf) -> Self {
        Self {
            keystore: dir.join("debug.p12"),
            csr: dir.join("debug.csr"),
            cert: dir.join("debug.cer"),
            profile: dir.join("debug.p7b"),
            dir,
        }
    }

    pub fn ensure_dir(&self) -> AppResult<()> {
        std::fs::create_dir_all(&self.dir)?;
        Ok(())
    }
}

/// hap-sign-tool 调用器。工具以 jar 形式分发，需本机有 Java；
/// 也支持直接指定可执行文件路径（部分发行版提供原生二进制）。
pub struct SignTool {
    /// jar 路径或可执行文件路径
    tool_path: PathBuf,
    is_jar: bool,
}

impl SignTool {
    pub fn embedded() -> Self {
        Self {
            tool_path: PathBuf::new(),
            is_jar: false,
        }
    }

    /// 探测签名工具：用户指定路径 → DevEco Studio 内置 → SDK 常见位置。
    pub fn discover(user_path: Option<&str>) -> AppResult<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(p) = user_path {
            candidates.push(PathBuf::from(p));
        }
        if let Some(home) = dirs::home_dir() {
            candidates
                .push(home.join("Library/Huawei/Sdk/openharmony/toolchains/lib/hap-sign-tool.jar"));
            candidates.push(PathBuf::from(
                "/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains/lib/hap-sign-tool.jar",
            ));
            candidates.push(
                home.join("AppData/Local/Huawei/Sdk/openharmony/toolchains/lib/hap-sign-tool.jar"),
            );
            candidates.push(home.join("Huawei/Sdk/openharmony/toolchains/lib/hap-sign-tool.jar"));
        }
        for candidate in candidates {
            if candidate.is_file() {
                let is_jar = candidate
                    .extension()
                    .map(|e| e.eq_ignore_ascii_case("jar"))
                    .unwrap_or(false);
                return Ok(Self {
                    tool_path: candidate,
                    is_jar,
                });
            }
        }
        Err(AppError::SignToolNotFound)
    }

    async fn run(&self, args: &[String]) -> AppResult<String> {
        let mut cmd = if self.is_jar {
            let mut c = Command::new("java");
            c.arg("-jar").arg(&self.tool_path);
            c
        } else {
            Command::new(&self.tool_path)
        };
        cmd.args(args);
        cmd.kill_on_drop(true);
        let output = timeout(SIGN_TIMEOUT, cmd.output())
            .await
            .map_err(|_| AppError::Timeout {
                what: "签名工具执行".into(),
            })?
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    if self.is_jar {
                        return AppError::Other(
                            "未找到 Java 运行环境，hap-sign-tool 需要 Java。请安装 JDK 17+ 或 DevEco Studio 后重试。"
                                .into(),
                        );
                    }
                    return AppError::SignToolNotFound;
                }
                AppError::Io(e.to_string())
            })?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !output.status.success() {
            let detail = if stderr.is_empty() { stdout } else { stderr };
            // 即便工具或包装脚本意外回显完整命令行，也不把口令带到错误提示/日志。
            return Err(map_tool_error(&redact_tool_output(&detail, args)));
        }
        Ok(stdout)
    }

    /// 本地预检：在任何远程调用（设备注册/证书/Profile 申请）之前调用。
    /// 检查签名工具文件存在、Java 可用（jar 形态）、工具 `-h` 自检通过。
    /// 参数表已按 hap-sign-tool `-h` 帮助输出核对（generate-keypair / generate-csr
    /// / sign-app 必填项均已覆盖，generate-csr 必须带 -signAlg）。
    pub async fn preflight(&self) -> AppResult<()> {
        if self.tool_path.as_os_str().is_empty() {
            return Ok(());
        }
        if !self.tool_path.is_file() {
            return Err(AppError::SignToolNotFound);
        }
        if self.is_jar {
            let java_check = timeout(
                Duration::from_secs(10),
                Command::new("java").arg("-version").output(),
            )
            .await;
            let java_ok = matches!(java_check, Ok(Ok(out)) if out.status.success());
            if !java_ok {
                return Err(AppError::Other(
                    "未找到 Java 运行环境，hap-sign-tool 需要 Java。请安装 JDK 17+ 或 DevEco Studio 后重试。"
                        .into(),
                ));
            }
        }
        let help = self.run(&["-h".into()]).await.map_err(|e| match e {
            AppError::SignFailed(detail) => AppError::Other(format!("签名工具自检失败：{detail}")),
            other => other,
        })?;
        if !help.contains("sign-app") || !help.contains("generate-csr") {
            return Err(AppError::Other(
                "签名工具自检失败：帮助输出缺少 sign-app / generate-csr，请确认工具为官方 hap-sign-tool。"
                    .into(),
            ));
        }
        Ok(())
    }

    /// 生成密钥对并导出 CSR。keystore 已存在则复用（证书与密钥必须配对，
    /// 换密钥意味着旧证书作废，所以只在不存在时生成；绝不删除已有 keystore）。
    pub async fn ensure_keypair_and_csr(
        &self,
        paths: &SigningPaths,
        key_alias: &str,
        key_password: &str,
    ) -> AppResult<String> {
        paths.ensure_dir()?;
        if self.tool_path.as_os_str().is_empty() {
            paths.ensure_dir()?;
            let key = if paths.keystore.is_file() {
                unlock_key(&paths.keystore, key_password)?
            } else {
                let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
                save_key(&paths.keystore, key_password, &secret)?;
                secret
            };
            let csr =
                yopu_hdc_bridge::signing::build_csr_pem(&key).map_err(AppError::SignFailed)?;
            std::fs::write(&paths.csr, &csr)?;
            return Ok(csr);
        }
        if !paths.keystore.is_file() {
            self.run(&keypair_args(
                key_alias,
                key_password,
                &path_str(&paths.keystore),
            ))
            .await?;
        }
        self.run(&csr_args(
            key_alias,
            key_password,
            &path_str(&paths.keystore),
            &path_str(&paths.csr),
        ))
        .await?;
        let csr = std::fs::read_to_string(&paths.csr)
            .map_err(|e| AppError::SignFailed(format!("读取 CSR 失败：{e}")))?;
        if !csr.contains("CERTIFICATE REQUEST") {
            return Err(AppError::SignFailed(
                "生成的 CSR 内容异常，请检查签名工具版本。".into(),
            ));
        }
        Ok(csr)
    }

    /// 用调试证书 + Profile 签名 HAP，输出到 out_path。
    /// 参数已按 hap-sign-tool `-h` 帮助输出核对（localSign 必填项全覆盖）。
    pub async fn sign_hap(
        &self,
        paths: &SigningPaths,
        key_alias: &str,
        key_password: &str,
        in_hap: &str,
        out_hap: &Path,
    ) -> AppResult<()> {
        for (label, p) in [
            ("密钥库", &paths.keystore),
            ("调试证书", &paths.cert),
            ("Profile", &paths.profile),
        ] {
            if !p.is_file() {
                return Err(AppError::SignFailed(format!(
                    "{label}不存在（{}），请重新确认签名材料后再试。",
                    p.display()
                )));
            }
        }
        if !Path::new(in_hap).is_file() {
            return Err(AppError::InvalidHap(format!("文件不存在：{in_hap}")));
        }
        if out_hap.exists() {
            // 绝不复用/覆盖旧输出：否则工具未写文件时可能把上次产物误判为本次成功。
            return Err(AppError::SignFailed(
                "签名输出路径已存在，为避免把旧产物误判为本次成功，已停止签名；请重试以生成新的输出文件名。".into(),
            ));
        }
        // 使用前最终校验：导入时的有效性不代表现在仍有效。无论在线缓存还是
        // 离线导入、无论前端按钮状态如何，真正调用签名工具前都重新解析 Profile、
        // 检查证书有效期及密钥匹配；失败时既不调用工具，也不改动原文件。
        validate_materials_for_use(paths, key_alias, key_password, crate::agc::now_unix())?;
        if self.tool_path.as_os_str().is_empty() {
            let key = unlock_key(&paths.keystore, key_password)?;
            let (input, output, cert, profile) = (
                in_hap.to_owned(),
                path_str(out_hap),
                path_str(&paths.cert),
                path_str(&paths.profile),
            );
            return tokio::task::spawn_blocking(move || {
                yopu_hdc_bridge::signing::sign_with_key(
                    &input,
                    &output,
                    key,
                    &cert,
                    &profile,
                    yopu_hdc_bridge::signing::COMPATIBLE_VERSION,
                )
                .map_err(AppError::SignFailed)
            })
            .await
            .map_err(|_| AppError::SignFailed("内置签名任务中断".into()))?;
        }
        let result = self
            .run(&sign_app_args(
                key_alias,
                key_password,
                &path_str(&paths.cert),
                &path_str(&paths.profile),
                in_hap,
                &path_str(&paths.keystore),
                &path_str(out_hap),
            ))
            .await;
        if let Err(err) = result {
            let _ = std::fs::remove_file(out_hap);
            return Err(err);
        }
        if !out_hap.is_file() || std::fs::metadata(out_hap).map(|m| m.len()).unwrap_or(0) == 0 {
            let _ = std::fs::remove_file(out_hap);
            return Err(AppError::SignFailed(
                "签名工具执行完毕但未生成有效的输出文件，请检查工具版本与参数。".into(),
            ));
        }
        Ok(())
    }
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().to_string()
}

/// 与密钥算法配套的签名算法（ECC 密钥必须用 ECDSA 签名算法）。
pub const SIGN_ALG: &str = "SHA256withECDSA";
const KEY_ALG: &str = "ECC";
const KEY_SIZE: &str = "NIST-P-256";
const SUBJECT: &str = "C=CN,O=YOPU,OU=yopu-helper,CN=yopu-helper debug";

/// generate-keypair 参数（已按 `hap-sign-tool -h` 核对：-keyAlias/-keyAlg/-keySize/
/// -keystoreFile 必填；-keyPwd/-keystorePwd 可选但随命令一并传入）。
/// 路径按单个参数传递，不经 shell 拼接，含空格/中文路径同样安全。
pub fn keypair_args(key_alias: &str, key_password: &str, keystore_file: &str) -> Vec<String> {
    vec![
        "generate-keypair".into(),
        "-keyAlias".into(),
        key_alias.into(),
        "-keyPwd".into(),
        key_password.into(),
        "-keyAlg".into(),
        KEY_ALG.into(),
        "-keySize".into(),
        KEY_SIZE.into(),
        "-keystoreFile".into(),
        keystore_file.into(),
        "-keystorePwd".into(),
        key_password.into(),
    ]
}

/// generate-csr 参数（已按 `-h` 核对：-keyAlias/-subject/-signAlg/-keystoreFile
/// 必填；早期版本缺 -signAlg 会导致工具报错，本函数固定使用 SHA256withECDSA）。
pub fn csr_args(
    key_alias: &str,
    key_password: &str,
    keystore_file: &str,
    out_file: &str,
) -> Vec<String> {
    vec![
        "generate-csr".into(),
        "-keyAlias".into(),
        key_alias.into(),
        "-keyPwd".into(),
        key_password.into(),
        "-subject".into(),
        SUBJECT.into(),
        "-signAlg".into(),
        SIGN_ALG.into(),
        "-keystoreFile".into(),
        keystore_file.into(),
        "-keystorePwd".into(),
        key_password.into(),
        "-outFile".into(),
        out_file.into(),
    ]
}

/// sign-app（localSign）参数（已按 `-h` 核对必填项全覆盖）。
pub fn sign_app_args(
    key_alias: &str,
    key_password: &str,
    cert_file: &str,
    profile_file: &str,
    in_hap: &str,
    keystore_file: &str,
    out_file: &str,
) -> Vec<String> {
    vec![
        "sign-app".into(),
        "-mode".into(),
        "localSign".into(),
        "-keyAlias".into(),
        key_alias.into(),
        "-keyPwd".into(),
        key_password.into(),
        "-appCertFile".into(),
        cert_file.into(),
        "-profileFile".into(),
        profile_file.into(),
        "-inFile".into(),
        in_hap.into(),
        "-signAlg".into(),
        SIGN_ALG.into(),
        "-keystoreFile".into(),
        keystore_file.into(),
        "-keystorePwd".into(),
        key_password.into(),
        "-outFile".into(),
        out_file.into(),
    ]
}

/// keytool 调用统一追加 JVM 语言参数，锁定英文输出，避免按中文文案解析。
fn keytool_command() -> std::process::Command {
    let mut cmd = std::process::Command::new("keytool");
    cmd.args(["-J-Duser.language=en", "-J-Duser.country=US"]);
    cmd
}

fn keytool_missing_error() -> AppError {
    AppError::Other(
        "未找到 keytool（JDK 自带）。导入本地签名材料需要 JDK 17+，请安装后重试；已有在线/导入材料不受影响。"
            .into(),
    )
}

/// 校验待导入的密钥库（在临时目录中执行，不触碰正式材料），返回可绑入
/// 版本元数据的校验结论：
/// 1. 口令正确、别名存在（keytool 原语义，错误映射见 map_keystore_error）；
/// 2. 别名条目必须是 PrivateKeyEntry（有私钥；纯证书条目拒绝）；
/// 3. 条目证书与所选 .cer 的公钥（SubjectPublicKeyInfo）字节一致
///    —— 同一密钥经 CA 重签的证书（签发者/序列号/签名变化、公钥不变）通过，
///    整证书指纹比较会误拒，故不用指纹；
/// 4. 所选证书有效期独立校验（过期/未生效拒绝），签发者与主体是否相同
///    只作为自签信息返回，不阻塞导入。
///    使用 JDK 自带的 keytool 导出证书内容，DER 解析只用本文件内的最小
///    TLV 遍历，不引入新的密码学实现；口令只通过命令行参数传递，
///    不记入日志与错误信息。
#[derive(Debug)]
pub struct ImportedKeyCheck {
    /// 公钥 SHA-256（十六进制），用于版本元数据绑定同一密钥关系。
    pub public_key_sha256: String,
    /// 所选证书有效期结束（Unix 秒）。
    pub not_after: i64,
    /// 签发者与主体是否相同（自签证书为 true，仅信息性）。
    pub self_signed: bool,
}

// Online versions retain the old file layout for atomic recovery. The prefix distinguishes
// encrypted P-256 keys from legacy PKCS#12. The independent random key lives in the OS keyring.
const KEY_HEADER: &[u8] = b"YOPU-EC-1";
pub fn is_embedded_key(path: &Path) -> AppResult<bool> {
    use std::io::Read;
    let mut header = [0; KEY_HEADER.len()];
    let mut file = std::fs::File::open(path)?;
    match file.read_exact(&mut header) {
        Ok(()) => Ok(header == KEY_HEADER),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn wrapping_key(password: &str) -> AppResult<ring::aead::LessSafeKey> {
    let key = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, password.as_bytes())
        .map_err(|_| AppError::SignFailed("无法读取在线密钥凭据".into()))?;
    Ok(ring::aead::LessSafeKey::new(key))
}

fn save_key(path: &Path, password: &str, secret: &p256::SecretKey) -> AppResult<()> {
    use ring::aead::{Aad, Nonce};
    let nonce: [u8; 12] = rand::random();
    let mut ciphertext = secret.to_bytes().to_vec();
    wrapping_key(password)?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(KEY_HEADER),
            &mut ciphertext,
        )
        .map_err(|_| AppError::SignFailed("无法保护在线私钥".into()))?;
    let sealed = [KEY_HEADER, &nonce, &ciphertext].concat();
    std::fs::write(path, sealed)?;
    Ok(())
}

fn unlock_key(path: &Path, password: &str) -> AppResult<p256::SecretKey> {
    use ring::aead::{Aad, Nonce};
    let invalid = || AppError::SignFailed("在线密钥无法解密，请检查系统钥匙串。".into());
    let mut bytes = std::fs::read(path)?;
    if !bytes.starts_with(KEY_HEADER) {
        return Err(invalid());
    }
    let data = &mut bytes[KEY_HEADER.len()..];
    if data.len() != 12 + 32 + 16 {
        return Err(invalid());
    }
    let (nonce, ciphertext) = data.split_at_mut(12);
    let clear = wrapping_key(password)?
        .open_in_place(
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| invalid())?,
            Aad::from(KEY_HEADER),
            ciphertext,
        )
        .map_err(|_| invalid())?;
    let key = p256::SecretKey::from_slice(clear).map_err(|_| invalid());
    clear.fill(0);
    key
}

pub fn verify_imported_keystore(
    keystore: &Path,
    alias: &str,
    password: &str,
    cert: &Path,
) -> AppResult<ImportedKeyCheck> {
    if is_embedded_key(keystore)? {
        use p256::pkcs8::EncodePublicKey;
        let public = unlock_key(keystore, password)?
            .public_key()
            .to_public_key_der()
            .map_err(|_| AppError::SignFailed("无法验证密钥公钥".into()))?;
        return verify_certificate(cert, public.as_bytes());
    }
    let list_out = keytool_command()
        .args([
            "-list",
            "-v",
            "-keystore",
            &path_str(keystore),
            "-storepass",
            password,
            "-alias",
            alias,
        ])
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                return keytool_missing_error();
            }
            AppError::Io(e.to_string())
        })?;
    if !list_out.status.success() {
        let stderr = String::from_utf8_lossy(&list_out.stderr).to_string();
        return Err(map_keystore_error(&stderr));
    }
    let list_text = String::from_utf8_lossy(&list_out.stdout).to_string();
    match entry_type_of(&list_text) {
        Some(t) if t.eq_ignore_ascii_case("PrivateKeyEntry") => {}
        Some(t) if t.eq_ignore_ascii_case("trustedCertEntry") => {
            return Err(AppError::Other(
                "该别名只有证书、没有私钥，无法用于签名。请选择包含私钥的密钥库条目（PrivateKeyEntry）；已有材料未被改动。"
                    .into(),
            ));
        }
        Some(other) => {
            return Err(AppError::Other(format!(
                "该别名的条目类型为 {other}，无法用于签名；已有材料未被改动。"
            )));
        }
        None => {
            return Err(AppError::Other(
                "无法从密钥库中识别该别名的条目类型，请确认密钥库由 hap-sign-tool / DevEco 生成；已有材料未被改动。"
                    .into(),
            ));
        }
    }
    // 条目证书与所选证书分别导出/读取为 DER，比较公钥字节。
    let entry_der = export_entry_cert_der(keystore, alias, password)?;
    let entry_spki = cert_spki(&entry_der).ok_or_else(|| {
        AppError::Other(
            "密钥库条目证书解析失败，请确认密钥库由 hap-sign-tool / DevEco 生成。".into(),
        )
    })?;
    verify_certificate(cert, entry_spki)
}

fn verify_certificate(cert: &Path, entry_spki: &[u8]) -> AppResult<ImportedKeyCheck> {
    let user_der = read_cert_der(cert)?;
    let user_spki = cert_spki(&user_der).ok_or_else(|| {
        AppError::Other("证书文件无法解析，请选择 DevEco 导出的 .cer 文件。".into())
    })?;
    if entry_spki != user_spki {
        return Err(AppError::Other(
            "证书与私钥不匹配：所选 .cer 的公钥与密钥库中该别名的私钥不是同一对。请检查是否选错了文件；已有材料未被改动。"
                .into(),
        ));
    }
    let (not_before, not_after) = cert_validity(&user_der).ok_or_else(|| {
        AppError::Other("证书有效期解析失败，请选择 DevEco 导出的 .cer 文件。".into())
    })?;
    let now = crate::agc::now_unix();
    if now < not_before {
        return Err(AppError::Other(
            "所选证书尚未生效，请检查系统时间或更换有效期内的证书；已有材料未被改动。".into(),
        ));
    }
    if now > not_after {
        return Err(AppError::Other(
            "所选证书已过期，请使用有效期内的证书；已有材料未被改动。".into(),
        ));
    }
    let self_signed = match cert_issuer_subject(&user_der) {
        Some((issuer, subject)) => issuer == subject,
        None => false,
    };
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(user_spki);
    let public_key_sha256 = format!("{:x}", hasher.finalize());
    Ok(ImportedKeyCheck {
        public_key_sha256,
        not_after,
        self_signed,
    })
}

/// 签名前的材料有效性最终防线。先解析 Profile 二进制（严格 CMS + 有效期），
/// 再检查密钥库与证书；任一步失败均返回错误且不会派生子进程或改写文件。
/// `now` 允许测试到期边界。
pub fn validate_materials_for_use(
    paths: &SigningPaths,
    key_alias: &str,
    key_password: &str,
    now: i64,
) -> AppResult<ImportedKeyCheck> {
    let profile_bytes = std::fs::read(&paths.profile).map_err(|e| {
        AppError::SignFailed(format!(
            "无法读取签名 Profile（{e}）。已停止签名和安装，原文件未删除；请在设置中重新导入或重新申请有效材料。"
        ))
    })?;
    if let Err(detail) = validate_profile_bytes(&profile_bytes, now) {
        return Err(AppError::SignFailed(format!(
            "当前 Profile 已过期或无法解析（{detail}）。已停止签名和安装，原文件未删除；请在设置中重新导入或重新申请有效材料。"
        )));
    }
    let checked = verify_imported_keystore(&paths.keystore, key_alias, key_password, &paths.cert)
        .map_err(|err| match err {
            AppError::Other(detail)
                if detail.contains("已过期") || detail.contains("尚未生效") =>
            {
                AppError::SignFailed(format!(
                    "当前签名证书不可用（{detail}）已停止签名和安装，原文件未删除；请在设置中重新导入或重新申请有效材料。"
                ))
            }
            other => other,
        })?;
    if checked.not_after <= now {
        return Err(AppError::SignFailed(
            "当前签名证书已到到期边界，已停止签名和安装，原文件未删除；请在设置中重新导入或重新申请有效材料。".into(),
        ));
    }
    Ok(checked)
}

/// 从 `keytool -list -v`（英文）输出中读取条目类型。
fn entry_type_of(list_output: &str) -> Option<String> {
    for line in list_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Entry type:") {
            let value = rest.trim().to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

/// 用 keytool 导出别名条目的证书（DER），供公钥比较。
fn export_entry_cert_der(keystore: &Path, alias: &str, password: &str) -> AppResult<Vec<u8>> {
    let out = keytool_command()
        .args([
            "-exportcert",
            "-keystore",
            &path_str(keystore),
            "-storepass",
            password,
            "-alias",
            alias,
        ])
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                return keytool_missing_error();
            }
            AppError::Io(e.to_string())
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        return Err(map_keystore_error(&stderr));
    }
    if out.stdout.is_empty() {
        return Err(AppError::Other("密钥库条目证书导出为空。".into()));
    }
    Ok(out.stdout)
}

/// 字节 → hex（sha256）：在线 cert+Profile 绑定与版本元数据用；
/// 绝不用于口令或密钥（口令只存钥匙串）。
/// P0-3 在线版本缓存待用，暂未接线。
#[allow(dead_code)]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// 证书字节（PEM 或 DER）→ 到期时间 Unix 秒。
/// 不可解析/缺有效期即视为“明确无效”（P0-3：只在此时才重新申请证书）。
/// P0-3 在线版本缓存待用，暂未接线。
#[allow(dead_code)]
pub fn cert_not_after_der(raw: &[u8]) -> AppResult<i64> {
    let der = cert_bytes_to_der(raw)?;
    cert_validity(&der)
        .map(|(_, not_after)| not_after)
        .ok_or_else(|| AppError::Other("证书有效期无法解析，视为无效证书。".into()))
}

/// PEM 解 base64 / DER 直读；外层必须是 ASN.1 SEQUENCE，否则视为不可解析。
/// 读取 .cer 文件：PEM（含 BEGIN CERTIFICATE）解 base64，否则按 DER 直接读取；
/// 外层必须是 ASN.1 SEQUENCE，否则视为不可解析。
fn read_cert_der(cert: &Path) -> AppResult<Vec<u8>> {
    let raw = std::fs::read(cert)?;
    cert_bytes_to_der(&raw)
}

fn cert_bytes_to_der(raw: &[u8]) -> AppResult<Vec<u8>> {
    let text = String::from_utf8_lossy(raw);
    let der = if text.contains("BEGIN CERTIFICATE") {
        let b64: String = text
            .lines()
            .filter(|line| {
                let t = line.trim();
                !t.is_empty() && !t.starts_with("-----")
            })
            .collect();
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            b64.trim().as_bytes(),
        )
        .map_err(|_| AppError::Other("证书文件无法解析，请选择 DevEco 导出的 .cer 文件。".into()))?
    } else {
        raw.to_vec()
    };
    if der.len() < 2 || der[0] != 0x30 {
        return Err(AppError::Other(
            "证书文件无法解析，请选择 DevEco 导出的 .cer 文件。".into(),
        ));
    }
    Ok(der)
}

/// 最小 DER TLV 遍历：返回顶层 (tag, 内容切片) 列表。
/// 只支持定长 short/long 形式（证书 DER 均为定长），不支持不定长。
fn der_children(data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 2 > data.len() {
            return None;
        }
        let tag = data[pos];
        let first = data[pos + 1] as usize;
        let (len, header) = if first < 0x80 {
            (first, 2usize)
        } else {
            let count = first & 0x7f;
            if count == 0 || count > 4 || pos + 2 + count > data.len() {
                return None;
            }
            let mut len = 0usize;
            for i in 0..count {
                len = (len << 8) | data[pos + 2 + i] as usize;
            }
            (len, 2 + count)
        };
        let start = pos.checked_add(header)?;
        let end = start.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        out.push((tag, &data[start..end]));
        pos = end;
    }
    Some(out)
}

/// 证书 DER → TBSCertificate 内容。
/// 整张证书是单个 SEQUENCE{ tbs, 签名算法, 签名值 }，需展开两层。
fn cert_tbs(der: &[u8]) -> Option<&[u8]> {
    let top = der_children(der)?;
    if top.len() != 1 || top[0].0 != 0x30 {
        return None;
    }
    let cert_children = der_children(top[0].1)?;
    if cert_children.len() != 3 || cert_children[0].0 != 0x30 {
        return None;
    }
    Some(cert_children[0].1)
}

/// 证书 DER → SubjectPublicKeyInfo 内容字节。
/// TBSCertificate 子项中，唯一满足“SEQUENCE{ SEQUENCE, BIT STRING }”
/// 形状的就是 SPKI（有效期是两时间、签名算法是 OID+参数、
/// 颁发者/主体是 SET 集合），与版本/算法无关。
fn cert_spki(der: &[u8]) -> Option<&[u8]> {
    let tbs = cert_tbs(der)?;
    for (tag, content) in der_children(tbs)? {
        if tag != 0x30 {
            continue;
        }
        let inner = der_children(content)?;
        if inner.len() == 2 && inner[0].0 == 0x30 && inner[1].0 == 0x03 {
            return Some(content);
        }
    }
    None
}

/// 证书 DER → (生效时间, 到期时间) Unix 秒。
/// TBSCertificate 子项中唯一满足“SEQUENCE{ 时间, 时间 }”形状的就是有效期。
fn cert_validity(der: &[u8]) -> Option<(i64, i64)> {
    let tbs = cert_tbs(der)?;
    for (tag, content) in der_children(tbs)? {
        if tag != 0x30 {
            continue;
        }
        let inner = der_children(content)?;
        if inner.len() == 2
            && matches!(inner[0].0, 0x17 | 0x18)
            && matches!(inner[1].0, 0x17 | 0x18)
        {
            return Some((
                x509_time_to_unix(inner[0].0, inner[0].1)?,
                x509_time_to_unix(inner[1].0, inner[1].1)?,
            ));
        }
    }
    None
}

/// 证书 DER → (签发者 DER, 主体 DER)，用于自签判断。
fn cert_issuer_subject(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let tbs = cert_tbs(der)?;
    // TBSCertificate 顺序：[version?] serial signature issuer validity subject spki ...
    // 其中 issuer / subject 是 RDNSequence（SEQUENCE of SET），取第 1、2 个
    // “子项为 SET 的 SEQUENCE”即为二者。
    let mut names = Vec::new();
    for (tag, content) in der_children(tbs)? {
        if tag != 0x30 {
            continue;
        }
        let inner = der_children(content)?;
        if !inner.is_empty() && inner.iter().all(|(t, _)| *t == 0x31) {
            names.push(content);
            if names.len() == 2 {
                return Some((names[0], names[1]));
            }
        }
    }
    None
}

/// X.509 时间（UTCTime 0x17 / GeneralizedTime 0x18，均为 ASCII）→ Unix 秒。
fn x509_time_to_unix(tag: u8, bytes: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(bytes).ok()?;
    let (year, rest) = match tag {
        0x17 => {
            if s.len() < 11 {
                return None;
            }
            let yy: i64 = s[0..2].parse().ok()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..])
        }
        0x18 => {
            if s.len() < 13 {
                return None;
            }
            (s[0..4].parse().ok()?, &s[4..])
        }
        _ => return None,
    };
    if !rest.ends_with('Z') || rest.len() < 11 {
        return None;
    }
    let month: i64 = rest[0..2].parse().ok()?;
    let day: i64 = rest[2..4].parse().ok()?;
    let hour: i64 = rest[4..6].parse().ok()?;
    let minute: i64 = rest[6..8].parse().ok()?;
    let second: i64 = rest[8..10].parse().ok()?;
    Some(days_since_unix_epoch(year, month, day)? * 86_400 + hour * 3600 + minute * 60 + second)
}

/// 民用日期 → Unix 纪元天数（Howard Hinnant days_from_civil，不依赖时区）。
fn days_since_unix_epoch(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

/// keytool 校验失败映射：只区分“口令错 / 别名缺失 / 其他”，
/// 错误信息不携带口令与完整工具输出。
fn map_keystore_error(detail: &str) -> AppError {
    let lowered = detail.to_lowercase();
    if lowered.contains("password was incorrect")
        || lowered.contains("tampered")
        || lowered.contains("wrong password")
    {
        return AppError::Other(
            "密钥库口令错误：请输入该 .p12 文件的正确口令；已有材料未被改动。".into(),
        );
    }
    // keytool 输出随系统语言变化：英文 "Alias <x> does not exist"，
    // 中文“别名 <x> 不存在”。verify 路径已加 -J 参数锁定英文，这里兼容两种。
    if lowered.contains("does not exist")
        || lowered.contains("no such alias")
        || lowered.contains("不存在")
    {
        return AppError::Other(
            "密钥别名不存在：密钥库中没有该别名对应的密钥，请核对别名后再导入；已有材料未被改动。"
                .into(),
        );
    }
    AppError::Other(format!(
        "密钥库校验失败，请确认该文件由 hap-sign-tool / DevEco 生成：{}",
        truncate(detail, 200)
    ))
}

/// 把 hap-sign-tool 的英文报错映射为中文指引。注意：调用方不得把口令
/// 拼进错误信息，本函数只基于工具输出做匹配。
pub fn map_tool_error(detail: &str) -> AppError {
    let lowered = detail.to_lowercase();
    if lowered.contains("keystore password was incorrect")
        || lowered.contains("keystore was tampered")
        || lowered.contains("password was incorrect")
        || lowered.contains("wrong password")
        || lowered.contains("incorrect password")
    {
        return AppError::Other(
            "密钥库口令错误：本地口令与密钥库不匹配，旧材料未自动删除。请检查是否更换或手动修改过密钥库；导入的 .p12 请核对原口令后重新导入，在线材料请在应用内重新申请（不会覆盖仍有效的旧版本）。"
                .into(),
        );
    }
    if lowered.contains("does not exist") && lowered.contains("alias")
        || lowered.contains("no such alias")
    {
        return AppError::Other(
            "密钥别名不存在：密钥库中没有该别名对应的密钥，旧材料未自动删除。请检查导入材料填写的别名是否与该 .p12 一致，或重新导入正确材料。"
                .into(),
        );
    }
    if lowered.contains("no such file") || lowered.contains("file not found") {
        return AppError::SignFailed(format!("签名工具找不到输入文件：{}", truncate(detail, 240)));
    }
    if lowered.contains("invalid keystore") || lowered.contains("keystore format") {
        return AppError::Other(
            "密钥库文件格式无效：请选择 hap-sign-tool / DevEco 生成的 .p12 / .jks 密钥库。".into(),
        );
    }
    // 未知错误只保留有限长度，避免把大段内部堆栈或环境信息直接暴露到界面。
    AppError::SignFailed(truncate(detail, 240))
}

/// 工具输出脱敏：只替换作为口令参数值的实际内容，便于诊断的错误关键词仍可匹配。
pub fn redact_tool_output(output: &str, args: &[String]) -> String {
    let mut redacted = output.to_string();
    for pair in args.windows(2) {
        if matches!(pair[0].as_str(), "-keyPwd" | "-keystorePwd") && !pair[1].is_empty() {
            redacted = redacted.replace(&pair[1], "***");
        }
    }
    redacted
}

/// 签名输出路径：在原包旁生成 `<name>-signed.hap`，不覆盖原包。
pub fn signed_output_path(in_hap: &str) -> PathBuf {
    let p = Path::new(in_hap);
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "app".to_string());
    let parent = p.parent().unwrap_or_else(|| Path::new("."));
    parent.join(format!("{stem}-signed.hap"))
}

/// 为本次签名分配不会命中已有文件的新路径。旧产物保留给用户，但绝不作为
/// 本次输出参与校验或安装；同一毫秒的并发调用由进程内序号区分。
pub fn fresh_signed_output_path(in_hap: &str) -> PathBuf {
    static OUTPUT_SEQ: AtomicU64 = AtomicU64::new(0);
    let first = signed_output_path(in_hap);
    if !first.exists() {
        return first;
    }
    let p = Path::new(in_hap);
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "app".to_string());
    let parent = p.parent().unwrap_or_else(|| Path::new("."));
    loop {
        let seq = OUTPUT_SEQ.fetch_add(1, Ordering::Relaxed);
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let candidate = parent.join(format!("{stem}-signed-{millis}-{seq}.hap"));
        if !candidate.exists() {
            return candidate;
        }
    }
}

/// 导入时 Profile 强校验：必须可解析出到期时间且尚未过期，返回到期时间。
/// 与 profile_expiry 的“尽力解析”不同：无法解析或已过期的 Profile 在此拒绝，
/// 旧版“解析失败也不影响流程”正是 P0-2 指出的问题。
pub fn validate_profile_bytes(profile_bytes: &[u8], now: i64) -> AppResult<i64> {
    let der = normalize_profile_bytes(profile_bytes).ok_or_else(|| {
        AppError::Other(
            "Profile 文件无法解析，请选择 DevEco 导出的 .p7b 文件；已有材料未被改动。".into(),
        )
    })?;
    if der.len() < 2 || der[0] != 0x30 {
        return Err(AppError::Other(
            "Profile 文件无法解析（不是合法的 CMS/PKCS#7 封装），请用 DevEco 导出的 .p7b 文件；已有材料未被改动。".into(),
        ));
    }
    let inner = p7b_inner_json(&der).ok_or_else(|| {
        AppError::Other(
            "Profile 不是合法的 CMS/PKCS#7 封装（无法提取内嵌配置），请用 DevEco 导出的 .p7b 文件；已有材料未被改动。".into(),
        )
    })?;
    let expires_at = profile_json_expiry(&inner).ok_or_else(|| {
        AppError::Other("Profile 缺少有效期字段，无法确认可用时间；已有材料未被改动。".into())
    })?;
    if expires_at <= now {
        return Err(AppError::Other(
            "Profile 已过期（到期时间早于当前），请重新申请后再导入；已有材料未被改动。".into(),
        ));
    }
    Ok(expires_at)
}

/// 内嵌 JSON → 到期时间（Unix 秒，毫秒自动换算）。字段缺失返回 None。
fn profile_json_expiry(inner: &[u8]) -> Option<i64> {
    let value: serde_json::Value = serde_json::from_slice(inner).ok()?;
    profile_value_expiry(&value)
}

fn profile_value_expiry(value: &serde_json::Value) -> Option<i64> {
    let raw = [
        value.pointer("/validity/not-after"),
        value.pointer("/validity/notAfter"),
        value.pointer("/not-after"),
        value.pointer("/expireTime"),
        value.pointer("/expiresAt"),
    ]
    .into_iter()
    .flatten()
    .find_map(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })?;
    Some(if raw > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    })
}

fn normalize_profile_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    let text = String::from_utf8_lossy(raw);
    if text.contains("BEGIN PKCS7") || text.contains("BEGIN CMS") {
        let clean: String = text
            .lines()
            .filter(|line| !line.trim().starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        return base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            clean.trim().as_bytes(),
        )
        .ok();
    }
    (!raw.is_empty()).then(|| raw.to_vec())
}

fn der_read(data: &[u8], offset: usize) -> Option<(u8, usize, usize, usize)> {
    if offset + 2 > data.len() {
        return None;
    }
    let tag = data[offset];
    let first = data[offset + 1] as usize;
    let (len, header) = if first < 0x80 {
        (first, 2usize)
    } else {
        let count = first & 0x7f;
        if count == 0 || count > 4 || offset + 2 + count > data.len() {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | data[offset + 2 + i] as usize;
        }
        (len, 2 + count)
    };
    let start = offset.checked_add(header)?;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, start, end, end))
}

fn p7b_inner_json(der: &[u8]) -> Option<Vec<u8>> {
    // 全绝对偏移遍历：ContentInfo → [0] → SignedData →
    // encapContentInfo(data) → [0] → OCTET STRING，且 SignedData 以
    // SignerInfos SET(0x31) 结尾；整体 DER 不允许尾随垃圾。
    // 旧实现混用了切片相对偏移，CMS 路径实际从未走通（全靠大括号
    // fallback），此处修正并与共享 Rust 核心对齐严格化。
    const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let (tag, _, _, top_next) = der_read(der, 0)?;
    if tag != 0x30 || top_next != der.len() {
        return None;
    }
    // ContentInfo 子项：contentType 必须是 signedData OID，[0] 在后。
    let (t0, os0, oe0, n0) = der_read(der, der_content_start(der)?)?;
    if t0 != 0x06 || &der[os0..oe0] != OID_SIGNED_DATA {
        return None;
    }
    let (t1, c1s, _, _) = der_read(der, n0)?;
    if t1 != 0xa0 {
        return None;
    }
    // [0] 内容即 SignedData SEQUENCE。
    let (t2, sds, sde, _) = der_read(der, c1s)?;
    if t2 != 0x30 {
        return None;
    }
    // SignedData 子项：version、digestAlgorithms、encapContentInfo、
    // SignerInfos（必须以 SET 结尾且恰好填满 SignedData 内容）。
    let (_, _, _, p1) = der_read(der, sds)?;
    let (_, _, _, p2) = der_read(der, p1)?;
    let (te, es, _, p3) = der_read(der, p2)?;
    if te != 0x30 {
        return None;
    }
    let (ts, _, se, _) = der_read(der, p3)?;
    if ts != 0x31 || se != sde {
        return None;
    }
    // encapContentInfo 子项：eContentType 必须是 data OID，第 2 个是 [0]。
    let (to, tos, toe, m0) = der_read(der, es)?;
    if to != 0x06 || &der[tos..toe] != OID_DATA {
        return None;
    }
    let (ta, r#as, _, _) = der_read(der, m0)?;
    if ta != 0xa0 {
        return None;
    }
    let (tg, os, oe, _) = der_read(der, r#as)?;
    if tg != 0x04 {
        return None;
    }
    Some(der[os..oe].to_vec())
}

/// 首个 TLV 的内容起始偏移（绝对）。
fn der_content_start(der: &[u8]) -> Option<usize> {
    let (_, s, _, _) = der_read(der, 0)?;
    Some(s)
}

/// 最小 DER TLV（短/长形式），用于合成 CMS 夹具。
#[cfg(test)]
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::new();
        let mut n = len;
        while n > 0 {
            bytes.push((n & 0xff) as u8);
            n >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

/// 合成最小 CMS SignedData 封装（ContentInfo → SignedData →
/// encapContentInfo(data) → OCTET STRING(json)），不含签名者信息与
/// 真实密钥，仅供导入强校验的形状测试与版本存储夹具使用。
#[cfg(test)]
pub(crate) fn cms_wrap(json: &[u8]) -> Vec<u8> {
    const OID_DATA: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
    ];
    const OID_SIGNED_DATA: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
    ];
    let octet = tlv(0x04, json);
    let ec_a0 = tlv(0xa0, &octet);
    let mut encap = Vec::new();
    encap.extend_from_slice(OID_DATA);
    encap.extend_from_slice(&ec_a0);
    let encap = tlv(0x30, &encap);
    let mut sd = Vec::new();
    sd.extend_from_slice(&tlv(0x02, &[0x01]));
    sd.extend_from_slice(&tlv(0x31, &[]));
    sd.extend_from_slice(&encap);
    sd.extend_from_slice(&tlv(0x31, &[]));
    let sd = tlv(0x30, &sd);
    let a0 = tlv(0xa0, &sd);
    let mut outer = Vec::new();
    outer.extend_from_slice(OID_SIGNED_DATA);
    outer.extend_from_slice(&a0);
    tlv(0x30, &outer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_key_rejects_corruption_and_wrong_keyring_entry() {
        let path = std::env::temp_dir().join(format!("yopu-{}.key", rand::random::<u64>()));
        let password = crate::state::new_random_password();
        let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
        save_key(&path, &password, &secret).unwrap();
        assert!(is_embedded_key(&path).unwrap());
        assert_eq!(
            unlock_key(&path, &password).unwrap().public_key(),
            secret.public_key()
        );
        assert!(unlock_key(&path, &crate::state::new_random_password()).is_err());
        let mut bytes = std::fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(unlock_key(&path, &password).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn signed_output_path_appends_suffix() {
        assert_eq!(
            signed_output_path("/tmp/clashh.hap"),
            PathBuf::from("/tmp/clashh-signed.hap")
        );
        assert_eq!(
            signed_output_path("app.hap"),
            PathBuf::from("app-signed.hap")
        );
    }

    #[test]
    fn fresh_signing_output_never_reuses_existing_file() {
        let dir = std::env::temp_dir().join(format!("yopu-signed-output-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join("demo (1).hap");
        std::fs::write(&input, b"original").unwrap();
        let input_str = input.to_string_lossy().to_string();
        let first = fresh_signed_output_path(&input_str);
        assert_eq!(first, dir.join("demo (1)-signed.hap"));
        std::fs::write(&first, b"stale previous output").unwrap();
        let second = fresh_signed_output_path(&input_str);
        assert_ne!(second, first);
        assert_eq!(second.parent(), Some(dir.as_path()));
        assert!(!second.exists());
        // 旧输出和用户原文件都不被覆盖或删除。
        assert_eq!(std::fs::read(&first).unwrap(), b"stale previous output");
        assert_eq!(std::fs::read(&input).unwrap(), b"original");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generic_tool_errors_are_redacted_and_bounded() {
        let args = sign_app_args(
            "alias",
            "TOP-SECRET-pw-123",
            "/tmp/k.cer",
            "/tmp/k.p7b",
            "/tmp/in.hap",
            "/tmp/k.p12",
            "/tmp/out.hap",
        );
        assert!(!format!("{args:?}").contains("***"));
        let output = format!("tool echoed TOP-SECRET-pw-123\n{}", "x".repeat(2000));
        let clean = redact_tool_output(&output, &args);
        assert!(!clean.contains("TOP-SECRET-pw-123"));
        assert!(clean.contains("tool echoed ***"));
        let err = map_tool_error(&clean).to_string();
        assert!(!err.contains("TOP-SECRET-pw-123"));
        assert!(err.len() < 360, "错误详情必须有长度上限");
        // 语义错误仍可在脱敏后正确识别。
        let semantic =
            redact_tool_output("Keystore was tampered with, password was incorrect", &args);
        assert!(map_tool_error(&semantic).to_string().contains("口令"));
    }

    #[test]
    fn signing_paths_layout() {
        let paths = SigningPaths::in_dir(PathBuf::from("/data/signing"));
        assert_eq!(paths.keystore, PathBuf::from("/data/signing/debug.p12"));
        assert_eq!(paths.profile, PathBuf::from("/data/signing/debug.p7b"));
        let imported = SigningPaths::imported_in_dir(PathBuf::from("/data/signing"));
        assert_eq!(
            imported.keystore,
            PathBuf::from("/data/signing/imported.p12")
        );
        assert_eq!(
            imported.profile,
            PathBuf::from("/data/signing/imported.p7b")
        );
    }

    /// P0-02 回归：导入时 Profile 必须可解析且未过期。
    /// 修前 profile_expiry 返回 None 也照常导入（“不影响流程”）。
    #[test]
    fn profile_validation_rejects_garbage_and_expired() {
        let now = 1_700_000_000;
        let err = validate_profile_bytes(b"NOT-A-PROFILE", now).expect_err("garbage must reject");
        assert!(format!("{err}").contains("无法解析"));
        let expired = cms_wrap(br#"{"validity":{"not-after":100}}"#);
        let err = validate_profile_bytes(&expired, now).expect_err("expired must reject");
        assert!(format!("{err}").contains("已过期"));
        let valid = cms_wrap(br#"{"validity":{"not-after":1900000000}}"#);
        assert_eq!(validate_profile_bytes(&valid, now).unwrap(), 1_900_000_000);
    }

    /// P0-3 回归：在线证书轮换只看“明确无效”（不可解析/已过期/未生效）。
    /// 修前 prepare 每次都重新申请证书（浪费配额），且无法判断在用证书状态。
    #[test]
    fn cert_not_after_der_rejects_garbage() {
        let err = cert_not_after_der(b"NOT-A-CERT").expect_err("garbage must reject");
        assert!(format!("{err}").contains("无法解析"));
    }

    /// P0-3 回归：真证书 DER 可读出到期时间（keytool 合成，临时目录）。
    #[test]
    fn cert_not_after_der_reads_real_cert() {
        if !require_kt() {
            return;
        }
        let dir =
            std::env::temp_dir().join(format!("yopu-cert-exp-{:?}", std::time::SystemTime::now()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ks = dir.join("t.p12");
        let out = kt(&[
            "-genkeypair",
            "-alias",
            "t",
            "-keyalg",
            "EC",
            "-keysize",
            "256",
            "-keystore",
            ks.to_str().unwrap(),
            "-storetype",
            "PKCS12",
            "-storepass",
            "pw123456",
            "-keypass",
            "pw123456",
            "-dname",
            "CN=t",
            "-validity",
            "30",
        ])
        .unwrap();
        assert!(out.status.success());
        let cer = dir.join("t.cer");
        let out = kt(&[
            "-exportcert",
            "-alias",
            "t",
            "-keystore",
            ks.to_str().unwrap(),
            "-storepass",
            "pw123456",
            "-file",
            cer.to_str().unwrap(),
        ])
        .unwrap();
        assert!(out.status.success());
        let raw = std::fs::read(&cer).unwrap();
        let not_after = cert_not_after_der(&raw).unwrap();
        assert!(not_after > crate::agc::now_unix());
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P0-2 独立发现（lead 旁路审查）：裸 JSON 即使有效期在未来也不得
    /// 通过导入强校验——真实 .p7b 必须是 CMS SignedData 封装。
    /// 修前 validate 经 plain-JSON fallback 把裸 JSON 当有效 Profile。
    #[test]
    fn strict_profile_rejects_bare_json() {
        let now = 1_700_000_000;
        let bare = br#"{"validity":{"not-after":1900000000}}"#;
        let err = validate_profile_bytes(bare, now).expect_err("bare JSON must reject");
        let msg = format!("{err}");
        assert!(
            msg.contains("无法解析") || msg.contains("CMS"),
            "unexpected: {msg}"
        );
    }

    #[test]
    fn strict_profile_accepts_minimal_cms() {
        let now = 1_700_000_000;
        let json = br#"{"validity":{"not-after":1900000000}}"#;
        assert_eq!(
            validate_profile_bytes(&cms_wrap(json), now).unwrap(),
            1_900_000_000
        );
        let expired = br#"{"validity":{"not-after":100}}"#;
        let err = validate_profile_bytes(&cms_wrap(expired), now).expect_err("expired must reject");
        assert!(format!("{err}").contains("已过期"));
        let noval = br#"{"foo":1}"#;
        let err = validate_profile_bytes(&cms_wrap(noval), now)
            .expect_err("missing validity must reject");
        assert!(format!("{err}").contains("有效期"));
    }

    /// 与 cms_wrap 同形但省略末尾 SignerInfos SET：真实 CMS 必有此字段。
    fn cms_wrap_no_signers(json: &[u8]) -> Vec<u8> {
        const OID_DATA: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01,
        ];
        const OID_SIGNED_DATA: &[u8] = &[
            0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
        ];
        let octet = tlv(0x04, json);
        let ec_a0 = tlv(0xa0, &octet);
        let mut encap = Vec::new();
        encap.extend_from_slice(OID_DATA);
        encap.extend_from_slice(&ec_a0);
        let encap = tlv(0x30, &encap);
        let mut sd = Vec::new();
        sd.extend_from_slice(&tlv(0x02, &[0x01]));
        sd.extend_from_slice(&tlv(0x31, &[]));
        sd.extend_from_slice(&encap);
        let sd = tlv(0x30, &sd);
        let a0 = tlv(0xa0, &sd);
        let mut outer = Vec::new();
        outer.extend_from_slice(OID_SIGNED_DATA);
        outer.extend_from_slice(&a0);
        tlv(0x30, &outer)
    }

    /// lead 对齐：无 SignerInfos/尾随垃圾/encap 非 data OID 一律拒绝。
    #[test]
    fn strict_profile_rejects_malformed_cms() {
        let now = 1_700_000_000;
        let json = br#"{"validity":{"not-after":1900000000}}"#;
        let good = cms_wrap(json);
        assert_eq!(validate_profile_bytes(&good, now).unwrap(), 1_900_000_000);
        // 缺 SignerInfos。
        let no_signers = cms_wrap_no_signers(json);
        assert!(
            validate_profile_bytes(&no_signers, now).is_err(),
            "missing SignerInfos must reject"
        );
        // 尾随垃圾。
        let mut trailing = good.clone();
        trailing.extend_from_slice(&[0x00]);
        assert!(
            validate_profile_bytes(&trailing, now).is_err(),
            "trailing bytes must reject"
        );
        // encapContentInfo 被篡改为非 data OID。
        let mut wrong_oid = good.clone();
        let needle = [0x01u8, 0x07, 0x01];
        let pos = wrong_oid
            .windows(3)
            .position(|w| w == needle)
            .expect("encap data OID present");
        wrong_oid[pos + 2] = 0x00;
        assert!(
            validate_profile_bytes(&wrong_oid, now).is_err(),
            "non-data encap OID must reject"
        );
    }

    /// 测试合成材料：运行 keytool（英文输出），返回 true 表示环境可用。
    /// 所有合成材料只写临时目录，不触碰真实签名配置。
    fn kt(args: &[&str]) -> Option<std::process::Output> {
        let mut full = vec!["-J-Duser.language=en", "-J-Duser.country=US"];
        full.extend_from_slice(args);
        std::process::Command::new("keytool")
            .args(&full)
            .output()
            .ok()
    }

    fn kt_available() -> bool {
        kt(&["-help"]).is_some()
    }

    fn require_kt() -> bool {
        if !kt_available() {
            eprintln!("SKIP: keytool missing");
            return false;
        }
        true
    }

    fn kt_case(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("yopu-p04-{name}-{nanos}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// P0-4 失败复现：同一密钥经 CA 重签的证书（公钥相同、整证书不同）
    /// 必须通过“私钥-证书匹配”校验；修前整证书指纹比较会误拒。
    #[test]
    fn same_key_ca_resigned_cert_passes_key_match() {
        if !require_kt() {
            return;
        }
        let dir = kt_case("resigned");
        let pw = "pw123456";
        let leaf = dir.join("leaf.p12");
        let csr = dir.join("leaf.csr");
        let ca = dir.join("ca.p12");
        let resigned = dir.join("resigned.cer");
        let original = dir.join("original.cer");
        let gen = |store: &Path, alias: &str, dname: &str, extra: &[&str]| {
            let mut args = vec![
                "-genkeypair",
                "-keystore",
                store.to_str().unwrap(),
                "-storetype",
                "PKCS12",
                "-alias",
                alias,
                "-storepass",
                pw,
                "-keypass",
                pw,
                "-keyalg",
                "EC",
                "-keysize",
                "256",
                "-validity",
                "365",
                "-dname",
                dname,
            ];
            args.extend_from_slice(extra);
            let out = kt(&args).expect("keytool genkeypair");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        gen(&leaf, "leaf", "CN=Leaf", &[]);
        gen(&ca, "ca", "CN=TestCA", &["-ext", "bc:critical=ca:true"]);
        let out = kt(&[
            "-certreq",
            "-keystore",
            leaf.to_str().unwrap(),
            "-storepass",
            pw,
            "-alias",
            "leaf",
            "-file",
            csr.to_str().unwrap(),
        ])
        .expect("keytool certreq");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = kt(&[
            "-gencert",
            "-keystore",
            ca.to_str().unwrap(),
            "-storepass",
            pw,
            "-alias",
            "ca",
            "-infile",
            csr.to_str().unwrap(),
            "-outfile",
            resigned.to_str().unwrap(),
            "-validity",
            "365",
        ])
        .expect("keytool gencert");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = kt(&[
            "-exportcert",
            "-keystore",
            leaf.to_str().unwrap(),
            "-storepass",
            pw,
            "-alias",
            "leaf",
            "-file",
            original.to_str().unwrap(),
        ])
        .expect("keytool exportcert");
        assert!(out.status.success());
        // 两张证书整内容不同（签发者/序列号/签名变了），公钥相同。
        assert_ne!(
            std::fs::read(&original).unwrap(),
            std::fs::read(&resigned).unwrap()
        );
        verify_imported_keystore(&leaf, "leaf", pw, &resigned)
            .map(|c| {
                assert!(!c.self_signed);
                assert!(!c.public_key_sha256.is_empty());
            })
            .expect("同密钥 CA 重签证书必须通过私钥匹配");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P0-04 回归：证书有效期独立校验 —— 同一私钥、已过期的所选证书
    /// 必须拒绝，且报错指向证书过期（与口令/别名/Profile 过期区分开）。
    /// 全 keytool 合成：CA 签发 startdate=2020、validity=1 天的过期证书。
    #[test]
    fn rejects_expired_user_cert() {
        if !require_kt() {
            return;
        }
        let dir = std::env::temp_dir().join("yopu-p04-expired");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ks = dir.join("k.p12");
        let csr = dir.join("leaf.csr");
        let expired = dir.join("leaf-expired.cer");
        let gen = |alias: &str| {
            kt(&[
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
                "pw123456",
                "-storetype",
                "PKCS12",
                "-dname",
                "CN=T",
            ])
        };
        assert!(gen("ca").unwrap().status.success());
        assert!(gen("leaf").unwrap().status.success());
        assert!(kt(&[
            "-certreq",
            "-alias",
            "leaf",
            "-keystore",
            ks.to_str().unwrap(),
            "-storepass",
            "pw123456",
            "-file",
            csr.to_str().unwrap(),
        ])
        .unwrap()
        .status
        .success());
        assert!(kt(&[
            "-gencert",
            "-alias",
            "ca",
            "-keystore",
            ks.to_str().unwrap(),
            "-storepass",
            "pw123456",
            "-infile",
            csr.to_str().unwrap(),
            "-outfile",
            expired.to_str().unwrap(),
            "-startdate",
            "2020/01/01 00:00:00",
            "-validity",
            "1",
        ])
        .unwrap()
        .status
        .success());
        assert!(kt(&[
            "-importcert",
            "-noprompt",
            "-alias",
            "leaf",
            "-keystore",
            ks.to_str().unwrap(),
            "-storepass",
            "pw123456",
            "-file",
            expired.to_str().unwrap(),
        ])
        .unwrap()
        .status
        .success());
        let err = verify_imported_keystore(&ks, "leaf", "pw123456", &expired)
            .expect_err("expired user cert must be rejected");
        let msg = format!("{err}");
        assert!(msg.contains("已过期"), "unexpected message: {msg}");
        assert!(!msg.contains("pw123456"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P0-4 失败复现：只有证书、没有私钥的条目必须拒绝；
    /// 修前指纹相等会误通过。
    #[test]
    fn rejects_cert_only_entry_without_private_key() {
        if !require_kt() {
            return;
        }
        let dir = kt_case("certonly");
        let pw = "pw123456";
        let leaf = dir.join("leaf.p12");
        let only = dir.join("only.p12");
        let cer = dir.join("a.cer");
        let out = kt(&[
            "-genkeypair",
            "-keystore",
            leaf.to_str().unwrap(),
            "-storetype",
            "PKCS12",
            "-alias",
            "leaf",
            "-storepass",
            pw,
            "-keypass",
            pw,
            "-keyalg",
            "EC",
            "-keysize",
            "256",
            "-validity",
            "30",
            "-dname",
            "CN=Leaf",
        ])
        .expect("keytool genkeypair");
        assert!(out.status.success());
        let out = kt(&[
            "-exportcert",
            "-keystore",
            leaf.to_str().unwrap(),
            "-storepass",
            pw,
            "-alias",
            "leaf",
            "-file",
            cer.to_str().unwrap(),
        ])
        .expect("keytool exportcert");
        assert!(out.status.success());
        let out = kt(&[
            "-importcert",
            "-noprompt",
            "-keystore",
            only.to_str().unwrap(),
            "-storetype",
            "PKCS12",
            "-storepass",
            pw,
            "-alias",
            "only",
            "-file",
            cer.to_str().unwrap(),
        ])
        .expect("keytool importcert");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let err =
            verify_imported_keystore(&only, "only", pw, &cer).expect_err("纯证书条目必须拒绝");
        assert!(format!("{err}").contains("私钥"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P0-02 回归：密钥库错误映射不泄露口令。
    #[test]
    fn keystore_errors_never_leak_password() {
        let wrong = map_keystore_error(
            "keytool error: java.io.IOException: keystore password was incorrect",
        );
        let msg = format!("{wrong}");
        assert!(msg.contains("口令错误"));
        let missing =
            map_keystore_error("keytool error: java.lang.Exception: Alias <foo> does not exist");
        assert!(format!("{missing}").contains("别名不存在"));
    }

    /// P0-01 回归：generate-csr 必须带 -signAlg，且覆盖 `-h` 全部必填项。
    #[test]
    fn csr_args_cover_required_flags() {
        let args = csr_args("alias", "pw", "/tmp/debug.p12", "/tmp/debug.csr");
        for flag in [
            "-keyAlias",
            "-keyPwd",
            "-subject",
            "-signAlg",
            "-keystoreFile",
            "-keystorePwd",
            "-outFile",
        ] {
            assert!(args.iter().any(|a| a == flag), "缺少参数 {flag}");
        }
        let pos = args.iter().position(|a| a == "-signAlg").unwrap();
        assert_eq!(args[pos + 1], SIGN_ALG);
        assert_eq!(args[pos + 1], "SHA256withECDSA");
    }

    /// P0-01 回归：generate-keypair 参数对照 `-h`（-keyAlias/-keyPwd/-keyAlg/-keySize/
    /// -keystoreFile/-keystorePwd）。
    #[test]
    fn keypair_args_cover_required_flags() {
        let args = keypair_args("alias", "pw", "/tmp/debug.p12");
        for flag in [
            "-keyAlias",
            "-keyPwd",
            "-keyAlg",
            "-keySize",
            "-keystoreFile",
            "-keystorePwd",
        ] {
            assert!(args.iter().any(|a| a == flag), "缺少参数 {flag}");
        }
        let alg = args.iter().position(|a| a == "-keyAlg").unwrap();
        assert_eq!(args[alg + 1], "ECC");
        let size = args.iter().position(|a| a == "-keySize").unwrap();
        assert_eq!(args[size + 1], "NIST-P-256");
    }

    /// P0-01 回归：sign-app（localSign）参数对照 `-h` 必填项。
    #[test]
    fn sign_app_args_cover_required_flags() {
        let args = sign_app_args(
            "alias",
            "pw",
            "app.cer",
            "debug.p7b",
            "in.hap",
            "debug.p12",
            "out.hap",
        );
        for flag in [
            "-mode",
            "-keyAlias",
            "-keyPwd",
            "-appCertFile",
            "-profileFile",
            "-inFile",
            "-signAlg",
            "-keystoreFile",
            "-keystorePwd",
            "-outFile",
        ] {
            assert!(args.iter().any(|a| a == flag), "缺少参数 {flag}");
        }
        assert_eq!(args[0], "sign-app");
        assert_eq!(args[2], "localSign");
    }

    /// 含空格/中文的路径必须保持为单个 argv 元素（不经 shell 拼接）。
    #[test]
    fn spaced_and_chinese_paths_stay_single_arg() {
        let ks = "/tmp/\u{6211}\u{7684} \u{5bc6}\u{94a5}\u{5e93}/debug store.p12";
        let args = csr_args("alias", "pw", ks, "/tmp/out.csr");
        let pos = args.iter().position(|a| a == "-keystoreFile").unwrap();
        assert_eq!(args[pos + 1], ks);
        assert_eq!(args.iter().filter(|a| a.as_str() == ks).count(), 1);
    }

    /// 工具报错必须映射为中文指引，且不得原样透出英文堆栈。
    #[test]
    fn tool_errors_map_to_chinese() {
        let err = map_tool_error("Error: Keystore was tampered with, or password was incorrect");
        assert!(err.to_string().contains("口令"), "{err}");
        let err = map_tool_error("key alias 'foo' does not exist in keystore");
        assert!(err.to_string().contains("别名"), "{err}");
        let err =
            map_tool_error("java.io.FileNotFoundException: app.cer (No such file or directory)");
        assert!(err.to_string().contains("找不到"), "{err}");
        let err = map_tool_error("Invalid keystore format, please check");
        assert!(err.to_string().contains("格式无效"), "{err}");
        let err = map_tool_error("mysterious failure 42");
        assert!(err.to_string().contains("mysterious failure 42"), "{err}");
    }

    #[cfg(unix)]
    fn write_fake_tool(dir: &std::path::Path, name: &str, log: &std::path::Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        // 日志路径在生成脚本时写入，避免多测试并行共用环境变量。
        let script = format!(
            "#!/bin/sh\nLOG={log:?}\n\
if [ \"$1\" = \"-h\" ]; then echo \"Commands: sign-app generate-keypair generate-csr sign-hap\"; exit 0; fi\n\
echo \"$@\" >> \"$LOG\"\n\
prev=\"\"\nfor a in \"$@\"; do\n  case \"$prev\" in\n    -keystoreFile) : > \"$a\" ;;\n    -outFile) printf '%s\\n' \"-----BEGIN CERTIFICATE REQUEST-----\" \"MIIB\" \"-----END CERTIFICATE REQUEST-----\" > \"$a\" ;;\n  esac\n  prev=\"$a\"\ndone\n"
        );
        std::fs::write(&path, script).unwrap();
        let mut perm = std::fs::metadata(&path).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&path, perm).unwrap();
        path
    }

    #[cfg(unix)]
    fn unique_dir(case: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("yopu-sign-test-{}-{case}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 新库：无 keystore 时先 generate-keypair 再 generate-csr。
    #[cfg(unix)]
    #[tokio::test]
    async fn generates_keypair_for_fresh_store() {
        let dir = unique_dir("fresh");
        let log = dir.join("argv.log");
        let tool_path = write_fake_tool(&dir, "fake-tool.sh", &log);
        let tool = SignTool {
            tool_path,
            is_jar: false,
        };
        let paths = SigningPaths::in_dir(dir.join("signing"));
        let csr = tool
            .ensure_keypair_and_csr(&paths, "alias", "pw")
            .await
            .unwrap();
        assert!(csr.contains("CERTIFICATE REQUEST"));
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(logged.contains("generate-keypair"), "{logged}");
        assert!(logged.contains("generate-csr"), "{logged}");
        assert!(logged.contains("-signAlg SHA256withECDSA"), "{logged}");
    }

    /// 复用：已有 keystore 时不得重新 generate-keypair（旧证书作废风险）。
    #[cfg(unix)]
    #[tokio::test]
    async fn reuses_existing_keystore() {
        let dir = unique_dir("reuse");
        let log = dir.join("argv.log");
        let tool_path = write_fake_tool(&dir, "fake-tool.sh", &log);
        let tool = SignTool {
            tool_path,
            is_jar: false,
        };
        let paths = SigningPaths::in_dir(dir.join("signing"));
        paths.ensure_dir().unwrap();
        std::fs::write(&paths.keystore, b"existing").unwrap();
        tool.ensure_keypair_and_csr(&paths, "alias", "pw")
            .await
            .unwrap();
        let logged = std::fs::read_to_string(&log).unwrap();
        assert!(!logged.contains("generate-keypair"), "{logged}");
        assert!(logged.contains("generate-csr"), "{logged}");
    }

    /// 缺工具：错误信息必须是中文引导，而非 IO 原文。
    #[cfg(unix)]
    #[tokio::test]
    async fn missing_tool_errors_in_chinese() {
        let dir = unique_dir("missing");
        let tool = SignTool {
            tool_path: dir.join("no-such-tool"),
            is_jar: false,
        };
        let paths = SigningPaths::in_dir(dir.join("signing"));
        let err = tool
            .ensure_keypair_and_csr(&paths, "alias", "pw")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("hap-sign-tool"), "{err}");
        let err = tool.preflight().await.unwrap_err();
        assert!(err.to_string().contains("hap-sign-tool"), "{err}");
    }

    /// 坏口令：工具报口令错误时映射为中文重建指引。
    #[cfg(unix)]
    #[tokio::test]
    async fn wrong_password_maps_to_chinese_hint() {
        use std::os::unix::fs::PermissionsExt;
        let dir = unique_dir("badpw");
        let tool_path = dir.join("fake-tool.sh");
        std::fs::write(
            &tool_path,
            "#!/bin/sh\necho \"Error: Keystore was tampered with, or password was incorrect\" >&2\nexit 1\n",
        )
        .unwrap();
        let mut perm = std::fs::metadata(&tool_path).unwrap().permissions();
        perm.set_mode(0o755);
        std::fs::set_permissions(&tool_path, perm).unwrap();
        let tool = SignTool {
            tool_path,
            is_jar: false,
        };
        let paths = SigningPaths::in_dir(dir.join("signing"));
        let err = tool
            .ensure_keypair_and_csr(&paths, "alias", "pw")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("口令"), "{err}");
    }

    /// 预检：假工具 `-h` 通过时 preflight 放行。
    #[cfg(unix)]
    #[tokio::test]
    async fn preflight_passes_for_working_tool() {
        let dir = unique_dir("preflight");
        let log = dir.join("argv.log");
        let tool_path = write_fake_tool(&dir, "fake-tool.sh", &log);
        let tool = SignTool {
            tool_path,
            is_jar: false,
        };
        tool.preflight().await.unwrap();
    }

    /// 第三轮验收 P1：导入时有效不代表签名时有效。真正的桌面签名入口
    /// 必须在派生子进程前拒绝已过期 Profile，并且不删除、不改写旧材料。
    #[cfg(unix)]
    #[tokio::test]
    async fn expired_profile_never_invokes_signing_tool() {
        let dir = unique_dir("use-expired");
        let log = dir.join("argv.log");
        let tool = SignTool {
            tool_path: write_fake_tool(&dir, "fake-tool.sh", &log),
            is_jar: false,
        };
        let paths = SigningPaths::in_dir(dir.join("signing"));
        paths.ensure_dir().unwrap();
        std::fs::write(&paths.keystore, b"OLD-KEYSTORE").unwrap();
        std::fs::write(&paths.cert, b"OLD-CERT").unwrap();
        let expired = crate::agc::now_unix() - 60;
        let profile = cms_wrap(format!(r#"{{"validity":{{"not-after":{expired}}}}}"#).as_bytes());
        std::fs::write(&paths.profile, &profile).unwrap();
        let input = dir.join("input.hap");
        std::fs::write(&input, b"ORIGINAL-HAP").unwrap();
        let out = dir.join("out.hap");
        let err = tool
            .sign_hap(&paths, "alias", "pw", input.to_str().unwrap(), &out)
            .await
            .expect_err("expired imported profile must stop signing");
        let msg = err.to_string();
        assert!(msg.contains("Profile") && msg.contains("已过期"), "{msg}");
        assert!(
            msg.contains("重新导入") || msg.contains("重新申请"),
            "{msg}"
        );
        assert!(!msg.contains("pw"), "password leaked: {msg}");
        assert!(
            !log.exists(),
            "signing tool was spawned for expired material"
        );
        assert!(!out.exists());
        assert_eq!(std::fs::read(&paths.keystore).unwrap(), b"OLD-KEYSTORE");
        assert_eq!(std::fs::read(&paths.cert).unwrap(), b"OLD-CERT");
        assert_eq!(std::fs::read(&paths.profile).unwrap(), profile);
        assert_eq!(std::fs::read(&input).unwrap(), b"ORIGINAL-HAP");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 损坏的 Profile（如 HTML 错误页）即使密钥库文件存在也不能进入签名工具。
    #[cfg(unix)]
    #[tokio::test]
    async fn corrupt_profile_never_invokes_signing_tool() {
        let dir = unique_dir("use-corrupt");
        let log = dir.join("argv.log");
        let tool = SignTool {
            tool_path: write_fake_tool(&dir, "fake-tool.sh", &log),
            is_jar: false,
        };
        let paths = SigningPaths::in_dir(dir.join("signing"));
        paths.ensure_dir().unwrap();
        std::fs::write(&paths.keystore, b"K").unwrap();
        std::fs::write(&paths.cert, b"C").unwrap();
        std::fs::write(&paths.profile, b"<html>gateway error</html>").unwrap();
        let input = dir.join("input.hap");
        std::fs::write(&input, b"ORIGINAL-HAP").unwrap();
        let out = dir.join("out.hap");
        let err = tool
            .sign_hap(&paths, "alias", "pw", input.to_str().unwrap(), &out)
            .await
            .expect_err("corrupt imported profile must stop signing");
        assert!(err.to_string().contains("Profile"), "{err}");
        assert!(
            !log.exists(),
            "signing tool was spawned for corrupt material"
        );
        assert!(!out.exists());
        assert_eq!(
            std::fs::read(&paths.profile).unwrap(),
            b"<html>gateway error</html>"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 有效期边界：到期时刻本身即不可用，前一秒仍交给后续证书/密钥核验。
    #[test]
    fn use_time_profile_expiry_boundary() {
        let now = 1_700_000_000;
        let profile = cms_wrap(br#"{"validity":{"not-after":1700000600}}"#);
        assert_eq!(
            validate_profile_bytes(&profile, now).unwrap(),
            1_700_000_600
        );
        assert_eq!(
            validate_profile_bytes(&profile, 1_700_000_599).unwrap(),
            1_700_000_600
        );
        let err = validate_profile_bytes(&profile, 1_700_000_600).expect_err("到期时刻必须拒绝");
        assert!(err.to_string().contains("已过期"), "{err}");
        let err = validate_profile_bytes(&profile, 1_700_000_601).expect_err("过期一秒必须拒绝");
        assert!(err.to_string().contains("已过期"), "{err}");
    }

    /// 条件测试：有 JDK keytool 时用临时合成 P-256 密钥库和严格 CMS Profile
    /// 验证有效材料仍可签名前放行、证书到期边界拒绝、错误口令失败且不泄露口令。
    #[test]
    fn use_time_validation_with_synthetic_keystore() {
        if !require_kt() {
            eprintln!("SKIP: keytool 不可用，未执行桌面签名材料使用前校验的真实密钥库测试");
            return;
        }
        let dir = unique_dir("use-valid");
        let paths = SigningPaths::in_dir(dir.join("signing"));
        paths.ensure_dir().unwrap();
        let out = kt(&[
            "-genkeypair",
            "-alias",
            "synthetic-use",
            "-keyalg",
            "EC",
            "-keysize",
            "256",
            "-keystore",
            paths.keystore.to_str().unwrap(),
            "-storetype",
            "PKCS12",
            "-storepass",
            "synthetic-pw-123",
            "-keypass",
            "synthetic-pw-123",
            "-dname",
            "CN=synthetic-use-time",
            "-validity",
            "30",
        ])
        .unwrap();
        assert!(
            out.status.success(),
            "keytool: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let out = kt(&[
            "-exportcert",
            "-alias",
            "synthetic-use",
            "-keystore",
            paths.keystore.to_str().unwrap(),
            "-storepass",
            "synthetic-pw-123",
            "-file",
            paths.cert.to_str().unwrap(),
        ])
        .unwrap();
        assert!(out.status.success());
        let now = crate::agc::now_unix();
        // Profile 有效期长于合成证书，才能单独命中证书到期边界而非 Profile 过期。
        let profile_exp = now + 90 * 86400;
        let profile =
            cms_wrap(format!(r#"{{"validity":{{"not-after":{profile_exp}}}}}"#).as_bytes());
        std::fs::write(&paths.profile, &profile).unwrap();
        let checked = validate_materials_for_use(&paths, "synthetic-use", "synthetic-pw-123", now)
            .expect("有效材料应通过使用前校验");
        assert!(checked.not_after > now);
        assert_eq!(
            checked.not_after,
            cert_not_after_der(&std::fs::read(&paths.cert).unwrap()).unwrap()
        );
        let err = validate_materials_for_use(
            &paths,
            "synthetic-use",
            "synthetic-pw-123",
            checked.not_after,
        )
        .expect_err("证书到期时刻必须拒绝");
        assert!(
            err.to_string().contains("不可用") || err.to_string().contains("边界"),
            "{err}"
        );
        let err = validate_materials_for_use(&paths, "synthetic-use", "wrong-synthetic", now)
            .expect_err("错误口令必须拒绝");
        assert!(
            !err.to_string().contains("wrong-synthetic"),
            "口令泄露: {err}"
        );
        assert!(
            err.to_string().contains("口令") || err.to_string().contains("密钥库"),
            "{err}"
        );
        assert_eq!(std::fs::read(&paths.profile).unwrap(), profile);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
