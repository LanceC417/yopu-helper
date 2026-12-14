//! 签名：子进程调用开源 hap-sign-tool（OpenHarmony 官方签名工具）。
//!
//! 流程：本地生成密钥对（.p12）→ 生成 CSR → AGC 签发调试证书（.cer）
//! → AGC 签发 Profile（.p7b）→ hap-sign-tool sign-app 签名 HAP。
//! 密钥与证书只存在用户本机应用数据目录，绝不上传、绝不入库。

use crate::error::{AppError, AppResult};
use std::path::{Path, PathBuf};
use std::time::Duration;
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
    /// 探测签名工具：用户指定路径 → DevEco Studio 内置 → SDK 常见位置。
    pub fn discover(user_path: Option<&str>) -> AppResult<Self> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(p) = user_path {
            candidates.push(PathBuf::from(p));
        }
        if let Some(home) = dirs::home_dir() {
            candidates.push(home.join(
                "Library/Huawei/Sdk/openharmony/toolchains/lib/hap-sign-tool.jar",
            ));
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
        let output = timeout(SIGN_TIMEOUT, cmd.output())
            .await
            .map_err(|_| AppError::Timeout {
                what: "签名工具执行".into(),
            })?
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound && self.is_jar {
                    AppError::Other(
                        "未找到 Java 运行环境，hap-sign-tool 需要 Java。请安装 JDK 17+ 或 DevEco Studio 后重试。"
                            .into(),
                    )
                } else {
                    AppError::Io(e.to_string())
                }
            })?;
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if !output.status.success() {
            let detail = if stderr.is_empty() { stdout } else { stderr };
            return Err(AppError::SignFailed(detail));
        }
        Ok(stdout)
    }

    /// 生成密钥对并导出 CSR。keystore 已存在则复用（证书与密钥必须配对，
    /// 换密钥意味着旧证书作废，所以只在不存在时生成）。
    ///
    /// TODO(真机验证): hap-sign-tool generate-keypair / generate-csr 的
    /// 参数名以所装版本 `java -jar hap-sign-tool.jar -h` 输出为准核对。
    pub async fn ensure_keypair_and_csr(
        &self,
        paths: &SigningPaths,
        key_alias: &str,
        key_password: &str,
    ) -> AppResult<String> {
        paths.ensure_dir()?;
        if !paths.keystore.is_file() {
            self.run(&[
                "generate-keypair".into(),
                "-keyAlias".into(),
                key_alias.into(),
                "-keyAlg".into(),
                "ECC".into(),
                "-keySize".into(),
                "NIST-P-256".into(),
                "-keystoreFile".into(),
                path_str(&paths.keystore),
                "-keystorePwd".into(),
                key_password.into(),
                "-keyPwd".into(),
                key_password.into(),
            ])
            .await?;
        }
        self.run(&[
            "generate-csr".into(),
            "-keyAlias".into(),
            key_alias.into(),
            "-keyPwd".into(),
            key_password.into(),
            "-keystoreFile".into(),
            path_str(&paths.keystore),
            "-keystorePwd".into(),
            key_password.into(),
            "-outFile".into(),
            path_str(&paths.csr),
            "-subject".into(),
            "C=CN,O=YOUPU,OU=youpu-helper,CN=youpu-helper debug".into(),
        ])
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
    ///
    /// TODO(真机验证): sign-app 参数名与 signAlg 取值以所装版本帮助输出为准。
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
                    "{label}不存在（{}），请先完成第 2 步申请。",
                    p.display()
                )));
            }
        }
        if !Path::new(in_hap).is_file() {
            return Err(AppError::InvalidHap(format!("文件不存在：{in_hap}")));
        }
        self.run(&[
            "sign-app".into(),
            "-mode".into(),
            "localSign".into(),
            "-keyAlias".into(),
            key_alias.into(),
            "-keyPwd".into(),
            key_password.into(),
            "-appCertFile".into(),
            path_str(&paths.cert),
            "-profileFile".into(),
            path_str(&paths.profile),
            "-inFile".into(),
            in_hap.into(),
            "-signAlg".into(),
            "SHA256withECDSA".into(),
            "-keystoreFile".into(),
            path_str(&paths.keystore),
            "-keystorePwd".into(),
            key_password.into(),
            "-outFile".into(),
            path_str(out_hap),
        ])
        .await?;
        if !out_hap.is_file() {
            return Err(AppError::SignFailed(
                "签名工具执行完毕但未生成输出文件，请检查工具版本与参数。".into(),
            ));
        }
        Ok(())
    }
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().to_string()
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn signing_paths_layout() {
        let paths = SigningPaths::in_dir(PathBuf::from("/data/signing"));
        assert_eq!(paths.keystore, PathBuf::from("/data/signing/debug.p12"));
        assert_eq!(paths.profile, PathBuf::from("/data/signing/debug.p7b"));
    }
}
