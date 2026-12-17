//! hdc（OpenHarmony Device Connector）子进程封装。
//!
//! 只通过子进程调用开源 hdc 工具，不链接任何专有库。
//! 负责：hdc 路径探测、设备发现、UDID/型号/版本读取、无线连接、安装。

use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;
use tokio::time::timeout;

/// 普通 hdc 命令超时
const CMD_TIMEOUT: Duration = Duration::from_secs(15);
/// 安装命令超时（大包传输慢，给足时间）
const INSTALL_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    /// hdc target 标识（USB 序列号或 ip:port）
    pub target: String,
    /// 设备 UDID，注册到 AGC 用
    pub udid: String,
    pub model: String,
    pub os_version: String,
    /// "usb" | "wireless"
    pub connection: String,
}

pub struct HdcClient {
    path: PathBuf,
}

impl HdcClient {
    /// 按优先级探测 hdc：用户指定路径 → PATH → 常见安装位置。
    pub fn discover(user_path: Option<&str>) -> AppResult<Self> {
        if let Some(p) = user_path {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                return Ok(Self { path: pb });
            }
            return Err(AppError::Other(format!(
                "指定的 hdc 路径不存在：{p}，请检查设置。"
            )));
        }

        // 1) PATH 中查找
        if let Some(p) = find_in_path("hdc") {
            return Ok(Self { path: p });
        }

        // 2) 常见安装位置（DevEco Studio / OpenHarmony SDK）
        for candidate in common_hdc_locations() {
            if candidate.is_file() {
                return Ok(Self { path: candidate });
            }
        }

        Err(AppError::HdcNotFound)
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }

    /// 执行 hdc 命令并捕获输出；非零退出码转为 HdcFailed。
    async fn run(&self, args: &[&str], limit: Duration) -> AppResult<String> {
        let output = timeout(limit, Command::new(&self.path).args(args).output())
            .await
            .map_err(|_| AppError::Timeout {
                what: format!("hdc {}", args.join(" ")),
            })?
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    AppError::HdcNotFound
                } else {
                    AppError::Io(e.to_string())
                }
            })?;

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

        if !output.status.success() {
            let detail = if stderr.is_empty() { stdout } else { stderr };
            return Err(classify_hdc_failure(args, &detail));
        }
        // hdc 有些失败仍返回 0 退出码，靠输出文本判断
        if let Some(err) = detect_hdc_error_text(&stdout) {
            return Err(err);
        }
        Ok(stdout)
    }

    /// 列出已连接设备并逐台读取详情。无设备时返回空列表（由上层决定提示）。
    pub async fn list_devices(&self) -> AppResult<Vec<DeviceInfo>> {
        let out = self.run(&["list", "targets"], CMD_TIMEOUT).await?;
        let targets = parse_targets(&out);
        let mut devices = Vec::new();
        for target in targets {
            // 单台读取失败不拖垮整表（设备可能正在掉线）
            if let Ok(info) = self.device_info(&target).await {
                devices.push(info);
            }
        }
        Ok(devices)
    }

    /// 读取单台设备的 UDID、型号、系统版本。
    pub async fn device_info(&self, target: &str) -> AppResult<DeviceInfo> {
        let udid = self.read_udid(target).await?;
        let model = self
            .shell_param(target, "const.product.model")
            .await
            .unwrap_or_else(|_| "未知型号".to_string());
        let os_version = self
            .shell_param(target, "const.ohos.fullname")
            .await
            .unwrap_or_else(|_| "HarmonyOS".to_string());
        Ok(DeviceInfo {
            target: target.to_string(),
            udid,
            model,
            os_version,
            connection: if target.contains(':') {
                "wireless".to_string()
            } else {
                "usb".to_string()
            },
        })
    }

    /// 读取 UDID。优先 `bm get --udid`，失败回退系统参数。
    ///
    /// TODO(真机验证): 不同 HarmonyOS 版本 UDID 读取命令可能不同，
    /// 需在真机（HarmonyOS 5/6/7）逐一验证下面两条路径的输出格式。
    async fn read_udid(&self, target: &str) -> AppResult<String> {
        if let Ok(out) = self
            .run(&["-t", target, "shell", "bm", "get", "--udid"], CMD_TIMEOUT)
            .await
        {
            if let Some(udid) = parse_udid(&out) {
                return Ok(udid);
            }
        }
        let out = self
            .run(
                &["-t", target, "shell", "param", "get", "const.product.udid"],
                CMD_TIMEOUT,
            )
            .await?;
        parse_udid(&out).ok_or_else(|| {
            AppError::Other("未能读取设备 UDID，请确认设备已开启开发者模式并信任本电脑。".into())
        })
    }

    async fn shell_param(&self, target: &str, key: &str) -> AppResult<String> {
        let out = self
            .run(&["-t", target, "shell", "param", "get", key], CMD_TIMEOUT)
            .await?;
        let value = out.trim().to_string();
        if value.is_empty() {
            return Err(AppError::Other(format!("系统参数 {key} 为空")));
        }
        Ok(value)
    }

    /// 无线调试连接：`hdc tconn ip:port`，成功后读取设备详情。
    pub async fn connect_wireless(&self, address: &str) -> AppResult<DeviceInfo> {
        let address = address.trim();
        validate_wireless_address(address)?;
        let out = self.run(&["tconn", address], CMD_TIMEOUT).await?;
        // tconn 成功输出形如 "Connect OK"；失败文本在 run() 中已被拦截
        let _ = out;
        self.device_info(address).await.map_err(|_| {
            AppError::Other(
                "无线连接未成功。请确认手机已开启无线调试、地址与端口正确，且与电脑在同一网络。"
                    .into(),
            )
        })
    }

    /// 安装已签名的 HAP：`hdc -t <target> install <path>`。
    pub async fn install(&self, target: &str, hap_path: &str) -> AppResult<String> {
        let out = self
            .run(&["-t", target, "install", hap_path], INSTALL_TIMEOUT)
            .await
            .map_err(|e| match e {
                AppError::DeviceDisconnected => e,
                AppError::Timeout { .. } => e,
                other => AppError::InstallFailed(other.to_string()),
            })?;
        // 成功回执见 install_receipt_ok：完整成功语义，空/进度/断开/错误混合
        // 一律不算成功（"unsuccessful" 含 success 子串，必须按词元判定）。
        if install_receipt_ok(&out) {
            Ok(out)
        } else {
            Err(AppError::InstallFailed(if out.is_empty() {
                "hdc install 无输出，安装结果未知，请在手机上确认。".into()
            } else {
                out
            }))
        }
    }
}

/// 解析 `hdc list targets` 输出：每行一个 target，空输出或 [Empty] 表示无设备。
pub fn parse_targets(output: &str) -> Vec<String> {
    output
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && *l != "[Empty]")
        .map(|l| l.to_string())
        .collect()
}

/// 从命令输出中提取 UDID（64 位十六进制或带连字符的标识串）。
pub fn parse_udid(output: &str) -> Option<String> {
    for token in output.split(|c: char| c.is_whitespace() || c == ':' || c == '=') {
        let t = token.trim();
        // UDID 常见形态：64 位 hex；部分机型为较短的字母数字串
        if t.len() >= 32
            && t.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
            && t.chars().any(|c| c.is_ascii_digit())
        {
            return Some(t.to_string());
        }
    }
    None
}

/// 校验无线调试地址格式 ip:port，避免把任意字符串喂给 hdc。
pub fn validate_wireless_address(address: &str) -> AppResult<()> {
    let (host, port) = address.rsplit_once(':').ok_or_else(|| {
        AppError::Other("无线调试地址格式应为 IP:端口，如 192.168.1.10:12345".into())
    })?;
    if host.is_empty() {
        return Err(AppError::Other("无线调试地址缺少 IP 部分。".into()));
    }
    let port: u16 = port
        .parse()
        .map_err(|_| AppError::Other("无线调试端口必须是 1-65535 的数字。".into()))?;
    if port == 0 {
        return Err(AppError::Other("无线调试端口不能为 0。".into()));
    }
    Ok(())
}

/// `hdc install` 成功回执判定：完整成功语义。
/// - 空输出 → false（结果未知，由调用方提示用户在手机上确认）；
/// - 任一行含错误词元（fail/failed/error/unsuccessful/断开等）→ false，
///   即使同批输出里出现 success 也不得成功（错误混合）；
/// - 否则任一行出现 success/successful/successfully 词元 → true；
/// - 仅进度等其他输出 → false。
///   错误优先于成功、按词元而非子串匹配，"unsuccessful" 不会被误判。
pub fn install_receipt_ok(out: &str) -> bool {
    let mut saw_success = false;
    for line in out.lines() {
        let tokens: Vec<String> = line
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| !t.is_empty())
            .map(|t| t.to_ascii_lowercase())
            .collect();
        if tokens.iter().any(|t| {
            matches!(
                t.as_str(),
                "fail"
                    | "failed"
                    | "failure"
                    | "error"
                    | "exception"
                    | "unsuccessful"
                    | "denied"
                    | "timeout"
                    | "offline"
                    | "disconnected"
            )
        }) {
            return false;
        }
        if tokens
            .iter()
            .any(|t| t == "success" || t == "successful" || t == "successfully")
        {
            saw_success = true;
        }
    }
    saw_success
}

/// hdc 退出码为 0 但输出含失败文本时的识别。
fn detect_hdc_error_text(stdout: &str) -> Option<AppError> {
    let lower = stdout.to_lowercase();
    if lower.contains("connect failed") || lower.contains("failed to connect") {
        return Some(AppError::DeviceDisconnected);
    }
    if lower.contains("[fail]") || lower.contains("error:") {
        return Some(AppError::HdcFailed {
            command: "hdc".into(),
            detail: stdout.trim().to_string(),
        });
    }
    None
}

/// 把 hdc 非零退出归类为友好错误。
fn classify_hdc_failure(args: &[&str], detail: &str) -> AppError {
    let lower = detail.to_lowercase();
    if lower.contains("not found")
        || lower.contains("offline")
        || lower.contains("no device")
        || lower.contains("connect failed")
    {
        return AppError::DeviceDisconnected;
    }
    AppError::HdcFailed {
        command: format!("hdc {}", args.join(" ")),
        detail: detail.to_string(),
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// DevEco Studio / OpenHarmony SDK 中 hdc 的常见位置。
fn common_hdc_locations() -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(home) = dirs::home_dir() {
        // macOS: DevEco Studio 内置 SDK
        v.push(home.join("Library/Huawei/Sdk/openharmony/toolchains/hdc"));
        v.push(PathBuf::from(
            "/Applications/DevEco-Studio.app/Contents/sdk/default/openharmony/toolchains/hdc",
        ));
        // Windows: 用户目录下 SDK
        v.push(home.join("AppData/Local/Huawei/Sdk/openharmony/toolchains/hdc.exe"));
        v.push(home.join("AppData/Local/OpenHarmony/Sdk/toolchains/hdc.exe"));
        // Linux
        v.push(home.join("Huawei/Sdk/openharmony/toolchains/hdc"));
        v.push(home.join(".local/share/openharmony/toolchains/hdc"));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_targets_empty() {
        assert!(parse_targets("").is_empty());
        assert!(parse_targets("[Empty]\n").is_empty());
    }

    #[test]
    fn parse_targets_multiple() {
        let out = "ABC123456789\n192.168.1.10:12345\n";
        assert_eq!(
            parse_targets(out),
            vec!["ABC123456789".to_string(), "192.168.1.10:12345".to_string()]
        );
    }

    #[test]
    fn parse_udid_hex64() {
        let udid = "a1b2c3d4".repeat(8);
        let out = format!("udid is:\n{udid}\n");
        assert_eq!(parse_udid(&out), Some(udid));
    }

    #[test]
    fn parse_udid_none_for_garbage() {
        assert_eq!(parse_udid("error: unknown command"), None);
        assert_eq!(parse_udid(""), None);
    }

    #[test]
    fn validate_wireless_address_ok_and_bad() {
        assert!(validate_wireless_address("192.168.1.10:12345").is_ok());
        assert!(validate_wireless_address("192.168.1.10").is_err());
        assert!(validate_wireless_address("192.168.1.10:abc").is_err());
        assert!(validate_wireless_address(":12345").is_err());
        assert!(validate_wireless_address("192.168.1.10:0").is_err());
    }

    /// P0-收尾 回归：install 成功回执必须是完整成功语义；
    /// 空响应/仅进度/中途断开/错误混合一律不得判 success。
    #[test]
    fn install_receipt_rejects_non_success() {
        // 空响应：结果未知，不得成功。
        assert!(!install_receipt_ok(""));
        assert!(!install_receipt_ok("   \n  "));
        // 仅进度：无成功行，不得成功。
        assert!(!install_receipt_ok(
            "Uploading file... 50%\nUploading file... 100%"
        ));
        // 中途断开。
        assert!(!install_receipt_ok("Uploading file... 30%\nConnect failed"));
        assert!(!install_receipt_ok("device offline"));
        // 错误混合：即使出现 success 字样也不得成功。
        assert!(!install_receipt_ok(
            "install bundle successfully\nerror: install failed"
        ));
        assert!(!install_receipt_ok("[Fail] install bundle"));
        // 子串陷阱：unsuccessful 含 success 子串，不得成功。
        assert!(!install_receipt_ok("install unsuccessful"));
        // 真成功。
        assert!(install_receipt_ok("install bundle successfully"));
        assert!(install_receipt_ok("[Info] install bundle successfully."));
        assert!(install_receipt_ok(
            "App install path:/data/app\ninstall bundle Successfully"
        ));
    }

    #[test]
    fn detect_error_text() {
        assert!(matches!(
            detect_hdc_error_text("Connect failed"),
            Some(AppError::DeviceDisconnected)
        ));
        assert!(detect_hdc_error_text("Connect OK").is_none());
        assert!(detect_hdc_error_text("install bundle successfully").is_none());
    }
}
