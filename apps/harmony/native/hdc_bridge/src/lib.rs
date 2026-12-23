use std::ffi::CStr;
use std::net::Ipv4Addr;
use std::os::raw::c_char;
use std::panic;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

pub mod deveco;
pub mod oauth_callback;
pub mod p12;
pub mod portable_verify;
pub mod service_account;
pub mod signing;
#[cfg(test)]
pub(crate) mod test_materials;

// One confirmed mobile target per host. Never derive trust from an address alone.
#[derive(Default)]
struct ConfirmedTarget(Option<(String, String)>);

impl ConfirmedTarget {
    fn check(&self, target: &str, udid: &str) -> Result<(), String> {
        match &self.0 {
            Some((endpoint, expected)) if endpoint == target && !udid.is_empty() && expected == udid => Ok(()),
            _ => Err("目标设备已变化，请重新确认连接。".into()),
        }
    }
}

static COMMAND_LOCK: Mutex<ConfirmedTarget> = Mutex::new(ConfirmedTarget(None));
const PREFERRED_PORT: u16 = 38710;

/// 安装结果三态：成功 / 失败 / 未知（传输完成不等于安装成功）。
///
/// 与传输层（hdc `InstallOutcome`）统一语义：只有可靠成功回执才算成功；
/// 空输出、纯进度、中断、超时一律判未知，不用 `contains("success")` 做模糊匹配。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStatus {
    Success,
    Failed,
    Unknown,
}

fn hap_success_receipt_line(line: &str) -> bool {
    // bm 回执全行精确匹配："install bundle successfully."，句点/中文句号可选。
    // "uninstall bundle successfully." 与 "unsuccessful" 必须排除。
    let trimmed = line.trim().trim_end_matches(['.', '。']).trim();
    trimmed.eq_ignore_ascii_case("install bundle successfully")
}

fn install_failure_markers(lower: &str) -> bool {
    lower.contains("[fail]")
        || lower.contains("[error]")
        || lower.contains("error:")
        || lower.contains("failure")
        || lower.contains("failed")
        || lower.contains("install failed")
        || lower.contains("not installed")
}

/// 对安装命令的完整标准输出做三态判定。
pub fn classify_install_output(output: &str) -> InstallStatus {
    let text = output.trim();
    if text.is_empty() {
        // 空输出（含只有进度行而无 bm 回执）一律未知，绝不判成功。
        return InstallStatus::Unknown;
    }
    let lower = text.to_ascii_lowercase();
    if install_failure_markers(&lower) {
        return InstallStatus::Failed;
    }
    if text.lines().any(hap_success_receipt_line) {
        InstallStatus::Success
    } else {
        // 纯进度行（"AppMod finish"/百分比等）没有 bm 回执：未知。
        InstallStatus::Unknown
    }
}

fn text_arg(pointer: *const c_char, label: &str) -> Result<String, String> {
    if pointer.is_null() {
        return Err(format!("缺少 {label}"));
    }
    let value = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map_err(|_| format!("{label} 不是有效的 UTF-8"))?;
    if value.is_empty()
        || value.len() > 4096
        || value.contains('\n')
        || value.contains('\r')
        || value.contains('\0')
    {
        return Err(format!("{label} 无效"));
    }
    Ok(value.to_string())
}

fn write_error(buffer: *mut c_char, capacity: usize, text: &str) {
    if buffer.is_null() || capacity == 0 {
        return;
    }
    let bytes = text.as_bytes();
    let length = bytes.len().min(capacity - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer as *mut u8, length);
        *buffer.add(length) = 0;
    }
}

fn write_output(
    buffer: *mut u8,
    capacity: usize,
    length_out: *mut usize,
    text: &str,
) -> Result<(), String> {
    let bytes = text.as_bytes();
    if bytes.len() > capacity || length_out.is_null() {
        return Err("HDC 输出超过缓冲区上限".into());
    }
    if !buffer.is_null() && !bytes.is_empty() {
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, bytes.len());
        }
    }
    unsafe {
        *length_out = bytes.len();
    }
    Ok(())
}

fn validate_endpoint(value: &str) -> Result<(), String> {
    let (host, port_text) = value
        .split_once(':')
        .ok_or_else(|| "目标地址格式应为 IP:端口".to_string())?;
    let ip: Ipv4Addr = host
        .parse()
        .map_err(|_| "请输入有效的 IPv4 地址".to_string())?;
    let port: u16 = port_text.parse().map_err(|_| "目标端口无效".to_string())?;
    if port < 1024 {
        return Err("目标端口应在 1024-65535 之间".into());
    }
    let octets = ip.octets();
    let is_private = octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168);
    if !is_private {
        return Err("目标地址需为局域网私有 IPv4（10/8、172.16/12 或 192.168/16）".into());
    }
    if format!("{ip}:{port}") != value {
        return Err("目标地址格式应为 IP:端口".into());
    }
    Ok(())
}

fn sandbox_root(root: &str) -> Result<std::path::PathBuf, String> {
    let path = Path::new(root);
    if !path.is_absolute() || !path.is_dir() {
        return Err("应用沙箱目录不可用".into());
    }
    std::fs::canonicalize(path).map_err(|error| format!("无法读取应用沙箱目录：{error}"))
}

fn sandbox_hap(root: &Path, hap_path: &str) -> Result<String, String> {
    if !hap_path.ends_with(".hap") {
        return Err("只能安装 .hap 文件".into());
    }
    let canonical =
        std::fs::canonicalize(hap_path).map_err(|_| "找不到所选 HAP 文件".to_string())?;
    if !canonical.starts_with(root) {
        return Err("HAP 文件必须位于应用沙箱目录内".into());
    }
    let meta = std::fs::metadata(&canonical).map_err(|_| "无法读取 HAP 文件".to_string())?;
    if !meta.is_file() || meta.len() == 0 {
        return Err("HAP 文件为空或不可读".into());
    }
    Ok(canonical.to_string_lossy().to_string())
}

fn target_command(port: u16, arguments: &[String], timeout: Duration) -> Result<String, String> {
    yopu_hdc_transport::command(port, arguments, timeout)
        .map_err(|error| format!("HDC 命令失败：{error}"))
}

fn start_host(root: &Path) -> Result<u16, String> {
    yopu_hdc_transport::start(root, PREFERRED_PORT)
        .map_err(|error| format!("启动内置 hdc 服务失败：{error}"))
}

fn link_target(port: u16, endpoint: &str) -> Result<(), String> {
    let output = target_command(
        port,
        &["tconn".into(), endpoint.into()],
        Duration::from_secs(10),
    )?;
    if output.contains("[Fail]") && !output.to_lowercase().contains("already") {
        let detail = output.trim();
        return Err(if detail.is_empty() {
            "连接目标设备失败".into()
        } else {
            detail.to_string()
        });
    }
    Ok(())
}

fn run_connect(root: &str, endpoint: &str) -> Result<String, String> {
    let endpoint = endpoint.trim();
    validate_endpoint(endpoint)?;
    let root = sandbox_root(root)?;
    let mut guard = COMMAND_LOCK
        .lock()
        .map_err(|_| "HDC 命令锁不可用".to_string())?;
    guard.0 = None;
    let port = start_host(&root)?;
    link_target(port, endpoint)?;

    let model = target_command(
        port,
        &[
            "-t".into(),
            endpoint.into(),
            "shell".into(),
            "param".into(),
            "get".into(),
            "const.product.model".into(),
        ],
        Duration::from_secs(20),
    )?;
    let trimmed = model.trim();
    let lower = trimmed.to_lowercase();
    if trimmed.contains("[Fail]")
        || trimmed.contains("[E000003]")
        || lower.contains("unauthorized")
        || lower.contains("not authorized")
    {
        return Err("目标设备尚未授权调试。请在目标设备上允许本机连接后重试。".into());
    }
    let identity = linked_udid(port, endpoint)?;
    guard.0 = Some((endpoint.to_owned(), identity));
    if trimmed.is_empty() || lower.contains("fail") {
        Ok(endpoint.to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn run_install(root: &str, target: &str, hap_path: &str) -> Result<String, String> {
    validate_endpoint(target)?;
    let root = sandbox_root(root)?;
    let hap = sandbox_hap(&root, hap_path)?;
    let guard = COMMAND_LOCK
        .lock()
        .map_err(|_| "HDC 命令锁不可用".to_string())?;
    let port = start_host(&root)?;
    link_target(port, target)?;
    let id = linked_udid(port, target)?;
    guard.check(target, &id)?;
    if !signing::use_original_signature(&hap, &id)? {
        return Err("当前安装包缺少适用于此设备的签名。".into());
    }
    guard.check(target, &linked_udid(port, target)?)?;

    let output = match target_command(
        port,
        &[
            "-t".into(),
            target.into(),
            "install".into(),
            "-r".into(),
            hap,
        ],
        Duration::from_secs(300),
    ) {
        Ok(output) => output,
        Err(error) => {
            // 传输中断/超时/连接失败：安装结果未知，不判失败。
            return Err(format!(
                "[Unknown]安装结果未知（{error}），请检查设备后重试"
            ));
        }
    };
    match classify_install_output(&output) {
        // 传输完成不等于安装成功：只有 bm 成功回执才算成功。
        InstallStatus::Success => Ok(output.trim().to_string()),
        InstallStatus::Failed => {
            // 统一三端语义：失败回执带 [Fail] 前缀，便于 UI 分状态。
            let trimmed = output.trim();
            if trimmed.is_empty() {
                Err("[Fail]安装失败（无回执）".to_string())
            } else if trimmed.contains("[Fail]") || trimmed.contains("[Unknown]") {
                Err(trimmed.to_string())
            } else {
                Err(format!("[Fail]{trimmed}"))
            }
        }
        InstallStatus::Unknown => {
            // 空输出/纯进度/模糊文本：未知，不判成功。
            let detail = output.trim();
            if detail.is_empty() {
                Err("[Unknown]安装结果未知（无回执），请检查设备后重试".to_string())
            } else {
                Err(format!(
                    "[Unknown]安装结果未知（未收到安装成功回执），请检查设备后重试：{detail}"
                ))
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_hdc_connect(
    key_root: *const c_char,
    endpoint: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let root = text_arg(key_root, "沙箱目录")?;
        let endpoint = text_arg(endpoint, "设备地址")?;
        run_connect(&root, &endpoint)
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "HDC 连接异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_hdc_install(
    key_root: *const c_char,
    target: *const c_char,
    hap_path: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let root = text_arg(key_root, "沙箱目录")?;
        let target = text_arg(target, "设备地址")?;
        let hap = text_arg(hap_path, "HAP 路径")?;
        run_install(&root, &target, &hap)
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "HDC 安装异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_hdc_disconnect(error_buffer: *mut c_char, error_capacity: usize) -> i32 {
    let result = panic::catch_unwind(|| -> Result<usize, String> {
        let Some(mut guard) = COMMAND_LOCK.try_lock().ok() else {
            return Ok(0);
        };
        guard.0 = None;
        yopu_hdc_transport::disconnect().map_err(|error| format!("断开设备失败：{error}"))
    });
    match result {
        Ok(Ok(dropped)) => {
            write_error(error_buffer, error_capacity, "");
            dropped.min(i32::MAX as usize) as i32
        }
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            -1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "HDC 断开异常中止");
            -2
        }
    }
}

fn run_udid(root: &str, target: &str) -> Result<String, String> {
    validate_endpoint(target)?;
    let root = sandbox_root(root)?;
    let guard = COMMAND_LOCK
        .lock()
        .map_err(|_| "HDC 命令锁不可用".to_string())?;
    let port = start_host(&root)?;
    link_target(port, target)?;
    let id = linked_udid(port, target)?;
    guard.check(target, &id)?;
    Ok(id)
}

#[test]
fn address_reuse_does_not_confirm_a_different_device() {
    let mut target = ConfirmedTarget::default();
    assert!(target.check("host", "old").is_err());
    target.0 = Some(("host".into(), "old".into()));
    assert!(target.check("host", "old").is_ok());
    assert!(target.check("host", "new").is_err());
    assert!(target.check("other", "old").is_err());
    assert!(target.check("host", "").is_err());
}

fn linked_udid(port: u16, target: &str) -> Result<String, String> {
    let output = target_command(
        port,
        &[
            "-t".into(),
            target.into(),
            "shell".into(),
            "bm".into(),
            "get".into(),
            "--udid".into(),
        ],
        Duration::from_secs(20),
    )?;
    let trimmed = output.trim();
    if trimmed.contains("[Fail]") || trimmed.contains("[E000003]") {
        return Err(if trimmed.is_empty() {
            "读取设备 UDID 失败".into()
        } else {
            trimmed.to_string()
        });
    }
    let mut udid = String::new();
    for line in trimmed.lines() {
        let clean = line.trim();
        if clean.is_empty() {
            continue;
        }
        let value = if let Some((_, rest)) = clean.split_once("udid:") {
            rest.trim()
        } else if let Some((_, rest)) = clean.split_once("UDID:") {
            rest.trim()
        } else {
            clean
        };
        if value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && value.len() >= 8 && !value.eq_ignore_ascii_case("unauthorized")
        {
            udid = value.to_string();
            break;
        }
    }
    if udid.is_empty() {
        return Err("未读取到有效的设备 UDID".into());
    }
    Ok(udid)
}

#[no_mangle]
pub extern "C" fn yopu_hdc_udid(
    key_root: *const c_char,
    target: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let root = text_arg(key_root, "沙箱目录")?;
        let target = text_arg(target, "设备地址")?;
        run_udid(&root, &target)
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "读取 UDID 异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_sign_generate_keypair(
    key_path: *const c_char,
    csr_path: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let key = text_arg(key_path, "私钥路径")?;
        let csr = text_arg(csr_path, "CSR 路径")?;
        signing::ensure_keypair_and_csr(&key, &csr)
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "生成签名密钥异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_sign_hap(
    input_hap: *const c_char,
    output_hap: *const c_char,
    key_path: *const c_char,
    cert_path: *const c_char,
    profile_path: *const c_char,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<(), String> {
        let input = text_arg(input_hap, "输入 HAP 路径")?;
        let output = text_arg(output_hap, "输出 HAP 路径")?;
        let key = text_arg(key_path, "私钥路径")?;
        let cert = text_arg(cert_path, "证书路径")?;
        let profile = text_arg(profile_path, "Profile 路径")?;
        signing::sign_hap(&input, &output, &key, &cert, &profile)
    });
    match result {
        Ok(Ok(())) => {
            write_error(error_buffer, error_capacity, "");
            0
        }
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "HAP 签名异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_hap_bundle_name(
    hap_path: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let path = text_arg(hap_path, "HAP 路径")?;
        signing::hap_bundle_name(&path)
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "解析 HAP 异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_hap_install_route(
    udid: *const c_char,
    hap_path: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let path = text_arg(hap_path, "HAP 路径")?;
        let id = text_arg(udid, "目标设备")?;
        signing::use_original_signature(&path, &id).map(|direct| if direct { "original" } else { "sign" }.into())
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "解析 HAP 异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_oauth_start(
    port: u32,
    path: *const c_char,
    expected_state: *const c_char,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<(), String> {
        if port == 0 || port > 65535 {
            return Err("回调端口无效".into());
        }
        let path = text_arg(path, "回调路径")?;
        let state = text_arg(expected_state, "回调状态")?;
        oauth_callback::start(port as u16, &path, &state)
    });
    match result {
        Ok(Ok(())) => {
            write_error(error_buffer, error_capacity, "");
            0
        }
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "启动登录回调异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_oauth_poll(
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    match oauth_callback::poll() {
        oauth_callback::PollResult::Pending => 0,
        oauth_callback::PollResult::Success(code) => {
            match write_output(output, output_capacity, output_length, &code) {
                Ok(()) => 1,
                Err(error) => {
                    write_error(error_buffer, error_capacity, &error);
                    2
                }
            }
        }
        oauth_callback::PollResult::Failed(error) => {
            write_error(error_buffer, error_capacity, &error);
            2
        }
        oauth_callback::PollResult::Idle => 3,
    }
}

#[no_mangle]
pub extern "C" fn yopu_oauth_stop() -> i32 {
    let result = panic::catch_unwind(oauth_callback::stop);
    if result.is_ok() {
        0
    } else {
        1
    }
}

fn raw_text_arg(pointer: *const c_char, label: &str, max_len: usize) -> Result<String, String> {
    if pointer.is_null() {
        return Err(format!("缺少 {label}"));
    }
    let value = unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map_err(|_| format!("{label} 不是有效的 UTF-8"))?;
    if value.is_empty() || value.len() > max_len {
        return Err(format!("{label} 无效"));
    }
    Ok(value.to_string())
}

#[no_mangle]
pub extern "C" fn yopu_sign_import_p12(
    p12_path: *const c_char,
    password: *const c_char,
    key_out: *const c_char,
    cert_out: *const c_char,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<(), String> {
        let p12 = text_arg(p12_path, "p12 路径")?;
        let password = raw_text_arg(password, "p12 口令", 512)?;
        let key = text_arg(key_out, "私钥输出路径")?;
        let cert = text_arg(cert_out, "证书输出路径")?;
        p12::import_p12(&p12, &password, &key, &cert)
    });
    match result {
        Ok(Ok(())) => {
            write_error(error_buffer, error_capacity, "");
            0
        }
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "导入 PKCS#12 异常中止");
            2
        }
    }
}

/// Strict candidate-only Profile proof. Output is a bounded public receipt JSON;
/// no caller-provided success flag, expected expiry or clock can bypass trust.
#[no_mangle]
pub extern "C" fn yopu_sign_verify_candidate(
    key_path: *const c_char, cert_path: *const c_char, profile_path: *const c_char,
    bundle_name: *const c_char, udid: *const c_char, approved_acls_json: *const c_char,
    output: *mut u8, output_capacity: usize, output_length: *mut usize,
    error_buffer: *mut c_char, error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String,String> {
        let key = text_arg(key_path,"候选私钥路径")?;
        let cert = text_arg(cert_path,"候选证书路径")?;
        let profile = text_arg(profile_path,"候选 Profile 路径")?;
        let bundle = text_arg(bundle_name,"本地应用包名")?;
        let device = text_arg(udid,"当前选中设备")?;
        let acls = text_arg(approved_acls_json,"批准 ACL 集合")?;
        let receipt = portable_verify::verify_candidate_files(&key,&cert,&profile,&bundle,&device,&acls)?;
        serde_json::to_string(&receipt).map_err(|_|"无法编码候选验证回执".into())
    });
    match result {
        Ok(Ok(value)) => match write_output(output,output_capacity,output_length,&value) {
            Ok(()) => {write_error(error_buffer,error_capacity,"");0},
            Err(e) => {write_error(error_buffer,error_capacity,&e);1},
        },
        Ok(Err(e)) => {write_error(error_buffer,error_capacity,&e);1},
        Err(_) => {write_error(error_buffer,error_capacity,"候选 Profile 验证异常中止");2},
    }
}

#[no_mangle]
pub extern "C" fn yopu_sign_profile_expiry(
    profile_path: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let path = text_arg(profile_path, "Profile 路径")?;
        Ok(signing::profile_expiry_file(&path)?.to_string())
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "解析 Profile 异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_sign_verify_material(
    key_path: *const c_char,
    cert_path: *const c_char,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<(), String> {
        let key = text_arg(key_path, "私钥路径")?;
        let cert = text_arg(cert_path, "证书路径")?;
        signing::verify_material_binding_files(&key, &cert)
    });
    match result {
        Ok(Ok(())) => {
            write_error(error_buffer, error_capacity, "");
            0
        }
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "校验私钥与证书异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_sign_verify_profile(
    profile_path: *const c_char,
    key_path: *const c_char,
    cert_path: *const c_char,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<(), String> {
        let key = text_arg(key_path, "私钥路径")?;
        let cert = text_arg(cert_path, "证书路径")?;
        let profile = text_arg(profile_path, "授权文件路径")?;
        let hash = signing::signing_key_spki_sha256(&key)?;
        let leaf = portable_verify::select_development_certificate(
            &std::fs::read(cert).map_err(|_| "无法读取证书")?, &hash,
        )?;
        signing::check_profile_identity(&std::fs::read(profile).map_err(|_| "无法读取调试授权")?, &leaf, None)
    });
    match result {
        Ok(Ok(())) => {
            write_error(error_buffer, error_capacity, "");
            0
        }
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(error_buffer, error_capacity, "校验私钥与证书异常中止");
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_ide_step(
    credential_json: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let json = raw_text_arg(credential_json, "开发工具请求", 256 * 1024)?;
        deveco::bridge(&json)
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(
                error_buffer,
                error_capacity,
                "开发工具请求 异常中止",
            );
            2
        }
    }
}

#[no_mangle]
pub extern "C" fn yopu_service_account_jwt(
    credential_json: *const c_char,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    error_buffer: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let result = panic::catch_unwind(|| -> Result<String, String> {
        let json = raw_text_arg(credential_json, "Service Account 凭据", 256 * 1024)?;
        service_account::build_service_account_jwt(&json, service_account::now_unix())
    });
    match result {
        Ok(Ok(value)) => match write_output(output, output_capacity, output_length, &value) {
            Ok(()) => {
                write_error(error_buffer, error_capacity, "");
                0
            }
            Err(error) => {
                write_error(error_buffer, error_capacity, &error);
                1
            }
        },
        Ok(Err(error)) => {
            write_error(error_buffer, error_capacity, &error);
            1
        }
        Err(_) => {
            write_error(
                error_buffer,
                error_capacity,
                "生成 Service Account JWT 异常中止",
            );
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn install_output_requires_a_full_success_receipt() {
        // 成功：bm 回执全行匹配，句点可选、前后可有进度行。
        assert_eq!(
            classify_install_output("install bundle successfully."),
            InstallStatus::Success
        );
        assert_eq!(
            classify_install_output("\r\ninstall bundle successfully\r\n"),
            InstallStatus::Success
        );
        assert_eq!(
            classify_install_output("AppMod finish\r\ninstall bundle successfully.\r\n"),
            InstallStatus::Success
        );
        // 子串陷阱："unsuccessful" 含 "success"，不得判成功；卸载回执也不算安装成功。
        assert_eq!(
            classify_install_output("install bundle unsuccessful"),
            InstallStatus::Unknown
        );
        assert_eq!(
            classify_install_output("uninstall bundle successfully."),
            InstallStatus::Unknown
        );
        // 空输出/纯进度：未知。
        for progress_only in [
            "",
            "   ",
            "AppMod finish: app.hap",
            "Processing: 50%",
            "\u{1}Preparing transfer",
        ] {
            assert_eq!(
                classify_install_output(progress_only),
                InstallStatus::Unknown,
                "progress-only must be Unknown: {progress_only:?}"
            );
        }
        // 显式失败，即使夹带成功行也判失败。
        for failure in [
            "[Fail]install failed",
            "error: failed to install bundle. code:9568320",
            "Failure[ MSG_INSTALL_FAILED ]",
            "install bundle successfully.\nerror: signature mismatch",
            "HAP not installed: device unauthorized",
        ] {
            assert_eq!(
                classify_install_output(failure),
                InstallStatus::Failed,
                "must be Failed: {failure:?}"
            );
        }
    }

    #[test]
    fn text_arg_rejects_null_empty_newline_and_oversize() {
        assert!(text_arg(std::ptr::null(), "设备地址").is_err());
        for bad in ["", "a\nb", "a\rb"] {
            let cstr = CString::new(bad).unwrap();
            assert!(
                text_arg(cstr.as_ptr(), "设备地址").is_err(),
                "must reject {bad:?}"
            );
        }
        // 内嵌 NUL 的 C 字符串在 FFI 边界上无法构造：构造本身即失败。
        assert!(CString::new("a\0b").is_err());
        let oversize = CString::new("x".repeat(4097)).unwrap();
        assert!(text_arg(oversize.as_ptr(), "设备地址").is_err());
        let ok = CString::new("192.168.1.10:8710").unwrap();
        assert_eq!(
            text_arg(ok.as_ptr(), "设备地址").unwrap(),
            "192.168.1.10:8710"
        );
    }

    #[test]
    fn output_helpers_enforce_bounds_and_null_safety() {
        // 缓冲区太小：返回错误而非截断。
        let mut length = 0usize;
        assert!(write_output(
            std::ptr::null_mut(),
            1,
            &mut length as *mut usize,
            "too long for one byte",
        )
        .is_err());
        // 空指针 length_out：同样拒绝写入。
        let mut buffer = [0u8; 64];
        assert!(
            write_output(buffer.as_mut_ptr(), buffer.len(), std::ptr::null_mut(), "x",).is_err()
        );
        // write_error 空指针/零容量：静默返回，不崩溃。
        write_error(std::ptr::null_mut(), 64, "boom");
        let mut errbuf = [0 as c_char; 8];
        write_error(errbuf.as_mut_ptr(), 0, "boom");
        // 正常路径：截断到 capacity-1 并补 NUL。
        write_error(errbuf.as_mut_ptr(), errbuf.len(), "abcdefghi");
        assert_eq!(errbuf[errbuf.len() - 1], 0);
    }

    fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "yopu-bridge-test-{}-{}-{}",
            std::process::id(),
            tag,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sandbox_hap_keeps_installs_inside_the_sandbox() {
        let root = unique_temp_dir("sandbox");
        let outside = unique_temp_dir("outside");
        let rooted = sandbox_root(root.to_str().unwrap()).unwrap();
        // 灵活命名（中文空格括号长名）在沙箱内放行。
        let spaced_name = "有谱 助手 (正式版 1).hap";
        let inside = root.join(spaced_name);
        std::fs::write(&inside, b"fake-hap-bytes").unwrap();
        // canonicalize 可能解析 /var -> /private/var 等系统符号链接：按解析后路径断言。
        assert_eq!(
            sandbox_hap(&rooted, inside.to_str().unwrap()).unwrap(),
            std::fs::canonicalize(&inside)
                .unwrap()
                .to_string_lossy()
                .to_string()
        );
        // 非 .hap、缺失文件、沙箱外文件一律拒绝。
        let not_hap = root.join("notes.txt");
        std::fs::write(&not_hap, b"x").unwrap();
        assert!(sandbox_hap(&rooted, not_hap.to_str().unwrap()).is_err());
        assert!(sandbox_hap(&rooted, root.join("missing.hap").to_str().unwrap()).is_err());
        let escaped = outside.join("evil.hap");
        std::fs::write(&escaped, b"x").unwrap();
        assert!(sandbox_hap(&rooted, escaped.to_str().unwrap()).is_err());
        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn endpoint_must_be_private_ipv4_with_sane_port() {
        assert!(validate_endpoint("192.168.1.10:8710").is_ok());
        assert!(validate_endpoint("10.0.0.5:8710").is_ok());
        assert!(validate_endpoint("172.20.3.4:8710").is_ok());
        for bad in [
            "8.8.8.8:8710",
            "127.0.0.1:8710",
            "192.168.1.10:80",
            "192.168.1.10",
            "localhost:8710",
            "192.168.1.300:8710",
        ] {
            assert!(validate_endpoint(bad).is_err(), "must reject {bad}");
        }
    }

    #[test]
    fn ffi_entry_points_reject_null_without_panicking() {
        // 空指针/JNI 空值：返回 1，不崩溃、不抛 panic。
        assert_eq!(
            yopu_hdc_install(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            ),
            1
        );
        assert_eq!(
            yopu_hdc_connect(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
            ),
            1
        );
        // 错误缓冲为空也不崩溃。
        yopu_hdc_disconnect(std::ptr::null_mut(), 0);
    }

    #[test]
    fn command_against_a_silent_peer_times_out() {
        // 黑洞监听：接受连接但永不回话，target_command 必须超时而不是挂死。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..4 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let _ = std::io::Read::read(&mut stream, &mut [0u8; 1024]);
                    std::thread::sleep(std::time::Duration::from_secs(30));
                }
            }
        });
        let error = target_command(
            port,
            &["list".to_string(), "targets".to_string()],
            std::time::Duration::from_millis(500),
        )
        .unwrap_err();
        assert!(
            error.contains("timed out") || error.contains("超时"),
            "timeout expected, got: {error}"
        );
    }

    #[test]
    fn classifier_and_disconnect_are_safe_under_threads() {
        // 并发检查：分类器纯函数 + try_lock 断开路径在多线程下行为一致。
        let handles: Vec<_> = (0..8)
            .map(|index| {
                std::thread::spawn(move || {
                    assert_eq!(
                        classify_install_output("install bundle successfully."),
                        InstallStatus::Success
                    );
                    assert_eq!(
                        classify_install_output("error: failed to install bundle."),
                        InstallStatus::Failed
                    );
                    assert_eq!(classify_install_output(""), InstallStatus::Unknown);
                    yopu_hdc_disconnect(std::ptr::null_mut(), 0);
                    index
                })
            })
            .collect();
        let mut seen: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        seen.sort_unstable();
        assert_eq!(seen, (0..8).collect::<Vec<_>>());
    }
}
