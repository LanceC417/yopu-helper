use std::ffi::CStr;
use std::net::Ipv4Addr;
use std::os::raw::c_char;
use std::panic;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

mod oauth_callback;
pub mod p12;
pub mod service_account;
pub mod signing;

static COMMAND_LOCK: Mutex<()> = Mutex::new(());
const PREFERRED_PORT: u16 = 38710;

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
    let port: u16 = port_text
        .parse()
        .map_err(|_| "目标端口无效".to_string())?;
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

fn target_command(
    port: u16,
    arguments: &[String],
    timeout: Duration,
) -> Result<String, String> {
    youpu_hdc_transport::command(port, arguments, timeout)
        .map_err(|error| format!("HDC 命令失败：{error}"))
}

fn start_host(root: &Path) -> Result<u16, String> {
    youpu_hdc_transport::start(root, PREFERRED_PORT)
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
    let _guard = COMMAND_LOCK
        .lock()
        .map_err(|_| "HDC 命令锁不可用".to_string())?;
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
    let _guard = COMMAND_LOCK
        .lock()
        .map_err(|_| "HDC 命令锁不可用".to_string())?;
    let port = start_host(&root)?;
    link_target(port, target)?;

    let output = target_command(
        port,
        &[
            "-t".into(),
            target.into(),
            "install".into(),
            "-r".into(),
            hap,
        ],
        Duration::from_secs(300),
    )?;
    let trimmed = output.trim();
    let lower = trimmed.to_lowercase();
    if trimmed.contains("[Fail]")
        || trimmed.contains("[ERROR]")
        || lower.contains("failed to install")
        || lower.contains("install failed")
    {
        return Err(if trimmed.is_empty() {
            "安装失败".into()
        } else {
            trimmed.to_string()
        });
    }
    Ok(trimmed.to_string())
}

#[no_mangle]
pub extern "C" fn youpu_hdc_connect(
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
pub extern "C" fn youpu_hdc_install(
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
pub extern "C" fn youpu_hdc_disconnect(error_buffer: *mut c_char, error_capacity: usize) -> i32 {
    let result = panic::catch_unwind(|| -> Result<usize, String> {
        let Some(_guard) = COMMAND_LOCK.try_lock().ok() else {
            return Ok(0);
        };
        youpu_hdc_transport::disconnect().map_err(|error| format!("断开设备失败：{error}"))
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
    let _guard = COMMAND_LOCK
        .lock()
        .map_err(|_| "HDC 命令锁不可用".to_string())?;
    let port = start_host(&root)?;
    link_target(port, target)?;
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
        if value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') && value.len() >= 8 {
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
pub extern "C" fn youpu_hdc_udid(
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
pub extern "C" fn youpu_sign_generate_keypair(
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
pub extern "C" fn youpu_sign_hap(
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
pub extern "C" fn youpu_hap_bundle_name(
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
pub extern "C" fn youpu_oauth_start(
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
pub extern "C" fn youpu_oauth_poll(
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
pub extern "C" fn youpu_oauth_stop() -> i32 {
    let result = panic::catch_unwind(oauth_callback::stop);
    if result.is_ok() { 0 } else { 1 }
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
pub extern "C" fn youpu_sign_import_p12(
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

#[no_mangle]
pub extern "C" fn youpu_sign_profile_expiry(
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
pub extern "C" fn youpu_service_account_jwt(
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
            write_error(error_buffer, error_capacity, "生成 Service Account JWT 异常中止");
            2
        }
    }
}
