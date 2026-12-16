//! 统一错误类型。所有对用户可见的错误信息使用中文，并尽量给出下一步引导。

use serde::Serialize;
use thiserror::Error;

pub type AppResult<T> = Result<T, AppError>;

#[derive(Debug, Error)]
pub enum AppError {
    /// 本机找不到 hdc 可执行文件
    #[error("未找到 hdc 工具。请安装 DevEco Studio 或 OpenHarmony SDK，并确保 hdc 在 PATH 中；也可以在设置里手动指定 hdc 路径。")]
    HdcNotFound,

    /// hdc 子进程执行失败（非零退出码）
    #[error("hdc 执行失败（{command}）：{detail}")]
    HdcFailed { command: String, detail: String },

    /// 子进程超时
    #[error("{what} 超时，请检查设备连接后重试。")]
    Timeout { what: String },

    /// 没有可用设备
    #[error(
        "未发现已连接的设备。请用 USB 连接手机并开启开发者模式与 USB 调试，或使用无线调试连接。"
    )]
    NoDevice,

    /// 设备掉线（无线调试断连、USB 拔出等）
    #[error("设备连接已断开。请重新连接设备后再试（无线调试注意手机与电脑在同一网络、调试端口未变化）。")]
    DeviceDisconnected,

    /// 未登录华为账号
    #[error("尚未登录华为账号，请先完成第 2 步登录。")]
    NotLoggedIn,

    /// 未配置 OAuth 应用标识
    #[error("尚未配置华为 OAuth client_id。请在应用设置中填写你在华为开发者联盟创建的应用的 client_id，或设置环境变量 YOUPU_OAUTH_CLIENT_ID。")]
    OauthConfigMissing,

    /// OAuth 失败
    #[error("华为账号登录失败：{0}")]
    OauthFailed(String),

    /// AGC 接口通用错误（带服务端错误码）
    #[error("华为 AGC 接口错误（{code}）：{message}")]
    Agc { code: String, message: String },

    /// 调试证书配额已满
    #[error("调试证书数量已达上限。请登录华为开发者联盟控制台，删除不再使用的调试证书后重试。")]
    CertQuotaFull,

    /// 注册设备数超限
    #[error("该账号注册的调试设备数量已达上限。请在华为开发者联盟控制台移除旧设备后重试。")]
    DeviceLimitReached,

    /// 境外 IP 被签名服务器拒绝
    #[error("请求被华为签名服务器拒绝：该服务仅接受中国大陆 IP。请关闭代理/VPN 后重试。")]
    RegionRejected,

    /// HAP 包格式错误
    #[error("HAP 包解析失败：{0}。请确认选择的是有效的 .hap 文件。")]
    InvalidHap(String),

    /// 签名工具缺失
    #[error("未找到 hap-sign-tool。请安装 DevEco Studio（内含签名工具）或单独下载开源 hap-sign-tool，并在设置中指定路径。")]
    SignToolNotFound,

    /// 签名失败
    #[error("签名失败：{0}")]
    SignFailed(String),

    /// 安装失败（hdc install 返回错误）
    #[error("安装失败：{0}")]
    InstallFailed(String),

    /// 文件 IO 错误
    #[error("文件操作失败：{0}")]
    Io(String),

    /// 网络请求错误
    #[error("网络请求失败：{0}。请检查网络连接后重试。")]
    Network(String),

    /// 钥匙串存取失败
    #[error("系统钥匙串访问失败：{0}")]
    Keyring(String),

    /// 其他内部错误
    #[error("{0}")]
    Other(String),
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::Io(e.to_string())
    }
}

impl From<reqwest::Error> for AppError {
    fn from(e: reqwest::Error) -> Self {
        if e.is_timeout() {
            AppError::Timeout {
                what: "网络请求".to_string(),
            }
        } else {
            AppError::Network(e.to_string())
        }
    }
}

/// Tauri command 返回错误时序列化为中文字符串，前端直接展示。
impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

/// 把 AGC 服务端错误码映射为友好错误。
///
/// TODO(真机验证): 以下错误码为按 AGC 公开文档与常见返回整理的映射表，
/// 需在真机抓包后逐项核对 DevEco 自动签名接口的实际错误码再修正。
pub fn map_agc_error(code: &str, message: &str) -> AppError {
    match code {
        // 证书配额（官方 Provisioning 错误码 204144765）
        "CERT_QUOTA_EXCEEDED" | "205324648" | "204144765" => AppError::CertQuotaFull,
        // 设备数量上限（官方 Provisioning 错误码）
        "DEVICE_LIMIT_EXCEEDED" | "205324649" | "204144764" => AppError::DeviceLimitReached,
        // 地区/IP 限制
        "REGION_NOT_SUPPORTED" | "205324650" => AppError::RegionRejected,
        // token 失效
        "TOKEN_EXPIRED" | "401" => AppError::NotLoggedIn,
        _ => AppError::Agc {
            code: code.to_string(),
            message: message.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agc_error_mapping_known_codes() {
        assert!(matches!(
            map_agc_error("CERT_QUOTA_EXCEEDED", "x"),
            AppError::CertQuotaFull
        ));
        assert!(matches!(
            map_agc_error("DEVICE_LIMIT_EXCEEDED", "x"),
            AppError::DeviceLimitReached
        ));
        assert!(matches!(
            map_agc_error("REGION_NOT_SUPPORTED", "x"),
            AppError::RegionRejected
        ));
        assert!(matches!(map_agc_error("401", "x"), AppError::NotLoggedIn));
    }

    #[test]
    fn agc_error_mapping_unknown_keeps_detail() {
        match map_agc_error("999", "未知错误") {
            AppError::Agc { code, message } => {
                assert_eq!(code, "999");
                assert_eq!(message, "未知错误");
            }
            other => panic!("期望 Agc 错误，得到 {other:?}"),
        }
    }

    #[test]
    fn error_messages_are_chinese_friendly() {
        assert!(AppError::HdcNotFound.to_string().contains("hdc"));
        assert!(AppError::RegionRejected.to_string().contains("中国大陆"));
    }
}
