//! 华为账号 OAuth + AGC（AppGallery Connect）接口层。
//!
//! 重要说明（务必阅读）：
//! - 本工具不经手用户密码：登录在华为官方 OAuth 页面完成，只接收授权 code。
//! - 「注册设备 / 申请调试证书 / 申请调试 Profile」走的是 DevEco Studio
//!   自动签名背后的接口，该接口未公开文档。下面的 endpoint 与字段是按
//!   AGC 公开 API 形态与已知行为整理的**待验证实现**，每个请求点都标了
//!   TODO(真机验证)，需在真机环境对照 DevEco 自动签名的实际请求修正后
//!   才能真正跑通。接口层独立成模块就是为了让修正只发生在这一个文件里。
//! - 本实现为独立编写，未参考或复制任何闭源工具的代码。

use crate::error::{map_agc_error, AppError, AppResult};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// TODO(真机验证): OAuth client_id 需确认 DevEco 自动签名使用的应用标识，
/// 或在华为开发者联盟为本工具注册自己的 OAuth 应用后替换。
const OAUTH_CLIENT_ID: &str = "TODO_REPLACE_WITH_CLIENT_ID";
const OAUTH_REDIRECT_URI: &str = "https://developer.huawei.com/consumer/cn/console";
const OAUTH_AUTHORIZE_URL: &str = "https://oauth-login.cloud.huawei.com/oauth2/v3/authorize";
/// TODO(真机验证): code 换 token 的 endpoint 与参数。
const OAUTH_TOKEN_URL: &str = "https://oauth-login.cloud.huawei.com/oauth2/v3/token";

/// TODO(真机验证): AGC 接口基地址。
const AGC_BASE_URL: &str = "https://connect-api.cloud.huawei.com/api";

const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// OAuth 换回的令牌。只存系统钥匙串，绝不落盘明文、绝不进日志。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthToken {
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// 过期时间（Unix 秒）
    pub expires_at: i64,
}

/// 调试证书申请结果
#[derive(Debug, Clone)]
pub struct DebugCert {
    /// 证书文件内容（.cer，PEM 或 DER 由接口决定）
    pub cert_content: Vec<u8>,
    pub cert_id: String,
}

/// 调试 Profile 申请结果
#[derive(Debug, Clone)]
pub struct DebugProfile {
    /// Profile 文件内容（.p7b）
    pub profile_content: Vec<u8>,
    /// 到期时间（Unix 秒）：实名 180 天 / 未实名 14 天
    pub expires_at: i64,
    pub verified: bool,
}

/// AGC 通用响应信封（TODO 真机验证实际结构）
#[derive(Debug, Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
struct AgcEnvelope<T> {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    data: Option<T>,
}

pub struct AgcClient {
    http: reqwest::Client,
}

impl AgcClient {
    pub fn new() -> AppResult<Self> {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .user_agent("youpu-helper/0.1.0")
            .build()
            .map_err(|e| AppError::Network(e.to_string()))?;
        Ok(Self { http })
    }

    /// 生成 OAuth 授权页 URL，前端在系统浏览器打开。
    pub fn authorize_url(&self) -> String {
        format!(
            "{OAUTH_AUTHORIZE_URL}?response_type=code&client_id={OAUTH_CLIENT_ID}\
             &redirect_uri={}&scope=openid+profile&access_type=offline",
            url_encode(OAUTH_REDIRECT_URI)
        )
    }

    /// 用授权 code 换 access token。
    ///
    /// TODO(真机验证): 请求体格式（form / json）、client_secret 是否需要、
    /// 响应字段名，均需对照实际抓包修正。
    pub async fn exchange_code(&self, code: &str) -> AppResult<OAuthToken> {
        let code = code.trim();
        if code.is_empty() {
            return Err(AppError::OauthFailed("授权 code 为空".into()));
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            refresh_token: Option<String>,
            expires_in: Option<i64>,
        }
        let form_body = serde_urlencoded::to_string([
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", OAUTH_CLIENT_ID),
            ("redirect_uri", OAUTH_REDIRECT_URI),
        ])
        .map_err(|e| AppError::OauthFailed(format!("请求编码失败：{e}")))?;
        let resp = self
            .http
            .post(OAUTH_TOKEN_URL)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form_body)
            .send()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            return Err(AppError::OauthFailed(format!(
                "token 接口返回 {status}：{}",
                truncate(&body, 200)
            )));
        }
        let parsed: TokenResponse = serde_json::from_str(&body).map_err(|e| {
            AppError::OauthFailed(format!("token 响应解析失败（{e}），接口细节待真机验证"))
        })?;
        Ok(OAuthToken {
            access_token: parsed.access_token,
            refresh_token: parsed.refresh_token,
            expires_at: now_unix() + parsed.expires_in.unwrap_or(3600),
        })
    }

    /// 注册调试设备（UDID）。
    ///
    /// TODO(真机验证): endpoint、请求字段（udid / deviceName / deviceType）、
    /// 已注册设备的幂等行为（重复注册应视为成功）。
    pub async fn register_device(
        &self,
        token: &OAuthToken,
        udid: &str,
        device_name: &str,
    ) -> AppResult<()> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Req<'a> {
            udid: &'a str,
            device_name: &'a str,
        }
        let _: serde_json::Value = self
            .post_agc(
                token,
                "/devices",
                &Req {
                    udid,
                    device_name,
                },
            )
            .await?;
        Ok(())
    }

    /// 申请调试证书。入参为本地生成的 CSR（PEM 文本）。
    ///
    /// TODO(真机验证): endpoint、CSR 提交格式、证书返回格式（PEM/DER/base64）、
    /// 配额满时的错误码。
    pub async fn request_debug_cert(
        &self,
        token: &OAuthToken,
        csr_pem: &str,
    ) -> AppResult<DebugCert> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Req<'a> {
            csr: &'a str,
            cert_type: &'a str,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Resp {
            cert_id: String,
            /// base64 编码的证书内容
            cert_content: String,
        }
        let resp: Resp = self
            .post_agc(
                token,
                "/certificates/debug",
                &Req {
                    csr: csr_pem,
                    cert_type: "debug",
                },
            )
            .await?;
        use base64::Engine;
        let cert_content = base64::engine::general_purpose::STANDARD
            .decode(&resp.cert_content)
            .map_err(|e| AppError::Other(format!("证书内容解码失败（{e}），接口细节待真机验证")))?;
        Ok(DebugCert {
            cert_content,
            cert_id: resp.cert_id,
        })
    }

    /// 申请调试 Profile：绑定证书 + 设备列表 + 包名。
    ///
    /// TODO(真机验证): endpoint、字段（certId / deviceUdids / bundleName）、
    /// Profile 返回格式、有效期字段。已知规则：实名账号 Profile 180 天，
    /// 未实名 14 天；接口若不返回到期时间，按 verified 标志本地推算。
    pub async fn request_debug_profile(
        &self,
        token: &OAuthToken,
        cert_id: &str,
        udids: &[String],
        bundle_name: &str,
    ) -> AppResult<DebugProfile> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Req<'a> {
            cert_id: &'a str,
            device_udids: &'a [String],
            bundle_name: &'a str,
            profile_type: &'a str,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Resp {
            /// base64 编码的 .p7b 内容
            profile_content: String,
            expires_at: Option<i64>,
            #[serde(default)]
            verified: bool,
        }
        let resp: Resp = self
            .post_agc(
                token,
                "/profiles/debug",
                &Req {
                    cert_id,
                    device_udids: udids,
                    bundle_name,
                    profile_type: "debug",
                },
            )
            .await?;
        use base64::Engine;
        let profile_content = base64::engine::general_purpose::STANDARD
            .decode(&resp.profile_content)
            .map_err(|e| AppError::Other(format!("Profile 内容解码失败（{e}），接口细节待真机验证")))?;
        let expires_at = resp
            .expires_at
            .unwrap_or_else(|| now_unix() + profile_valid_days(resp.verified) * 86_400);
        Ok(DebugProfile {
            profile_content,
            expires_at,
            verified: resp.verified,
        })
    }

    /// AGC POST 通用通道：带 token、解析信封、映射错误码。
    async fn post_agc<Req: Serialize, Resp: for<'de> Deserialize<'de>>(
        &self,
        token: &OAuthToken,
        path: &str,
        body: &Req,
    ) -> AppResult<Resp> {
        if token.expires_at <= now_unix() {
            return Err(AppError::NotLoggedIn);
        }
        let resp = self
            .http
            .post(format!("{AGC_BASE_URL}{path}"))
            .bearer_auth(&token.access_token)
            .json(body)
            .send()
            .await?;
        let status = resp.status();
        let text = resp.text().await?;

        // 境外 IP 被拒时签名服务器常直接返回 403 且无业务信封
        if status.as_u16() == 403 && !text.contains("\"code\"") {
            return Err(AppError::RegionRejected);
        }

        let envelope: AgcEnvelope<Resp> = serde_json::from_str(&text).map_err(|e| {
            AppError::Agc {
                code: status.to_string(),
                message: format!("响应解析失败（{e}），接口细节待真机验证：{}", truncate(&text, 200)),
            }
        })?;

        match (envelope.code.as_deref(), envelope.data) {
            (None | Some("0") | Some("200"), Some(data)) => Ok(data),
            (code, _) => Err(map_agc_error(
                code.unwrap_or("UNKNOWN"),
                envelope.message.as_deref().unwrap_or("未知错误"),
            )),
        }
    }
}

/// Profile 有效天数：实名 180 天，未实名 14 天（华为官方文档口径）。
pub fn profile_valid_days(verified: bool) -> i64 {
    if verified {
        180
    } else {
        14
    }
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_days_rule() {
        assert_eq!(profile_valid_days(true), 180);
        assert_eq!(profile_valid_days(false), 14);
    }

    #[test]
    fn url_encode_works() {
        assert_eq!(
            url_encode("https://example.com/a b"),
            "https%3A%2F%2Fexample.com%2Fa%20b"
        );
    }

    #[test]
    fn authorize_url_contains_required_params() {
        let client = AgcClient::new().unwrap();
        let url = client.authorize_url();
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id="));
        assert!(url.contains("redirect_uri="));
    }
}
