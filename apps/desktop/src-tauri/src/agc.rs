//! 华为账号 OAuth + AGC（AppGallery Connect）官方 Connect API 接口层。
//!
//! 支持两种认证方式：
//! - Service Account（推荐）：导入 AGC 下载的服务账号私有密钥 JSON，本地生成
//!   PS256 JWT，直接作为 `Authorization: Bearer <JWT>` 调用 Connect API。
//! - OAuth 授权码（兼容旧配置）：浏览器登录华为账号，access_token 过期时
//!   用 refresh_token 自动续期；配置了 client_secret 时一并提交。
//!
//! 设备注册 / 证书申请 / Profile 申请使用官方 Provisioning API（v2/v3）。
//! 接口字段以华为官方文档为准，部分返回细节仍需真机核对。

use crate::error::{map_agc_error, AppError, AppResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

pub const DEFAULT_REDIRECT_URI: &str = "http://127.0.0.1:17840/callback";
const OAUTH_AUTHORIZE_URL: &str = "https://oauth-login.cloud.huawei.com/oauth2/v3/authorize";
const OAUTH_TOKEN_URL: &str = "https://oauth-login.cloud.huawei.com/oauth2/v3/token";
const AGC_BASE_URL: &str = "https://connect-api.cloud.huawei.com/api";
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// OAuth 公共客户端配置。client_id 不是秘密；client_secret 只存系统钥匙串。
#[derive(Debug, Clone)]
pub struct OAuthConfig {
    pub client_id: String,
    pub redirect_uri: String,
    pub client_secret: Option<String>,
}

impl OAuthConfig {
    pub fn new(client_id: impl Into<String>, redirect_uri: Option<String>) -> AppResult<Self> {
        Self::new_with_secret(client_id, redirect_uri, None)
    }

    pub fn new_with_secret(
        client_id: impl Into<String>,
        redirect_uri: Option<String>,
        client_secret: Option<String>,
    ) -> AppResult<Self> {
        let client_id = client_id.into().trim().to_string();
        if client_id.is_empty() || client_id == "TODO_REPLACE_WITH_CLIENT_ID" {
            return Err(AppError::OauthConfigMissing);
        }
        let redirect_uri = redirect_uri
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| DEFAULT_REDIRECT_URI.to_string());
        if !(redirect_uri.starts_with("https://") || redirect_uri.starts_with("http://")) {
            return Err(AppError::OauthFailed(
                "OAuth 回调地址必须以 http:// 或 https:// 开头".into(),
            ));
        }
        let client_secret = client_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Ok(Self {
            client_id,
            redirect_uri,
            client_secret,
        })
    }
}

/// OAuth 换回/续期得到的令牌。只存系统钥匙串，绝不落盘明文、绝不进日志。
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
    pub cert_content: Vec<u8>,
    pub cert_id: String,
}

/// 调试 Profile 申请结果
#[derive(Debug, Clone)]
pub struct DebugProfile {
    pub profile_content: Vec<u8>,
    /// 到期时间（Unix 秒）
    pub expires_at: i64,
    pub verified: bool,
}

/// 调用 Connect API 时使用的认证信息。
#[derive(Debug, Clone)]
pub enum ConnectAuth {
    ServiceAccount { jwt: String },
    OAuth { access_token: String, client_id: String },
}

pub fn build_http_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(HTTP_TIMEOUT)
        .user_agent("youpu-helper/0.1.0")
        .build()
        .map_err(|e| AppError::Network(e.to_string()))
}

pub struct AgcClient {
    http: reqwest::Client,
    oauth: OAuthConfig,
}

impl AgcClient {
    pub fn new(oauth: OAuthConfig) -> AppResult<Self> {
        let http = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .user_agent("youpu-helper/0.1.0")
            .build()
            .map_err(|e| AppError::Network(e.to_string()))?;
        Ok(Self { http, oauth })
    }

    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    pub fn authorize_url(&self) -> String {
        self.authorize_url_with_state(None)
    }

    pub fn authorize_url_with_state(&self, state: Option<&str>) -> String {
        let mut url = format!(
            "{OAUTH_AUTHORIZE_URL}?response_type=code&client_id={}\
             &redirect_uri={}&scope=openid+profile&access_type=offline",
            url_encode(&self.oauth.client_id),
            url_encode(&self.oauth.redirect_uri)
        );
        if let Some(state) = state.filter(|s| !s.is_empty()) {
            url.push_str("&state=");
            url.push_str(&url_encode(state));
        }
        url
    }

    fn token_form(&self, mut params: Vec<(&str, String)>) -> String {
        if let Some(secret) = self.oauth.client_secret.as_deref() {
            params.push(("client_secret", secret.to_string()));
        }
        serde_urlencoded::to_string(params).unwrap_or_default()
    }

    async fn post_token_form(&self, form: String) -> AppResult<OAuthToken> {
        #[derive(Deserialize)]
        struct TokenResponse {
            access_token: String,
            refresh_token: Option<String>,
            expires_in: Option<i64>,
        }
        let resp = self
            .http
            .post(OAUTH_TOKEN_URL)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .body(form)
            .send()
            .await?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            let detail = extract_oauth_error(&body).unwrap_or_else(|| truncate(&body, 200));
            return Err(AppError::OauthFailed(format!(
                "token 接口返回 {status}：{detail}"
            )));
        }
        let parsed: TokenResponse = serde_json::from_str(&body).map_err(|e| {
            AppError::OauthFailed(format!("token 响应解析失败（{e}）：{}", truncate(&body, 200)))
        })?;
        Ok(OAuthToken {
            access_token: parsed.access_token,
            refresh_token: parsed.refresh_token,
            expires_at: now_unix() + parsed.expires_in.unwrap_or(3600),
        })
    }

    /// 用授权 code 换 access token（可按需附带 client_secret）。
    pub async fn exchange_code(&self, code: &str) -> AppResult<OAuthToken> {
        let code = code.trim();
        if code.is_empty() {
            return Err(AppError::OauthFailed("授权 code 为空".into()));
        }
        let form = self.token_form(vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("client_id", self.oauth.client_id.clone()),
            ("redirect_uri", self.oauth.redirect_uri.clone()),
        ]);
        self.post_token_form(form).await
    }

    /// 用 refresh_token 自动续期 access_token。
    /// 华为刷新响应可能不返回新的 refresh_token，此时沿用旧值。
    pub async fn refresh_token(&self, refresh_token: &str) -> AppResult<OAuthToken> {
        let refresh_token = refresh_token.trim();
        if refresh_token.is_empty() {
            return Err(AppError::NotLoggedIn);
        }
        let form = self.token_form(vec![
            ("grant_type", "refresh_token".to_string()),
            ("client_id", self.oauth.client_id.clone()),
            ("refresh_token", refresh_token.to_string()),
        ]);
        let mut token = self.post_token_form(form).await.map_err(|e| match e {
            AppError::OauthFailed(detail) => AppError::OauthFailed(format!(
                "登录续期失败，请重新登录（{detail}）"
            )),
            other => other,
        })?;
        if token
            .refresh_token
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            token.refresh_token = Some(refresh_token.to_string());
        }
        Ok(token)
    }
}

/// 官方 Connect API 客户端（设备/证书/Profile）。
pub struct ConnectClient {
    http: reqwest::Client,
    base_url: String,
    auth: ConnectAuth,
    pub app_id: Option<String>,
}

impl ConnectClient {
    pub fn new(http: reqwest::Client, auth: ConnectAuth, app_id: Option<String>) -> Self {
        Self {
            http,
            base_url: AGC_BASE_URL.to_string(),
            auth,
            app_id,
        }
    }

    fn apply_auth(&self, mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.auth {
            ConnectAuth::ServiceAccount { jwt } => req.bearer_auth(jwt),
            ConnectAuth::OAuth {
                access_token,
                client_id,
            } => req.bearer_auth(access_token).header("client_id", client_id),
        }
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> AppResult<Value> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.apply_auth(self.http.request(method, &url));
        req = req.header("Accept", "application/json");
        if let Some(body) = body {
            req = req.header("Content-Type", "application/json").json(body);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;

        if status.as_u16() == 401 {
            return Err(AppError::NotLoggedIn);
        }
        if status.as_u16() == 403 && !text.contains("\"code\"") && !text.contains("\"ret\"") {
            return Err(AppError::RegionRejected);
        }

        let parsed: Option<Value> = serde_json::from_str(&text).ok();
        if let Some(value) = parsed.as_ref() {
            check_agc_envelope(value)?;
        }
        if !status.is_success() {
            let detail = parsed
                .as_ref()
                .and_then(extract_error_detail)
                .unwrap_or_else(|| truncate(&text, 200));
            return Err(AppError::Agc {
                code: status.as_u16().to_string(),
                message: detail,
            });
        }
        parsed.ok_or_else(|| AppError::Agc {
            code: status.as_u16().to_string(),
            message: format!("响应解析失败：{}", truncate(&text, 200)),
        })
    }

    async fn download(&self, url: &str, label: &str) -> AppResult<Vec<u8>> {
        if url.trim().is_empty() {
            return Err(AppError::Other(format!("AGC 未返回{label}下载地址")));
        }
        let resp = self.http.get(url.trim()).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(AppError::Other(format!(
                "下载{label}失败（HTTP {status}）：{}",
                truncate(&resp.text().await.unwrap_or_default(), 160)
            )));
        }
        let bytes = resp.bytes().await?.to_vec();
        if bytes.is_empty() {
            return Err(AppError::Other(format!("下载{label}内容为空")));
        }
        Ok(bytes)
    }

    /// 注册调试设备（UDID）。重复注册视为成功。
    pub async fn register_device(&self, udid: &str, device_name: &str) -> AppResult<()> {
        let body = json!({
            "deviceList": [{
                "deviceName": truncate(device_name.trim(), 100),
                "udid": udid.trim(),
                "deviceType": 4
            }]
        });
        match self
            .send(reqwest::Method::POST, "/publish/v2/device", Some(&body))
            .await
        {
            Ok(_) => Ok(()),
            Err(AppError::Agc { code, .. }) if code == "204144772" => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// 查询已注册的调试设备并返回 AGC 设备 ID。
    pub async fn find_device_id(&self, udid: &str) -> AppResult<String> {
        let target = udid.trim();
        let mut from = 0usize;
        for _ in 0..20 {
            let path = format!(
                "/publish/v2/device/list?fromRecCount={from}&maxReqCount=100"
            );
            let value = self.send(reqwest::Method::GET, &path, None).await?;
            let list = value
                .get("deviceList")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let count = list.len();
            for item in &list {
                if item.get("udid").and_then(Value::as_str) == Some(target) {
                    if let Some(id) = item.get("id").and_then(value_to_id) {
                        return Ok(id);
                    }
                }
            }
            if count < 100 {
                break;
            }
            from += count;
        }
        Err(AppError::Other(
            "设备已注册但未在 AGC 设备列表中找到，请稍后重试。".into(),
        ))
    }

    /// 申请调试证书（certType=1）。返回证书内容与证书 ID。
    pub async fn request_debug_cert(&self, csr_pem: &str) -> AppResult<DebugCert> {
        let csr = normalize_csr_pem(csr_pem);
        let cert_name = format!("youpu-helper-debug-{}", now_unix());
        let body = json!({
            "csr": csr,
            "certName": cert_name,
            "certType": 1
        });
        let value = self
            .send(reqwest::Method::POST, "/publish/v3/cert", Some(&body))
            .await?;
        let info = value.get("certInfo").ok_or_else(|| AppError::Agc {
            code: "RESPONSE".into(),
            message: "证书接口响应缺少 certInfo".into(),
        })?;
        let cert_id = info
            .get("id")
            .and_then(value_to_id)
            .ok_or_else(|| AppError::Agc {
                code: "RESPONSE".into(),
                message: "证书接口响应缺少证书 ID".into(),
            })?;
        let download_url = info
            .get("certDownloadUrl")
            .and_then(Value::as_str)
            .unwrap_or("");
        let cert_content = self.download(download_url, "调试证书").await?;
        Ok(DebugCert {
            cert_content,
            cert_id,
        })
    }

    /// 申请调试 Profile（custom debug，provisionType=1）。
    pub async fn request_debug_profile(
        &self,
        cert_id: &str,
        app_id: &str,
        device_id: &str,
    ) -> AppResult<DebugProfile> {
        let app_id = app_id.trim();
        if app_id.is_empty() {
            return Err(AppError::Other(
                "缺少 AGC 应用 ID（appId），请先在设置中填写后再申请 Profile。".into(),
            ));
        }
        let body = json!({
            "provisionName": format!("youpu-helper-debug-{}", now_unix()),
            "provisionType": 1,
            "certId": maybe_number(cert_id),
            "appId": app_id,
            "deviceIdList": [maybe_number(device_id)]
        });
        let value = self
            .send(reqwest::Method::POST, "/publish/v3/provision", Some(&body))
            .await?;
        let info = value.get("provisionInfo").ok_or_else(|| AppError::Agc {
            code: "RESPONSE".into(),
            message: "Profile 接口响应缺少 provisionInfo".into(),
        })?;
        let download_url = info
            .get("provisionDownloadUrl")
            .and_then(Value::as_str)
            .unwrap_or("");
        let profile_content = self.download(download_url, "调试 Profile").await?;
        let expires_at = info
            .get("expireTime")
            .and_then(value_to_unix_seconds)
            .or_else(|| crate::sign::profile_expiry(&profile_content))
            .unwrap_or_else(|| now_unix() + fallback_profile_valid_days(false) * 86_400);
        Ok(DebugProfile {
            profile_content,
            expires_at,
            verified: false,
        })
    }
}

fn check_agc_envelope(value: &Value) -> AppResult<()> {
    // 官方 Provisioning API 使用 {"ret":{"code":0,"msg":"..."}} 信封
    if let Some(ret) = value.get("ret") {
        let code = ret.get("code").and_then(value_to_id).unwrap_or_default();
        if !code.is_empty() && code != "0" {
            let msg = ret
                .get("msg")
                .or_else(|| ret.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("未知错误");
            return Err(map_agc_error(&code, msg));
        }
        return Ok(());
    }
    // 兼容旧接口 {"code":"0","message":"...","data":{...}}
    if let Some(code_value) = value.get("code") {
        let code = value_to_id(code_value).unwrap_or_default();
        if !code.is_empty() && code != "0" && code != "200" {
            let msg = value
                .get("message")
                .or_else(|| value.get("msg"))
                .and_then(Value::as_str)
                .unwrap_or("未知错误");
            return Err(map_agc_error(&code, msg));
        }
    }
    Ok(())
}

fn extract_error_detail(value: &Value) -> Option<String> {
    if let Some(ret) = value.get("ret") {
        let msg = ret
            .get("msg")
            .or_else(|| ret.get("message"))
            .and_then(Value::as_str)?;
        let code = ret.get("code").and_then(value_to_id).unwrap_or_default();
        return Some(format!("{msg}（{code}）"));
    }
    value
        .get("message")
        .or_else(|| value.get("msg"))
        .and_then(Value::as_str)
        .map(|s| s.to_string())
}

fn extract_oauth_error(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    if let Some(err) = value.get("error").and_then(Value::as_str) {
        let desc = value
            .get("error_description")
            .and_then(Value::as_str)
            .unwrap_or("");
        return Some(if desc.is_empty() {
            err.to_string()
        } else {
            format!("{err}: {desc}")
        });
    }
    value
        .get("message")
        .or_else(|| value.get("error_description"))
        .and_then(Value::as_str)
        .map(|s| s.to_string())
}

fn value_to_id(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn value_to_unix_seconds(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64().map(normalize_unix),
        Value::String(s) => s.trim().parse::<i64>().ok().map(normalize_unix),
        _ => None,
    }
}

fn normalize_unix(raw: i64) -> i64 {
    if raw > 10_000_000_000 {
        raw / 1000
    } else {
        raw
    }
}

fn maybe_number(input: &str) -> Value {
    let trimmed = input.trim();
    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(n) = trimmed.parse::<u64>() {
            return json!(n);
        }
    }
    json!(trimmed)
}

/// AGC 证书申请接口要求 CSR 使用 NEW CERTIFICATE REQUEST 头。
pub fn normalize_csr_pem(csr_pem: &str) -> String {
    csr_pem
        .trim()
        .replace("BEGIN CERTIFICATE REQUEST", "BEGIN NEW CERTIFICATE REQUEST")
        .replace("END CERTIFICATE REQUEST", "END NEW CERTIFICATE REQUEST")
}

/// 接口未返回 expireTime 时的保守回退天数。
pub fn fallback_profile_valid_days(_verified: bool) -> i64 {
    14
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
    fn profile_days_fallback_is_conservative() {
        assert_eq!(fallback_profile_valid_days(true), 14);
        assert_eq!(fallback_profile_valid_days(false), 14);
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
        let config = OAuthConfig::new(
            "test-client",
            Some("https://example.com/callback".to_string()),
        )
        .unwrap();
        let client = AgcClient::new(config).unwrap();
        let url = client.authorize_url();
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id=test-client"));
        assert!(url.contains("redirect_uri=https%3A%2F%2Fexample.com%2Fcallback"));
    }

    #[test]
    fn authorize_url_with_state_appends_state() {
        let config = OAuthConfig::new(
            "test-client",
            Some("http://127.0.0.1:17840/callback".to_string()),
        )
        .unwrap();
        let client = AgcClient::new(config).unwrap();
        let url = client.authorize_url_with_state(Some("abc123"));
        assert!(url.contains("&state=abc123"));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A17840%2Fcallback"));
    }

    #[test]
    fn oauth_config_rejects_missing_client_id() {
        assert!(matches!(
            OAuthConfig::new("", None),
            Err(AppError::OauthConfigMissing)
        ));
        assert!(matches!(
            OAuthConfig::new("TODO_REPLACE_WITH_CLIENT_ID", None),
            Err(AppError::OauthConfigMissing)
        ));
    }

    #[test]
    fn oauth_config_rejects_non_http_redirect() {
        assert!(matches!(
            OAuthConfig::new("test-client", Some("example.com".to_string())),
            Err(AppError::OauthFailed(_))
        ));
    }

    #[test]
    fn csr_header_converted_for_agc() {
        let csr = "-----BEGIN CERTIFICATE REQUEST-----\nABC\n-----END CERTIFICATE REQUEST-----";
        let out = normalize_csr_pem(csr);
        assert!(out.contains("BEGIN NEW CERTIFICATE REQUEST"));
        assert!(out.contains("END NEW CERTIFICATE REQUEST"));
    }

    #[test]
    fn official_envelope_ret_code_is_checked() {
        let ok: Value = serde_json::from_str(r#"{"ret":{"code":0,"msg":"success"}}"#).unwrap();
        assert!(check_agc_envelope(&ok).is_ok());
        let bad: Value = serde_json::from_str(r#"{"ret":{"code":204144772,"msg":"dup"}}"#).unwrap();
        assert!(check_agc_envelope(&bad).is_err());
    }

    #[test]
    fn token_form_includes_secret_only_when_configured() {
        let plain = OAuthConfig::new("cid", None).unwrap();
        let client = AgcClient::new(plain).unwrap();
        let form = client.token_form(vec![("grant_type", "refresh_token".into())]);
        assert!(!form.contains("client_secret"));
        let with_secret =
            OAuthConfig::new_with_secret("cid", None, Some("shh".into())).unwrap();
        let client = AgcClient::new(with_secret).unwrap();
        let form = client.token_form(vec![("grant_type", "refresh_token".into())]);
        assert!(form.contains("client_secret=shh"));
    }
}
