//! 华为账号 OAuth + AGC（AppGallery Connect）官方 Connect API 接口层。
//!
//! 个人账号登录支持平台 OAuth 或单独配置的开发工具通道。
//! - Service Account（兼容）：导入 AGC 下载的服务账号私有密钥 JSON，本地生成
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
        if let Some(id) = client_id.strip_prefix("deveco.") {
            if id.is_empty() || id.len() > 64 || !id.bytes().all(|c| c.is_ascii_digit()) {
                return Err(AppError::OauthConfigMissing);
            }
            return Ok(Self {
                client_id,
                redirect_uri: DEFAULT_REDIRECT_URI.into(),
                client_secret: None,
            });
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
    /// 本地 OAuth 登录会话的不透明随机标识。普通续期保留，重新登录创建新值；
    /// 只随 token 一起存系统钥匙串，不写普通配置、日志或材料元数据明文。
    #[serde(default)]
    pub session_id: Option<String>,
}

/// 为一次新的 OAuth 授权创建本地会话标识（256 bit 随机数十六进制）。
pub fn new_oauth_session_id() -> String {
    use rand::distributions::Alphanumeric;
    use rand::Rng;
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(48)
        .map(char::from)
        .collect()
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
    /// 官方接口提供的实名状态；当前未获可靠来源时固定为 false（未知），提醒阈值按未确认处理。
    pub verified: bool,
}

/// 调用 Connect API 时使用的认证信息。
#[derive(Debug, Clone)]
pub enum ConnectAuth {
    ServiceAccount {
        jwt: String,
    },
    OAuth {
        access_token: String,
        team_id: Option<String>,
    },
}

pub fn build_http_client() -> AppResult<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(HTTP_TIMEOUT)
        .user_agent("yopu-helper/0.1.0")
        .build()
        .map_err(|e| AppError::Network(e.to_string()))
}

pub struct AgcClient {
    http: reqwest::Client,
    oauth: OAuthConfig,
}

// Native HTTP stays on the host. Never include token-bearing URLs, response
// bodies or request errors in user-visible messages.
async fn ide_execute(http: &reqwest::Client, mut input: Value) -> AppResult<Value> {
    let invalid = || AppError::Other("开发工具授权响应异常，请稍后重试。".into());
    for _ in 0..4 {
        let plan = yopu_hdc_bridge::deveco::step(&input).map_err(AppError::Other)?;
        if let Some(value) = plan["value"].as_str() {
            return serde_json::from_str(value).map_err(|_| invalid());
        }
        let url = plan["url"].as_str().ok_or_else(invalid)?;
        let mut request = match plan["body"].as_str() {
            Some(body) => http.post(url).body(body.to_string()),
            None => http.get(url),
        };
        for (key, value) in plan["headers"].as_object().ok_or_else(invalid)? {
            request = request.header(key, value.as_str().ok_or_else(invalid)?);
        }
        let response = request.send().await.map_err(|_| invalid())?;
        if response.status().as_u16() == 401 {
            return Err(AppError::NotLoggedIn);
        }
        if !response.status().is_success() {
            return Err(AppError::Other(format!(
                "华为开发工具请求失败（HTTP {}），请检查账号和接口授权。",
                response.status().as_u16()
            )));
        }
        input["next"] = plan["next"].clone();
        input["reply"] = Value::String(response.text().await.map_err(|_| invalid())?);
    }
    Err(invalid())
}

impl AgcClient {
    pub fn new(oauth: OAuthConfig) -> AppResult<Self> {
        let http = build_http_client()?;
        Ok(Self { http, oauth })
    }

    async fn ide_login(&self, path: &str, code: &str, ticket: &str) -> AppResult<OAuthToken> {
        let data = ide_execute(
            &self.http,
            json!({"client":self.oauth.client_id,
            "path":path,"code":code,"ticket":ticket}),
        )
        .await?;
        Ok(OAuthToken {
            access_token: data["access_token"]
                .as_str()
                .ok_or(AppError::NotLoggedIn)?
                .to_string(),
            refresh_token: Some(
                data["refresh_token"]
                    .as_str()
                    .ok_or(AppError::NotLoggedIn)?
                    .to_string(),
            ),
            expires_at: now_unix() + data["expires_in"].as_i64().ok_or(AppError::NotLoggedIn)?,
            session_id: Some(new_oauth_session_id()),
        })
    }

    pub fn authorize_url(&self) -> String {
        self.authorize_url_with_state(None)
    }

    pub fn authorize_url_with_state(&self, state: Option<&str>) -> String {
        if let Some(id) = self.oauth.client_id.strip_prefix("deveco.") {
            return format!("https://cn.devecostudio.huawei.com/console/DevEcoIDE/apply?port=17840&appid={id}&code={}",url_encode(state.unwrap_or_default()));
        }
        let mut url = format!(
            "{OAUTH_AUTHORIZE_URL}?response_type=code&client_id={}\
             &redirect_uri={}&scope=openid+profile+https%3A%2F%2Fwww.huawei.com%2Fauth%2Fagc%2Fpublish+https%3A%2F%2Fwww.huawei.com%2Fauth%2Fagc%2Fdevelop&access_type=offline",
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
            AppError::OauthFailed(format!(
                "token 响应解析失败（{e}）：{}",
                truncate(&body, 200)
            ))
        })?;
        Ok(OAuthToken {
            access_token: parsed.access_token,
            refresh_token: parsed.refresh_token,
            expires_at: now_unix() + parsed.expires_in.unwrap_or(3600),
            session_id: Some(new_oauth_session_id()),
        })
    }

    /// 用授权 code 换 access token（可按需附带 client_secret）。
    pub async fn exchange_code(&self, code: &str) -> AppResult<OAuthToken> {
        if self.oauth.client_id.starts_with("deveco.") {
            return self.ide_login("login", code, "").await;
        }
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
        if !yopu_hdc_bridge::deveco::session_matches(&self.oauth.client_id, refresh_token) {
            return Err(AppError::NotLoggedIn);
        }
        if self.oauth.client_id.starts_with("deveco.") {
            return self.ide_login("refresh", "", refresh_token).await;
        }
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
            AppError::OauthFailed(detail) => {
                AppError::OauthFailed(format!("登录续期失败，请重新登录（{detail}）"))
            }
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
    ide: Option<(String, String)>,
    auth: ConnectAuth,
}

impl ConnectClient {
    // 注意：AGC 应用 ID（appId）不在此集中保存，各请求方法按次接收并校验
    // （见 request_debug_profile 与 commands::require_app_id），避免“看似已配置
    // 实则未使用”的陈旧字段。
    pub fn new(http: reqwest::Client, auth: ConnectAuth) -> Self {
        Self {
            http,
            ide: None,
            base_url: AGC_BASE_URL.to_string(),
            auth,
        }
    }

    pub fn with_ide(mut self, client: String, ticket: String) -> Self {
        self.ide = Some((client, ticket));
        self
    }

    fn apply_auth(&self, req: reqwest::RequestBuilder, path: &str) -> reqwest::RequestBuilder {
        match &self.auth {
            ConnectAuth::ServiceAccount { jwt } => req.bearer_auth(jwt),
            ConnectAuth::OAuth {
                access_token,
                team_id,
            } => {
                let req = req.header("oauth2Token", access_token);
                if let Some(team) = team_id {
                    req.header(
                        if path.starts_with("/cds/") {
                            "userID"
                        } else {
                            "teamId"
                        },
                        team,
                    )
                } else {
                    req
                }
            }
        }
    }

    /// Resolve before any writes. Never pick the first team or app from an ambiguous response.
    pub async fn resolve_app(&mut self, bundle: &str) -> AppResult<String> {
        if bundle.is_empty()
            || bundle.len() > 128
            || !bundle
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
        {
            return Err(AppError::InvalidHap("安装包中的应用包名无效".into()));
        }
        if matches!(self.auth, ConnectAuth::OAuth { .. }) {
            let teams = self
                .send(
                    reqwest::Method::GET,
                    "/ups/user-permission-service/v1/user-team-list",
                    None,
                )
                .await?;
            let id = unique_id(&teams, "teams", "id", None)?;
            if let ConnectAuth::OAuth { team_id, .. } = &mut self.auth {
                if self.ide.is_some() {
                    let binding = format!("ide:{id}:{bundle}");
                    *team_id = Some(id);
                    return Ok(binding);
                }
                *team_id = Some(id);
            }
        }
        let path = format!(
            "/publish/v2/appid-list?packageName={}&packageTypes=7",
            url_encode(bundle)
        );
        let apps = self.send(reqwest::Method::GET, &path, None).await?;
        let app = unique_id(&apps, "appids", "value", Some(bundle))?;
        // AGC can return the display name in key. In that case verify the ID by reverse lookup.
        if apps["appids"][0]["key"].as_str() != Some(bundle) {
            let ConnectAuth::OAuth {
                team_id: Some(team),
                ..
            } = &self.auth
            else {
                return Err(AppError::NotLoggedIn);
            };
            let path = format!("/cds/app-distirbution/v1/all/app-brief-info/list?appId={app}");
            let details = self.send(reqwest::Method::GET, &path, None).await?;
            check_brief(&details, team, &app, bundle)?;
        }
        Ok(app)
    }

    async fn send(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> AppResult<Value> {
        if let Some((client, ticket)) = &self.ide {
            let ConnectAuth::OAuth {
                access_token,
                team_id,
            } = &self.auth
            else {
                return Err(AppError::NotLoggedIn);
            };
            return ide_execute(
                &self.http,
                json!({"client":client,"ticket":ticket,"path":path,
                "access":access_token,"team":team_id,"body":body.map(Value::to_string)}),
            )
            .await;
        }
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.apply_auth(self.http.request(method, &url), path);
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
            return Err(AppError::Other(
                "华为拒绝了请求，请检查开发者团队权限和有谱助手的接口授权。".into(),
            ));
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
        let resp = self
            .http
            .get(url.trim())
            .send()
            .await
            .map_err(|_| AppError::Other(format!("下载{label}失败，请检查网络。")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(AppError::Other(format!("下载{label}失败（HTTP {status}）")));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|_| AppError::Other(format!("下载{label}中断。")))?
            .to_vec();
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
    pub async fn ensure_device(&self, udid: &str, name: &str) -> AppResult<String> {
        if let Some(existing) = self.find_device_id(udid).await? {
            return Ok(existing);
        }
        self.register_device(udid, name).await?;
        self.find_device_id(udid)
            .await?
            .ok_or_else(|| AppError::Other("设备已注册但尚未查到，请稍后重试。".into()))
    }

    async fn find_device_id(&self, udid: &str) -> AppResult<Option<String>> {
        let target = udid.trim();
        let mut from = 0usize;
        for _ in 0..20 {
            let path = format!("/publish/v2/device/list?fromRecCount={from}&maxReqCount=100");
            let value = self.send(reqwest::Method::GET, &path, None).await?;
            let list = value
                .get("deviceList")
                .and_then(Value::as_array)
                .ok_or_else(|| AppError::Other("设备列表无效，未尝试注册。".into()))?;
            let count = list.len();
            for item in list {
                if item.get("udid").and_then(Value::as_str) == Some(target) {
                    if let Some(id) = item.get("id").and_then(value_to_id) {
                        return Ok(Some(id));
                    }
                }
            }
            if count < 100 {
                return Ok(None);
            }
            from += count;
        }
        Err(AppError::Other("设备列表过长，无法确认是否已注册。".into()))
    }

    /// 申请调试证书（certType=1）。返回证书内容与证书 ID。
    pub async fn request_debug_cert(&self, csr_pem: &str) -> AppResult<DebugCert> {
        let csr = normalize_csr_pem(csr_pem);
        let cert_name = format!("yopu-helper-debug-{}", now_unix());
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
            "provisionName": format!("yopu-helper-debug-{}", now_unix()),
            "provisionType": 1,
            "certId": cert_id.trim(),
            "appId": app_id,
            "deviceIdList": [device_id.trim()]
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
        // 到期时间只以实际下载的 Profile（强 CMS 解析）为准，不在这里猜测；
        // 解析/过期校验由 finish_online_candidate 在提交候选版本前完成。
        Ok(DebugProfile {
            profile_content,
            verified: false,
        })
    }
}

fn check_brief(data: &Value, team: &str, app: &str, bundle: &str) -> AppResult<()> {
    if let Some([info]) = data["appInfos"].as_array().map(Vec::as_slice) {
        if info["appID"] == app && info["teamId"] == team && info["packageName"] == bundle {
            return Ok(());
        }
    }
    Err(AppError::Other(
        "华为返回的应用与所选安装包不匹配，请检查账号与应用登记信息。".into(),
    ))
}

fn unique_id(data: &Value, list: &str, field: &str, bundle: Option<&str>) -> AppResult<String> {
    let entries = data.get(list).and_then(Value::as_array);
    let id = entries
        .filter(|rows| rows.len() == 1)
        .and_then(|rows| rows.first())
        .and_then(|row| row.get(field))
        .and_then(Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= if bundle.is_some() { 20 } else { 64 }
                && id.bytes().all(|b| b.is_ascii_digit())
        });
    id.map(String::from).ok_or_else(||AppError::Other(if let Some(name)=bundle {
        format!("当前账号无法唯一匹配应用 {name}。请确认此应用已在华为登记，并使用有管理权限的账号。")
    } else {
        "无法确定唯一的华为开发者团队，请检查账号授权或在高级设置使用指定团队的服务账号。".into()
    }))
}

fn check_agc_envelope(value: &Value) -> AppResult<()> {
    // 官方 Provisioning API 使用 {"ret":{"code":0,"msg":"..."}} 信封
    if let Some(ret) = value.get("ret") {
        if let Some(encoded) = ret.as_str() {
            let inner: Value = serde_json::from_str(encoded)
                .map_err(|_| AppError::Other("授权服务响应无效".into()))?;
            if !inner.is_object() {
                return Err(AppError::Other("授权服务响应无效".into()));
            }
            return check_agc_envelope(&json!({"ret":inner}));
        }
        let code = ret
            .get("code")
            .and_then(value_to_id)
            .ok_or_else(|| AppError::Other("华为授权服务返回的状态无效，请稍后再试。".into()))?;
        if code != "0" {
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

/// AGC 证书申请接口要求 CSR 使用 NEW CERTIFICATE REQUEST 头。
pub fn normalize_csr_pem(csr_pem: &str) -> String {
    csr_pem
        .trim()
        .replace("BEGIN CERTIFICATE REQUEST", "BEGIN NEW CERTIFICATE REQUEST")
        .replace("END CERTIFICATE REQUEST", "END NEW CERTIFICATE REQUEST")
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

pub(crate) fn truncate(s: &str, max: usize) -> String {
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

    #[tokio::test]
    async fn oauth_lookup_checks_team_and_reverse_mapping_before_writes() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            for (path, header, response) in [
                (
                    "/ups/user-permission-service/v1/user-team-list",
                    "",
                    json!({"teams":[{"id":"88"}]}),
                ),
                (
                    "/publish/v2/appid-list?packageName=com.linksc.cadenza&packageTypes=7",
                    "teamid: 88",
                    json!({"appids":[{"key":"Cadenza","value":"101"}]}),
                ),
                (
                    "/cds/app-distirbution/v1/all/app-brief-info/list?appId=101",
                    "userid: 88",
                    json!({"appInfos":[{"appID":"101","teamId":"88","packageName":"com.linksc.cadenza"}]}),
                ),
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    let mut byte = [0; 1];
                    stream.read_exact(&mut byte).unwrap();
                    buf.push(byte[0]);
                }
                let req = String::from_utf8(buf).unwrap();
                assert!(req.starts_with(&format!("GET {path} ")));
                let headers = req.to_lowercase();
                assert!(headers.contains("oauth2token: fake-session") && headers.contains(header));
                assert!(!headers.contains("authorization:") && !headers.contains("client_id:"));
                let body = response.to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
                .unwrap();
            }
        });
        let mut client = ConnectClient {
            ide: None,
            http: reqwest::Client::builder()
                .no_proxy()
                .timeout(std::time::Duration::from_secs(5))
                .build()
                .unwrap(),
            base_url,
            auth: ConnectAuth::OAuth {
                access_token: "fake-session".into(),
                team_id: None,
            },
        };
        assert_eq!(
            client.resolve_app("com.linksc.cadenza").await.unwrap(),
            "101"
        );
        peer.join().unwrap();
    }

    #[test]
    fn resolve_only_exact_authorized_application() {
        let bundle = "com.linksc.yvideo";
        let resolve = |v: &Value| unique_id(v, "appids", "value", Some(bundle));
        let pair = serde_json::json!({"key":"YPlayer","value":"12345678"});
        let info = serde_json::json!({"appInfos":[{"packageName":bundle,"appID":"12345678","teamId":"8"}]});
        assert!(check_brief(&info, "8", "12345678", bundle).is_ok());
        assert!(check_brief(&info, "8", "12345678", "com.linksc.cadenza").is_err());
        assert!(check_brief(&info, "9", "12345678", bundle).is_err());
        assert_eq!(
            resolve(&serde_json::json!({"appids":[pair]})).unwrap(),
            "12345678"
        );
        for bad in [
            serde_json::json!({"appids":[]}),
            serde_json::json!({"appids":[pair,pair]}),
            serde_json::json!({"appids":[{"key":"com.linksc.cadenza","value":null}]}),
            serde_json::json!({"appids":[{"key":bundle,"value":" "}]}),
        ] {
            assert!(resolve(&bad).is_err());
        }
        assert!(unique_id(
            &serde_json::json!({"teams":[{"id":"1"},{"id":"2"}]}),
            "teams",
            "id",
            None
        )
        .is_err());
    }

    #[test]
    fn url_encode_works() {
        assert_eq!(
            url_encode("https://example.com/a b"),
            "https%3A%2F%2Fexample.com%2Fa%20b"
        );
    }

    #[test]
    fn developer_tool_session_uses_only_the_configured_identity_and_loopback() {
        assert!(OAuthConfig::new("deveco.", None).is_err());
        assert!(OAuthConfig::new("deveco.x123", None).is_err());
        assert!(OAuthConfig::new("deveco.invalid", None).is_err());
        let config = OAuthConfig::new("deveco.99999999", None).unwrap();
        assert_eq!(config.redirect_uri, DEFAULT_REDIRECT_URI);
        let client = AgcClient::new(config).unwrap();
        let url = client.authorize_url_with_state(Some("fresh-state"));
        let url = url::Url::parse(&url).unwrap();
        assert_eq!(url.host_str(), Some("cn.devecostudio.huawei.com"));
        assert_eq!(url.path(), "/console/DevEcoIDE/apply");
        let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
        assert_eq!(query["code"], "fresh-state");
        assert_eq!(query["appid"], "99999999");
        assert_eq!(query["port"], "17840");
        assert_eq!(query.len(), 3);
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
        assert!(url.contains("agc%2Fpublish") && url.contains("agc%2Fdevelop"));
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
        assert!(check_agc_envelope(&json!({"ret":ok["ret"].to_string()})).is_ok());
        assert!(check_agc_envelope(&json!({"ret":bad["ret"].to_string()})).is_err());
        assert!(check_agc_envelope(&json!({"ret":"{}"})).is_err());
        assert!(check_agc_envelope(&json!({"ret":"bad-json"})).is_err());
    }

    #[test]
    fn token_form_includes_secret_only_when_configured() {
        let plain = OAuthConfig::new("cid", None).unwrap();
        let client = AgcClient::new(plain).unwrap();
        let form = client.token_form(vec![("grant_type", "refresh_token".into())]);
        assert!(!form.contains("client_secret"));
        let with_secret = OAuthConfig::new_with_secret("cid", None, Some("shh".into())).unwrap();
        let client = AgcClient::new(with_secret).unwrap();
        let form = client.token_form(vec![("grant_type", "refresh_token".into())]);
        assert!(form.contains("client_secret=shh"));
    }
}
