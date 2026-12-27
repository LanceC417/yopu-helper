//! AGC Service Account 凭据解析与 PS256 JWT 生成（纯 Rust）。
//!
//! 凭据来自华为 AppGallery Connect「用户与访问 → 服务账号密钥」下载的 JSON：
//! key_id / private_key / sub_account / token_uri。JWT 直接作为
//! `Authorization: Bearer <JWT>` 调用官方 Connect API，无需再换取 access_token。

use base64::Engine;
use rsa::pkcs8::DecodePrivateKey;
use rsa::pss::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::PrivateKey as RsaPrivateKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use rsa::sha2::Sha256;

const DEFAULT_TOKEN_URI: &str = "https://oauth-login.cloud.huawei.com/oauth2/v3/token";

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceAccountCredential {
    pub key_id: String,
    pub private_key: String,
    pub sub_account: String,
    #[serde(default)]
    pub token_uri: Option<String>,
}

#[derive(Debug, Serialize)]
struct JwtHeader<'a> {
    alg: &'a str,
    kid: &'a str,
    typ: &'a str,
}

#[derive(Debug, Serialize)]
struct JwtClaims<'a> {
    aud: &'a str,
    iss: &'a str,
    iat: i64,
    exp: i64,
}

pub fn parse_credential(json: &str) -> Result<ServiceAccountCredential, String> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Err("Service Account 凭据内容为空".into());
    }
    let cred: ServiceAccountCredential = serde_json::from_str(trimmed).map_err(|e| {
        format!("Service Account 凭据解析失败（{e}）：请选择从 AGC 下载的私有密钥 JSON 文件")
    })?;
    let key_id = cred.key_id.trim().to_string();
    let sub_account = cred.sub_account.trim().to_string();
    if key_id.is_empty() {
        return Err("Service Account 凭据缺少 key_id".into());
    }
    if sub_account.is_empty() {
        return Err("Service Account 凭据缺少 sub_account".into());
    }
    if !cred.private_key.contains("BEGIN PRIVATE KEY") {
        return Err("Service Account 凭据缺少 PEM 格式的 private_key".into());
    }
    Ok(ServiceAccountCredential {
        key_id,
        private_key: cred.private_key,
        sub_account,
        token_uri: cred.token_uri.filter(|v| !v.trim().is_empty()),
    })
}

/// 生成 PS256 签名的 Service Account JWT。有效期为 iat 起 3600 秒。
pub fn build_service_account_jwt(json: &str, now: i64) -> Result<String, String> {
    let cred = parse_credential(json)?;
    let pem = cred.private_key.trim();
    let key = RsaPrivateKey::from_pkcs8_pem(pem)
        .map_err(|e| format!("Service Account 私钥解析失败：{e}"))?;
    if key.size() * 8 < 2048 {
        return Err("Service Account 私钥长度不足 2048 位".into());
    }
    let token_uri = cred
        .token_uri
        .as_deref()
        .unwrap_or(DEFAULT_TOKEN_URI)
        .trim();
    if !token_uri.starts_with("https://") {
        return Err("Service Account token_uri 必须是 HTTPS 地址".into());
    }
    let header = serde_json::to_vec(&JwtHeader {
        alg: "PS256",
        kid: &cred.key_id,
        typ: "JWT",
    })
    .map_err(|e| format!("JWT 头序列化失败：{e}"))?;
    let claims = serde_json::to_vec(&JwtClaims {
        aud: token_uri,
        iss: &cred.sub_account,
        iat: now,
        exp: now + 3600,
    })
    .map_err(|e| format!("JWT 载荷序列化失败：{e}"))?;
    let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let signing_input = format!("{}.{}", engine.encode(header), engine.encode(claims));
    let signing_key = SigningKey::<Sha256>::new(key);
    let signature = signing_key.try_sign(signing_input.as_bytes())
        .map_err(|_| "JWT 签名失败".to_string())?;
    let sig_b64 = engine.encode(signature.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 提取私有密钥 JSON 中与用户展示相关的非敏感摘要（不包含私钥）。
pub fn credential_summary(json: &str) -> Result<serde_json::Value, String> {
    let cred = parse_credential(json)?;
    let _ = json!({});
    Ok(json!({
        "keyId": cred.key_id,
        "subAccount": cred.sub_account,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_fields() {
        assert!(parse_credential("{}").is_err());
        assert!(parse_credential("not json").is_err());
    }
}

#[cfg(test)]
mod ps256_tests {
    use super::*;
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::pss::{Signature, VerifyingKey};
    use rsa::signature::Verifier;
    use rsa::PrivateKey as RsaPrivateKey;

    #[test]
    fn builds_verifiable_ps256_jwt() {
        let key = RsaPrivateKey::new(&mut getrandom::SysRng, 2048).unwrap();
        let pem = key.to_pkcs8_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        let credential = serde_json::json!({
            "key_id": "test-key",
            "sub_account": "100000001",
            "private_key": pem.as_str(),
            "token_uri": "https://oauth-login.cloud.huawei.com/oauth2/v3/token"
        });
        let jwt = build_service_account_jwt(&credential.to_string(), 1_700_000_000).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header: serde_json::Value =
            serde_json::from_slice(&engine.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "PS256");
        assert_eq!(header["kid"], "test-key");
        let claims: serde_json::Value =
            serde_json::from_slice(&engine.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "100000001");
        assert_eq!(claims["exp"].as_i64(), Some(1_700_003_600));
        let sig_bytes = engine.decode(parts[2]).unwrap();
        let signature = Signature::try_from(sig_bytes.as_slice()).unwrap();
        let verifying = VerifyingKey::<Sha256>::new(key.to_public_key());
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        verifying
            .verify(signing_input.as_bytes(), &signature)
            .unwrap();
    }
}
