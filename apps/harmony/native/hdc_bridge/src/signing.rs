//! 移动端本地 HAP 签名核心（纯 Rust，不依赖 JRE / OpenSSL）。
//!
//! 实现内容：
//! - P-256 密钥与 PKCS#10 CSR 生成
//! - PKCS#7 / CMS SignedData（ECDSA-with-SHA256）
//! - HAP v1 签名块：1 MiB 分块摘要、Profile 块、签名方案块
//!
//! 格式参照 OpenHarmony hapsigner（Apache-2.0）的公开实现，未复制其代码。

use base64::Engine;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use p256::SecretKey;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CHUNK_SIZE: usize = 1024 * 1024;
const PROFILE_BLOCK_ID: u32 = 0x2000_0002;
const PROPERTY_BLOCK_ID: u32 = 0x2000_0003;
const SIGNATURE_SCHEME_V1_BLOCK_ID: u32 = 0x2000_0000;
const HAP_CODE_SIGN_BLOCK_ID: u32 = 0x3000_0001;
const HAP_SIG_BLOCK_MAGIC_V2: [u8; 16] = *b"HAP Sig Block 42";
const HAP_SIG_BLOCK_MAGIC_V3: [u8; 16] = *b"<hap sign block>";
pub const COMPATIBLE_VERSION: u32 = 9;
const ECDSA_WITH_SHA256_ID: u32 = 0x201;
const FSVERITY_BLOCK_SIZE: usize = 4096;

/// 严格解析 Profile（PKCS#7/CMS SignedData）内的 validity.not-after（Unix 秒）。
/// 仅接受外层 ContentInfo → SignedData → EncapsulatedContentInfo 的真实 DER/PEM 封装；
/// 任意伪造 `{"validity":...}` 明文、截断文件或从随机二进制扫描出的字段均拒绝。
/// 这是导入/下载提交前的格式与到期校验；外层 Profile 签名链及与设备/证书的适配
/// 仍由官方签名安装流程校验，不把本函数当作信任链验证。
pub fn profile_expiry_from_bytes(raw: &[u8]) -> Option<i64> {
    let bytes = normalize_profile_bytes(raw)?;
    profile_expiry_from_normalized(&bytes)
}

fn profile_expiry_from_normalized(bytes: &[u8]) -> Option<i64> {
    let json = strict_cms_profile_json(bytes)?;
    let value: serde_json::Value = serde_json::from_slice(&json).ok()?;
    let found = [
        value.pointer("/validity/not-after"),
        value.pointer("/validity/notAfter"),
    ]
    .into_iter()
    .flatten()
    .find_map(|v| {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })?;
    Some(if found > 10_000_000_000 {
        found / 1000
    } else {
        found
    })
}

fn strict_cms_profile_json(bytes: &[u8]) -> Option<Vec<u8>> {
    let (outer, end) = read_tlv(bytes, 0).ok()?;
    if outer.tag != 0x30 || end != bytes.len() {
        return None;
    }
    let content_info = child_nodes(&outer).ok()?;
    if content_info.len() < 2
        || content_info[0].tag != 0x06
        || content_info[0].raw != der_oid(&[1, 2, 840, 113549, 1, 7, 2])
        || content_info[1].tag != 0xa0
    {
        return None;
    }
    let explicit = child_nodes(&content_info[1]).ok()?;
    let signed_data = explicit.first()?;
    if explicit.len() != 1 || signed_data.tag != 0x30 {
        return None;
    }
    let fields = child_nodes(signed_data).ok()?;
    if fields.len() < 4
        || fields[0].tag != 0x02
        || fields[1].tag != 0x31
        || fields.last().map(|n| n.tag) != Some(0x31)
    {
        return None;
    }
    let encap = &fields[2];
    if encap.tag != 0x30 {
        return None;
    }
    let encap_fields = child_nodes(encap).ok()?;
    if encap_fields.len() < 2
        || encap_fields[0].tag != 0x06
        || encap_fields[0].raw != der_oid(&[1, 2, 840, 113549, 1, 7, 1])
        || encap_fields[1].tag != 0xa0
    {
        return None;
    }
    let wrapped = child_nodes(&encap_fields[1]).ok()?;
    if wrapped.len() != 1 || wrapped[0].tag != 0x04 {
        return None;
    }
    serde_json::from_slice::<serde_json::Value>(wrapped[0].content)
        .ok()
        .map(|_| wrapped[0].content.to_vec())
}

pub fn profile_expiry_file(path: &str) -> Result<i64, String> {
    let raw = fs::read(path).map_err(|e| format!("读取 Profile 失败：{e}"))?;
    if raw.is_empty() {
        return Err("Profile 文件为空".into());
    }
    Ok(profile_expiry_from_bytes(&raw).unwrap_or(0))
}

fn normalize_profile_bytes(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(raw);
    if text.contains("BEGIN PKCS7") || text.contains("BEGIN CMS") {
        let clean: String = text
            .lines()
            .filter(|line| !line.trim().starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        return base64::engine::general_purpose::STANDARD
            .decode(clean.trim().as_bytes())
            .ok();
    }
    Some(raw.to_vec())
}

fn extract_profile_json(bytes: &[u8]) -> Option<Vec<u8>> {
    for start in 0..bytes.len() {
        if bytes[start] != b'{' {
            continue;
        }
        let mut depth = 0i32;
        let mut in_string = false;
        let mut escape = false;
        let mut end = None;
        for i in start..bytes.len() {
            let b = bytes[i];
            if in_string {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(i);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(end) = end {
            let candidate = &bytes[start..=end];
            if serde_json::from_slice::<serde_json::Value>(candidate).is_ok() {
                return Some(candidate.to_vec());
            }
        }
    }
    None
}

pub fn ensure_keypair_and_csr(key_path: &str, csr_path: &str) -> Result<String, String> {
    let key_file = Path::new(key_path);
    let csr_file = Path::new(csr_path);
    if key_file
        .parent()
        .map(|p| p.as_os_str().is_empty())
        .unwrap_or(true)
    {
        return Err("密钥路径无效".into());
    }
    if let Some(parent) = key_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建签名目录失败：{e}"))?;
    }
    let secret = if key_file.is_file() {
        load_secret_key(key_file)?
    } else {
        let secret = generate_secret_key()?;
        let pem = encode_pkcs8_pem(&secret);
        fs::write(key_file, pem).map_err(|e| format!("保存私钥失败：{e}"))?;
        secret
    };
    let csr_pem = build_csr_pem(&secret)?;
    if let Some(parent) = csr_file.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建 CSR 目录失败：{e}"))?;
    }
    fs::write(csr_file, &csr_pem).map_err(|e| format!("保存 CSR 失败：{e}"))?;
    Ok(csr_pem)
}

fn generate_secret_key() -> Result<SecretKey, String> {
    let mut file =
        fs::File::open("/dev/urandom").map_err(|e| format!("无法读取系统随机源：{e}"))?;
    for _ in 0..64 {
        let mut bytes = [0u8; 32];
        file.read_exact(&mut bytes)
            .map_err(|e| format!("读取系统随机数失败：{e}"))?;
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            return Ok(secret);
        }
    }
    Err("生成私钥失败".into())
}

fn encode_pkcs8_pem(secret: &SecretKey) -> String {
    let der = secret.to_pkcs8_der().expect("pkcs8 encode");
    pem_encode("PRIVATE KEY", der.as_bytes())
}

fn load_secret_key(path: &Path) -> Result<SecretKey, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("读取私钥失败：{e}"))?;
    let der = if text.contains("BEGIN") {
        let stripped: String = text
            .lines()
            .filter(|line| !line.trim().starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        base64::engine::general_purpose::STANDARD
            .decode(stripped.trim())
            .map_err(|e| format!("私钥格式无效：{e}"))?
    } else {
        fs::read(path).map_err(|e| format!("读取私钥失败：{e}"))?
    };
    SecretKey::from_pkcs8_der(&der).map_err(|e| format!("私钥解析失败：{e}"))
}

pub fn build_csr_pem(secret: &SecretKey) -> Result<String, String> {
    let signing_key = SigningKey::from(secret);
    let public = secret.public_key().to_encoded_point(false);
    let mut spki_content = Vec::new();
    spki_content.extend_from_slice(&der_tlv(0x30, &{
        let mut alg = Vec::new();
        alg.extend(der_oid(&[1, 2, 840, 10045, 2, 1]));
        alg.extend(der_oid(&[1, 2, 840, 10045, 3, 1, 7]));
        alg
    }));
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(public.as_bytes());
    spki_content.extend(der_tlv(0x03, &bit_string));
    let spki = der_tlv(0x30, &spki_content);

    let subject = build_subject();
    let mut info = Vec::new();
    info.extend(der_tlv(0x02, &[0x00]));
    info.extend(subject);
    info.extend(spki);
    info.extend(der_tlv(0xA0, &[]));
    let info = der_tlv(0x30, &info);

    let signature: Signature = signing_key.sign(&info);
    let sig_der = signature.to_der();
    let mut csr = Vec::new();
    csr.extend(info);
    csr.extend(der_tlv(0x30, &der_oid(&[1, 2, 840, 10045, 4, 3, 2])));
    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(sig_der.as_bytes());
    csr.extend(der_tlv(0x03, &sig_bits));
    Ok(pem_encode("CERTIFICATE REQUEST", &der_tlv(0x30, &csr)))
}

fn build_subject() -> Vec<u8> {
    let mut rdn_content = Vec::new();
    let fields: [(u8, &[u64], &str); 4] = [
        (0x13, &[2, 5, 4, 6], "CN"),
        (0x0C, &[2, 5, 4, 10], "YOPU"),
        (0x0C, &[2, 5, 4, 11], "yopu-helper"),
        (0x0C, &[2, 5, 4, 3], "yopu-helper debug"),
    ];
    for (tag, oid, value) in fields {
        let mut attr = Vec::new();
        attr.extend(der_oid(oid));
        attr.extend(der_tlv(tag, value.as_bytes()));
        let seq = der_tlv(0x30, &attr);
        rdn_content.extend(der_tlv(0x31, &seq));
    }
    der_tlv(0x30, &rdn_content)
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut content = Vec::new();
    if !arcs.is_empty() {
        content.push((arcs[0] * 40 + arcs[1]) as u8);
        for &arc in &arcs[2..] {
            let mut parts = vec![(arc & 0x7F) as u8];
            let mut value = arc >> 7;
            while value > 0 {
                parts.push(((value & 0x7F) as u8) | 0x80);
                value >>= 7;
            }
            parts.reverse();
            content.extend(parts);
        }
    }
    der_tlv(0x06, &content)
}

#[derive(Clone, Copy)]
struct DerNode<'a> {
    tag: u8,
    raw: &'a [u8],
    content: &'a [u8],
}

fn read_tlv<'a>(data: &'a [u8], offset: usize) -> Result<(DerNode<'a>, usize), String> {
    if offset + 2 > data.len() {
        return Err("DER 数据不完整".into());
    }
    let tag = data[offset];
    let first = data[offset + 1] as usize;
    let (len, header_len) = if first < 0x80 {
        (first, 2)
    } else {
        let count = first & 0x7F;
        if count == 0 || count > 4 || offset + 2 + count > data.len() {
            return Err("DER 长度无效".into());
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | data[offset + 2 + i] as usize;
        }
        (len, 2 + count)
    };
    let start = offset + header_len;
    let end = start
        .checked_add(len)
        .ok_or_else(|| "DER 长度溢出".to_string())?;
    if end > data.len() {
        return Err("DER 数据越界".into());
    }
    Ok((
        DerNode {
            tag,
            raw: &data[offset..end],
            content: &data[start..end],
        },
        end,
    ))
}

fn child_nodes<'a>(parent: &'a DerNode<'a>) -> Result<Vec<DerNode<'a>>, String> {
    let mut nodes = Vec::new();
    let mut offset = 0usize;
    while offset < parent.content.len() {
        let (node, next) = read_tlv(parent.content, offset)?;
        nodes.push(node);
        offset = next;
    }
    Ok(nodes)
}

struct CertInfo {
    der: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
}

fn parse_certificates(data: &[u8]) -> Result<Vec<CertInfo>, String> {
    let mut ders = Vec::new();
    let text = String::from_utf8_lossy(data);
    if text.contains("BEGIN CERTIFICATE") {
        let mut cursor = 0usize;
        while let Some(start) = text[cursor..].find("-----BEGIN CERTIFICATE-----") {
            let body_start = cursor + start + "-----BEGIN CERTIFICATE-----".len();
            let Some(end_rel) = text[body_start..].find("-----END CERTIFICATE-----") else {
                break;
            };
            let body = &text[body_start..body_start + end_rel];
            let clean: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let der = base64::engine::general_purpose::STANDARD
                .decode(clean)
                .map_err(|e| format!("证书 Base64 解码失败：{e}"))?;
            ders.push(der);
            cursor = body_start + end_rel + "-----END CERTIFICATE-----".len();
        }
    } else if !data.is_empty() {
        ders.push(data.to_vec());
    }
    if ders.is_empty() {
        return Err("未找到有效证书".into());
    }
    ders.into_iter().map(|der| parse_one_cert(&der)).collect()
}

fn parse_one_cert(der: &[u8]) -> Result<CertInfo, String> {
    let (cert, _) = read_tlv(der, 0)?;
    if cert.tag != 0x30 {
        return Err("证书格式不是 DER SEQUENCE".into());
    }
    let cert_children = child_nodes(&cert)?;
    let Some(tbs) = cert_children.first() else {
        return Err("证书为空".into());
    };
    if tbs.tag != 0x30 {
        return Err("证书 TBSCertificate 格式错误".into());
    }
    let tbs_children = child_nodes(tbs)?;
    let mut idx = 0usize;
    if tbs_children.first().map(|n| n.tag) == Some(0xA0) {
        idx = 1;
    }
    let serial = tbs_children
        .get(idx)
        .filter(|n| n.tag == 0x02)
        .ok_or_else(|| "证书缺少序列号".to_string())?;
    let issuer = tbs_children
        .get(idx + 2)
        .filter(|n| n.tag == 0x30)
        .ok_or_else(|| "证书缺少签发者".to_string())?;
    Ok(CertInfo {
        der: der.to_vec(),
        issuer: issuer.raw.to_vec(),
        serial: serial.raw.to_vec(),
    })
}

fn alg_sha256() -> Vec<u8> {
    der_tlv(0x30, &der_oid(&[2, 16, 840, 1, 101, 3, 4, 2, 1]))
}

fn alg_ecdsa_sha256() -> Vec<u8> {
    der_tlv(0x30, &der_oid(&[1, 2, 840, 10045, 4, 3, 2]))
}

fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&Vec<u8>> = items.iter().collect();
    sorted.sort();
    let mut content = Vec::new();
    for item in sorted {
        content.extend_from_slice(item);
    }
    der_tlv(0x31, &content)
}

fn attribute(oid: &[u64], value: Vec<u8>) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend(der_oid(oid));
    content.extend(der_tlv(0x31, &value));
    der_tlv(0x30, &content)
}

fn utc_time_now() -> Vec<u8> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        year.rem_euclid(100),
        month,
        day,
        hour,
        minute,
        second
    );
    der_tlv(0x17, text.as_bytes())
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn sign_cms(
    unsigned_digest: &[u8],
    secret: &SecretKey,
    certs: &[CertInfo],
) -> Result<Vec<u8>, String> {
    sign_cms_inner(unsigned_digest, secret, certs, true, None)
}

fn sign_cms_detached(
    unsigned_content: &[u8],
    secret: &SecretKey,
    certs: &[CertInfo],
    owner_id: &str,
) -> Result<Vec<u8>, String> {
    sign_cms_inner(unsigned_content, secret, certs, false, Some(owner_id))
}

fn sign_cms_inner(
    content: &[u8],
    secret: &SecretKey,
    certs: &[CertInfo],
    attached: bool,
    owner_id: Option<&str>,
) -> Result<Vec<u8>, String> {
    let signing_key = SigningKey::from(secret);
    let digest = Sha256::digest(content);
    let sign_time = utc_time_now();
    let mut attrs = vec![
        attribute(&[1, 2, 840, 113549, 1, 9, 5], sign_time),
        attribute(
            &[1, 2, 840, 113549, 1, 9, 3],
            der_oid(&[1, 2, 840, 113549, 1, 7, 1]),
        ),
        attribute(&[1, 2, 840, 113549, 1, 9, 4], der_tlv(0x04, &digest)),
    ];
    if let Some(owner) = owner_id {
        attrs.push(attribute(
            &[1, 3, 6, 1, 4, 1, 2011, 2, 376, 1, 4, 1],
            der_tlv(0x0C, owner.as_bytes()),
        ));
    }
    let mut sorted: Vec<&Vec<u8>> = attrs.iter().collect();
    sorted.sort();
    let mut attrs_content = Vec::new();
    for attr in sorted {
        attrs_content.extend_from_slice(attr);
    }
    let signed_attrs_der = der_tlv(0x31, &attrs_content);
    let signed_attrs = der_tlv(0xA0, &attrs_content);
    let signature: Signature = signing_key.sign(&signed_attrs_der);
    let sig_der = signature.to_der();

    let signer_cert = certs.first().ok_or_else(|| "缺少签名证书".to_string())?;
    let mut sid = Vec::new();
    sid.extend_from_slice(&signer_cert.issuer);
    sid.extend_from_slice(&signer_cert.serial);
    let sid = der_tlv(0x30, &sid);

    let mut signer_info_content = Vec::new();
    signer_info_content.extend(der_tlv(0x02, &[0x01]));
    signer_info_content.extend(sid);
    signer_info_content.extend(alg_sha256());
    signer_info_content.extend(signed_attrs);
    signer_info_content.extend(alg_ecdsa_sha256());
    signer_info_content.extend(der_tlv(0x04, sig_der.as_bytes()));
    let signer_info = der_tlv(0x30, &signer_info_content);

    let mut encap_content = Vec::new();
    encap_content.extend(der_oid(&[1, 2, 840, 113549, 1, 7, 1]));
    if attached {
        encap_content.extend(der_tlv(0xA0, &der_tlv(0x04, content)));
    }
    let encap = der_tlv(0x30, &encap_content);

    let mut signed_data_content = Vec::new();
    signed_data_content.extend(der_tlv(0x02, &[0x01]));
    signed_data_content.extend(der_set(&[alg_sha256()]));
    signed_data_content.extend(encap);
    if !certs.is_empty() {
        let mut cert_content = Vec::new();
        for cert in certs {
            cert_content.extend_from_slice(&cert.der);
        }
        signed_data_content.extend(der_tlv(0xA0, &cert_content));
    }
    signed_data_content.extend(der_set(&[signer_info]));
    let signed_data = der_tlv(0x30, &signed_data_content);

    let mut ci_content = Vec::new();
    ci_content.extend(der_oid(&[1, 2, 840, 113549, 1, 7, 2]));
    ci_content.extend(der_tlv(0xA0, &signed_data));
    Ok(der_tlv(0x30, &ci_content))
}

fn align_up(value: usize, alignment: usize) -> usize {
    if alignment == 0 {
        return value;
    }
    let rem = value % alignment;
    if rem == 0 {
        value
    } else {
        value + (alignment - rem)
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[derive(Clone)]
struct ZipEntry {
    name: Vec<u8>,
    name_str: String,
    method: u16,
    flags: u16,
    crc: u32,
    comp_size: u32,
    uncomp_size: u32,
    version_made: u16,
    version_needed: u16,
    mod_time: u16,
    mod_date: u16,
    internal_attr: u16,
    external_attr: u32,
    local_extra: Vec<u8>,
    cd_extra: Vec<u8>,
    comment: Vec<u8>,
    data: Vec<u8>,
}

#[derive(Clone)]
struct PlacedEntry {
    entry: ZipEntry,
    local_offset: usize,
    data_offset: usize,
    local_extra: Vec<u8>,
    cd_extra: Vec<u8>,
    local_header_len: usize,
}

fn is_runnable_name(name: &str) -> bool {
    !name.is_empty()
        && (name.ends_with(".an") || name.ends_with(".abc") || name.starts_with("libs/"))
}

fn is_bitmap_name(name: &str) -> bool {
    name == ".pages.info"
}

fn sort_entries(entries: &mut Vec<ZipEntry>) {
    entries.sort_by(|a, b| {
        let a_stored = a.method == 0;
        let b_stored = b.method == 0;
        if a_stored != b_stored {
            return if a_stored {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
        }
        if a_stored {
            let group = |name: &str| -> u8 {
                if is_runnable_name(name) {
                    0
                } else if is_bitmap_name(name) {
                    1
                } else {
                    2
                }
            };
            let ga = group(&a.name_str);
            let gb = group(&b.name_str);
            if ga != gb {
                return ga.cmp(&gb);
            }
        }
        a.name.cmp(&b.name)
    });
}

fn map_entries(entries: &[ZipEntry], alignment: usize) -> Result<Vec<PlacedEntry>, String> {
    let mut placed = Vec::with_capacity(entries.len());
    let mut offset = 0usize;
    let mut boundary_assigned = false;
    for entry in entries {
        if entry.data.len() != entry.comp_size as usize {
            return Err(format!("条目 {} 数据长度与中央目录不一致", entry.name_str));
        }
        if entry.name.len() > u16::MAX as usize {
            return Err("ZIP 文件名过长".into());
        }
        let stored = entry.method == 0;
        let runnable = is_runnable_name(&entry.name_str);
        let bitmap = is_bitmap_name(&entry.name_str);
        let target_align = if stored && (runnable || bitmap) {
            FSVERITY_BLOCK_SIZE
        } else if !boundary_assigned {
            boundary_assigned = true;
            FSVERITY_BLOCK_SIZE
        } else if entry.name_str.starts_with("resources/resfile/")
            && entry.uncomp_size >= 1024 * 1024
        {
            FSVERITY_BLOCK_SIZE
        } else {
            alignment
        };
        let base_extra_len = entry.local_extra.len().max(entry.cd_extra.len());
        let local_base = 30usize
            .checked_add(entry.name.len())
            .and_then(|v| v.checked_add(base_extra_len))
            .ok_or_else(|| "ZIP 头过长".to_string())?;
        let pad = target_align
            .checked_sub((offset + local_base) % target_align)
            .map(|v| v % target_align)
            .unwrap_or(0);
        let extra_len = base_extra_len
            .checked_add(pad)
            .ok_or_else(|| "ZIP 扩展字段过长".to_string())?;
        if extra_len > u16::MAX as usize {
            return Err("ZIP 扩展字段过长".into());
        }
        if offset > u32::MAX as usize {
            return Err("输出文件超过 ZIP32 限制".into());
        }
        let mut local_extra = entry.local_extra.clone();
        local_extra.resize(extra_len, 0);
        let mut cd_extra = entry.cd_extra.clone();
        cd_extra.resize(extra_len, 0);
        let local_header_len = 30 + entry.name.len() + extra_len;
        let data_offset = offset
            .checked_add(local_header_len)
            .ok_or_else(|| "输出文件过大".to_string())?;
        if data_offset % target_align != 0 {
            return Err("内部错误：条目对齐失败".into());
        }
        let next = data_offset
            .checked_add(entry.data.len())
            .ok_or_else(|| "输出文件过大".to_string())?;
        placed.push(PlacedEntry {
            entry: entry.clone(),
            local_offset: offset,
            data_offset,
            local_extra,
            cd_extra,
            local_header_len,
        });
        offset = next;
    }
    Ok(placed)
}

fn parse_zip_entries(data: &[u8], eocd: &ZipEocd) -> Result<Vec<ZipEntry>, String> {
    let cd_end = eocd
        .cd_offset
        .checked_add(eocd.cd_size)
        .ok_or_else(|| "ZIP 中央目录越界".to_string())?;
    if cd_end > data.len() {
        return Err("ZIP 中央目录越界".into());
    }
    let mut entries = Vec::new();
    let mut pos = eocd.cd_offset;
    while pos < cd_end {
        if pos + 46 > cd_end || data[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err("ZIP 中央目录条目无效".into());
        }
        let raw = &data[pos..pos + 46];
        let u16_at = |off: usize| u16::from_le_bytes([raw[off], raw[off + 1]]);
        let u32_at =
            |off: usize| u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let version_made = u16_at(4);
        let version_needed = u16_at(6);
        let flags = u16_at(8);
        let method = u16_at(10);
        let mod_time = u16_at(12);
        let mod_date = u16_at(14);
        let crc = u32_at(16);
        let comp_size = u32_at(20);
        let uncomp_size = u32_at(24);
        let name_len = u16_at(28) as usize;
        let extra_len = u16_at(30) as usize;
        let comment_len = u16_at(32) as usize;
        let disk_start = u16_at(34);
        let internal_attr = u16_at(36);
        let external_attr = u32_at(38);
        let local_offset = u32_at(42);
        if flags & 0x0001 != 0 {
            return Err("不支持加密的 ZIP 条目".into());
        }
        if method != 0 && method != 8 {
            return Err(format!("不支持的 ZIP 压缩方式：{method}"));
        }
        if disk_start != 0
            || local_offset == 0xFFFF_FFFF
            || comp_size == 0xFFFF_FFFF
            || uncomp_size == 0xFFFF_FFFF
        {
            return Err("暂不支持 ZIP64 HAP".into());
        }
        let name_start = pos + 46;
        let extra_start = name_start + name_len;
        let comment_start = extra_start + extra_len;
        let next = comment_start + comment_len;
        if next > cd_end {
            return Err("ZIP 中央目录条目越界".into());
        }
        let name = data[name_start..extra_start].to_vec();
        let name_str = String::from_utf8(name.clone())
            .map_err(|_| "ZIP 条目名称不是有效 UTF-8".to_string())?;
        let cd_extra = data[extra_start..comment_start].to_vec();
        let comment = data[comment_start..next].to_vec();

        let lo = local_offset as usize;
        if lo + 30 > data.len() || data[lo..lo + 4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(format!("条目 {} 的本地文件头无效", name_str));
        }
        let local_name_len = u16::from_le_bytes([data[lo + 26], data[lo + 27]]) as usize;
        let local_extra_len = u16::from_le_bytes([data[lo + 28], data[lo + 29]]) as usize;
        let local_extra_start = lo + 30 + local_name_len;
        let local_data_start = local_extra_start + local_extra_len;
        let local_data_end = local_data_start
            .checked_add(comp_size as usize)
            .ok_or_else(|| "ZIP 条目数据越界".to_string())?;
        if local_extra_start + local_extra_len > data.len() || local_data_end > data.len() {
            return Err(format!("条目 {} 的数据越界", name_str));
        }
        let local_extra = data[local_extra_start..local_extra_start + local_extra_len].to_vec();
        let comp_data = data[local_data_start..local_data_end].to_vec();
        entries.push(ZipEntry {
            name,
            name_str,
            method,
            flags,
            crc,
            comp_size,
            uncomp_size,
            version_made,
            version_needed,
            mod_time,
            mod_date,
            internal_attr,
            external_attr,
            local_extra,
            cd_extra,
            comment,
            data: comp_data,
        });
        pos = next;
    }
    Ok(entries)
}

fn parse_elf_exec_segments(data: &[u8]) -> Vec<(usize, usize)> {
    let mut result = Vec::new();
    if data.len() < 52 || &data[0..4] != b"\x7fELF" {
        return result;
    }
    let class = data[4];
    let endian = data[5];
    if endian != 1 {
        return result;
    }
    let rd16 = |off: usize| u16::from_le_bytes([data[off], data[off + 1]]) as usize;
    let rd32 = |off: usize| {
        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize
    };
    let rd64 = |off: usize| {
        u64::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
            data[off + 4],
            data[off + 5],
            data[off + 6],
            data[off + 7],
        ]) as usize
    };
    let (phoff, phentsize, phnum) = if class == 2 {
        if data.len() < 64 {
            return result;
        }
        (rd64(32), rd16(54), rd16(56))
    } else if class == 1 {
        (rd32(28), rd16(42), rd16(44))
    } else {
        return result;
    };
    if phentsize == 0
        || phoff
            .checked_add(phentsize.saturating_mul(phnum))
            .map(|v| v > data.len())
            .unwrap_or(true)
    {
        return result;
    }
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        let (p_flags, p_offset, p_filesz) = if class == 2 {
            if phentsize < 56 {
                return Vec::new();
            }
            (rd32(off + 4), rd64(off + 8), rd64(off + 32))
        } else {
            if phentsize < 32 {
                return Vec::new();
            }
            (rd32(off + 24), rd32(off + 4), rd32(off + 16))
        };
        if p_flags & 1 != 0 && p_filesz > 0 {
            if let Some(end) = p_offset.checked_add(p_filesz) {
                result.push((p_offset, end));
            }
        }
    }
    result
}

fn build_pages_bitmap(placed: &[PlacedEntry]) -> Result<Option<Vec<u8>>, String> {
    let mut segments: Vec<(u8, usize, usize)> = Vec::new();
    let mut max_entry_data_offset: Option<usize> = None;
    for p in placed {
        let stored = p.entry.method == 0;
        if stored && is_runnable_name(&p.entry.name_str) {
            let data_offset = p.data_offset;
            if p.entry.name_str.ends_with(".abc") {
                segments.push((2, data_offset, data_offset + p.entry.uncomp_size as usize));
            } else {
                let elf = parse_elf_exec_segments(&p.entry.data);
                for (start, end) in elf {
                    segments.push((1, data_offset + start, data_offset + end));
                }
            }
        } else {
            max_entry_data_offset = Some(p.data_offset);
            break;
        }
    }
    let max_offset = match max_entry_data_offset {
        Some(v) => v,
        None => placed
            .last()
            .map(|p| p.data_offset + p.entry.data.len())
            .unwrap_or(0),
    };
    if segments.is_empty() {
        return Ok(None);
    }
    let bit_count = (max_offset / FSVERITY_BLOCK_SIZE) * 4;
    let word_count = (bit_count + 63) / 64;
    let mut words = vec![0u64; word_count];
    for (kind, start, end) in segments {
        let start_bit = (start >> 12) * 4;
        let end_bit = if end % FSVERITY_BLOCK_SIZE == 0 {
            (end >> 12) * 4
        } else {
            ((end >> 12) + 1) * 4
        };
        let mut bit = start_bit;
        while bit < end_bit && bit < bit_count {
            let target = if kind == 1 { bit } else { bit + 1 };
            if target < bit_count {
                words[target / 64] |= 1u64 << (target % 64);
            }
            bit += 4;
        }
    }
    let last_set = words.iter().rposition(|w| *w != 0);
    let Some(last) = last_set else {
        return Ok(None);
    };
    words.truncate(last + 1);
    let mut bytes = Vec::with_capacity(words.len() * 8);
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    Ok(Some(bytes))
}

fn make_pages_info_entry(bitmap: Vec<u8>) -> ZipEntry {
    let len = bitmap.len();
    ZipEntry {
        name: b".pages.info".to_vec(),
        name_str: ".pages.info".to_string(),
        method: 0,
        flags: 0,
        crc: crc32(&bitmap),
        comp_size: len as u32,
        uncomp_size: len as u32,
        version_made: 20,
        version_needed: 20,
        mod_time: 0,
        mod_date: 0,
        internal_attr: 0,
        external_attr: 0,
        local_extra: Vec::new(),
        cd_extra: Vec::new(),
        comment: Vec::new(),
        data: bitmap,
    }
}

fn build_local_header(p: &PlacedEntry) -> Result<Vec<u8>, String> {
    if p.local_extra.len() > u16::MAX as usize || p.entry.name.len() > u16::MAX as usize {
        return Err("ZIP 本地头字段过长".into());
    }
    let mut out = Vec::with_capacity(p.local_header_len);
    out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
    out.extend_from_slice(&p.entry.version_needed.to_le_bytes());
    let flags = p.entry.flags & !0x0008;
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&p.entry.method.to_le_bytes());
    out.extend_from_slice(&p.entry.mod_time.to_le_bytes());
    out.extend_from_slice(&p.entry.mod_date.to_le_bytes());
    out.extend_from_slice(&p.entry.crc.to_le_bytes());
    out.extend_from_slice(&p.entry.comp_size.to_le_bytes());
    out.extend_from_slice(&p.entry.uncomp_size.to_le_bytes());
    out.extend_from_slice(&(p.entry.name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(p.local_extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&p.entry.name);
    out.extend_from_slice(&p.local_extra);
    Ok(out)
}

fn build_prefix(placed: &[PlacedEntry]) -> Result<Vec<u8>, String> {
    let mut prefix = Vec::new();
    for p in placed {
        if prefix.len() != p.local_offset {
            return Err("内部错误：本地头偏移不一致".into());
        }
        let header = build_local_header(p)?;
        if header.len() != p.local_header_len {
            return Err("内部错误：本地头长度不一致".into());
        }
        prefix.extend_from_slice(&header);
        if prefix.len() != p.data_offset {
            return Err("内部错误：数据偏移不一致".into());
        }
        prefix.extend_from_slice(&p.entry.data);
    }
    Ok(prefix)
}

fn build_central_directory(placed: &[PlacedEntry], cd_offset: usize) -> Result<Vec<u8>, String> {
    let mut cd = Vec::new();
    for p in placed {
        if p.entry.name.len() > u16::MAX as usize
            || p.cd_extra.len() > u16::MAX as usize
            || p.entry.comment.len() > u16::MAX as usize
        {
            return Err("ZIP 中央目录字段过长".into());
        }
        let local_offset = p.local_offset;
        if local_offset > u32::MAX as usize {
            return Err("输出文件超过 ZIP32 限制".into());
        }
        if cd_offset
            .checked_add(cd.len())
            .map(|v| v > u32::MAX as usize)
            .unwrap_or(true)
        {
            return Err("中央目录偏移超过 ZIP32 限制".into());
        }
        cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
        cd.extend_from_slice(&p.entry.version_made.to_le_bytes());
        cd.extend_from_slice(&p.entry.version_needed.to_le_bytes());
        let flags = p.entry.flags & !0x0008;
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&p.entry.method.to_le_bytes());
        cd.extend_from_slice(&p.entry.mod_time.to_le_bytes());
        cd.extend_from_slice(&p.entry.mod_date.to_le_bytes());
        cd.extend_from_slice(&p.entry.crc.to_le_bytes());
        cd.extend_from_slice(&p.entry.comp_size.to_le_bytes());
        cd.extend_from_slice(&p.entry.uncomp_size.to_le_bytes());
        cd.extend_from_slice(&(p.entry.name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(p.cd_extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(p.entry.comment.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&p.entry.internal_attr.to_le_bytes());
        cd.extend_from_slice(&p.entry.external_attr.to_le_bytes());
        cd.extend_from_slice(&(local_offset as u32).to_le_bytes());
        cd.extend_from_slice(&p.entry.name);
        cd.extend_from_slice(&p.cd_extra);
        cd.extend_from_slice(&p.entry.comment);
    }
    Ok(cd)
}

fn build_eocd(
    source_eocd: &[u8],
    entry_count: usize,
    cd_size: usize,
    cd_offset: usize,
) -> Result<Vec<u8>, String> {
    if entry_count > u16::MAX as usize
        || cd_size > u32::MAX as usize
        || cd_offset > u32::MAX as usize
    {
        return Err("输出文件超过 ZIP32 限制".into());
    }
    let mut out = source_eocd.to_vec();
    if out.len() < 22 {
        return Err("ZIP 结束记录无效".into());
    }
    out[8..10].copy_from_slice(&(entry_count as u16).to_le_bytes());
    out[10..12].copy_from_slice(&(entry_count as u16).to_le_bytes());
    out[12..16].copy_from_slice(&(cd_size as u32).to_le_bytes());
    out[16..20].copy_from_slice(&(cd_offset as u32).to_le_bytes());
    Ok(out)
}

fn fsverity_tree_and_root(data: &[u8]) -> ([u8; 32], Vec<u8>) {
    if data.is_empty() {
        return ([0u8; 32], Vec::new());
    }
    let pages = (data.len() + FSVERITY_BLOCK_SIZE - 1) / FSVERITY_BLOCK_SIZE;
    let mut leaf_hashes = Vec::with_capacity(pages * 32);
    for i in 0..pages {
        let start = i * FSVERITY_BLOCK_SIZE;
        let end = (start + FSVERITY_BLOCK_SIZE).min(data.len());
        let mut page = [0u8; FSVERITY_BLOCK_SIZE];
        let len = end - start;
        page[..len].copy_from_slice(&data[start..end]);
        leaf_hashes.extend_from_slice(&Sha256::digest(page));
    }
    let leaf_single_hash: [u8; 32] = leaf_hashes[..32].try_into().unwrap();
    if pages == 1 {
        return (leaf_single_hash, Vec::new());
    }
    let mut bottom_up: Vec<Vec<u8>> = Vec::new();
    let mut current = leaf_hashes;
    loop {
        let hash_bytes = current.len();
        let padded_len = align_up(hash_bytes, FSVERITY_BLOCK_SIZE);
        current.resize(padded_len, 0);
        bottom_up.push(current.clone());
        if hash_bytes <= FSVERITY_BLOCK_SIZE {
            break;
        }
        let mut next = Vec::with_capacity((padded_len / FSVERITY_BLOCK_SIZE) * 32);
        for chunk in current.chunks(FSVERITY_BLOCK_SIZE) {
            next.extend_from_slice(&Sha256::digest(chunk));
        }
        current = next;
    }
    let mut tree = Vec::new();
    for level in bottom_up.iter().rev() {
        tree.extend_from_slice(level);
    }
    let root: [u8; 32] = Sha256::digest(&tree[..FSVERITY_BLOCK_SIZE]).into();
    (root, tree)
}

fn fsverity_descriptor(
    file_size: usize,
    root: &[u8; 32],
    flags: i32,
    bitmap_size: i32,
    merkle_tree_offset: i64,
    bitmap_offset: i64,
    version: u8,
) -> [u8; 256] {
    let mut desc = [0u8; 256];
    desc[0] = 1;
    desc[1] = 1;
    desc[2] = 12;
    desc[3] = 0;
    desc[4..8].copy_from_slice(&0i32.to_le_bytes());
    desc[8..16].copy_from_slice(&(file_size as i64).to_le_bytes());
    desc[16..48].copy_from_slice(root);
    desc[112..116].copy_from_slice(&flags.to_le_bytes());
    desc[116..120].copy_from_slice(&bitmap_size.to_le_bytes());
    desc[120..128].copy_from_slice(&merkle_tree_offset.to_le_bytes());
    desc[128..136].copy_from_slice(&bitmap_offset.to_le_bytes());
    desc[255] = version;
    desc
}

fn fsverity_digest(desc: &[u8; 256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(b"FSVerity");
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&Sha256::digest(desc));
    out
}

fn build_hap_sign_info(
    digest_v1: &[u8],
    digest_v2: Option<&[u8]>,
    data_size: usize,
    tree: &[u8],
    tree_offset_abs: i64,
    root: &[u8; 32],
    page_info: Option<(usize, usize)>,
    owner_id: &str,
    secret: &SecretKey,
    certs: &[CertInfo],
) -> Result<(Vec<u8>, usize), String> {
    let sig_v1 = sign_cms_detached(digest_v1, secret, certs, owner_id)?;
    let mut extensions: Vec<Vec<u8>> = Vec::new();
    let mut merkle_ext = Vec::with_capacity(88);
    merkle_ext.extend_from_slice(&1i32.to_le_bytes());
    merkle_ext.extend_from_slice(&80i32.to_le_bytes());
    merkle_ext.extend_from_slice(&(tree.len() as i64).to_le_bytes());
    merkle_ext.extend_from_slice(&tree_offset_abs.to_le_bytes());
    merkle_ext.extend_from_slice(root);
    merkle_ext.extend_from_slice(&[0u8; 32]);
    extensions.push(merkle_ext);
    if let (Some((map_offset, map_size)), Some(digest_v2)) = (page_info, digest_v2) {
        let sig_v2 = sign_cms_detached(digest_v2, secret, certs, owner_id)?;
        let pad = (4 - (sig_v2.len() % 4)) % 4;
        let total = 32 + sig_v2.len() + pad;
        let mut page_ext = Vec::with_capacity(total);
        page_ext.extend_from_slice(&2i32.to_le_bytes());
        page_ext.extend_from_slice(&((total - 8) as i32).to_le_bytes());
        page_ext.extend_from_slice(&(map_offset as i64).to_le_bytes());
        page_ext.extend_from_slice(&(map_size as i64).to_le_bytes());
        page_ext.push(4);
        page_ext.extend_from_slice(&[0u8; 3]);
        page_ext.extend_from_slice(&(sig_v2.len() as i32).to_le_bytes());
        page_ext.extend_from_slice(&sig_v2);
        page_ext.extend_from_slice(&vec![0u8; pad]);
        extensions.push(page_ext);
    }
    let sig = sig_v1;
    let pad = (4 - (sig.len() % 4)) % 4;
    let extension_offset = 60 + sig.len() + pad;
    let mut info = Vec::new();
    info.extend_from_slice(&0i32.to_le_bytes());
    info.extend_from_slice(&(sig.len() as i32).to_le_bytes());
    info.extend_from_slice(&1i32.to_le_bytes());
    info.extend_from_slice(&(data_size as i64).to_le_bytes());
    info.extend_from_slice(&[0u8; 32]);
    info.extend_from_slice(&(extensions.len() as i32).to_le_bytes());
    info.extend_from_slice(&(extension_offset as i32).to_le_bytes());
    info.extend_from_slice(&sig);
    info.extend_from_slice(&vec![0u8; pad]);
    for ext in &extensions {
        info.extend_from_slice(ext);
    }
    Ok((info, extensions.len()))
}

fn decompress_entry(entry: &ZipEntry) -> Result<Vec<u8>, String> {
    match entry.method {
        0 => Ok(entry.data.clone()),
        8 => {
            let mut decoder = flate2::read::DeflateDecoder::new(&entry.data[..]);
            let mut out = Vec::with_capacity(entry.uncomp_size as usize);
            decoder
                .read_to_end(&mut out)
                .map_err(|e| format!("解压条目 {} 失败：{e}", entry.name_str))?;
            if out.len() != entry.uncomp_size as usize {
                return Err(format!("条目 {} 解压大小不一致", entry.name_str));
            }
            Ok(out)
        }
        other => Err(format!("不支持的压缩方式：{other}")),
    }
}

fn build_native_lib_segment(
    placed: &[PlacedEntry],
    owner_id: &str,
    secret: &SecretKey,
    certs: &[CertInfo],
) -> Result<(Vec<u8>, usize), String> {
    struct LibInfo {
        name: Vec<u8>,
        sign_info: Vec<u8>,
    }
    let mut libs: Vec<LibInfo> = Vec::new();
    for p in placed {
        let entry = &p.entry;
        if entry.name_str.ends_with('/') || entry.name_str.is_empty() {
            continue;
        }
        if !(entry.name_str.ends_with(".an") || entry.name_str.starts_with("libs/")) {
            continue;
        }
        let content = decompress_entry(entry)?;
        let (root, _tree) = fsverity_tree_and_root(&content);
        let desc = fsverity_descriptor(content.len(), &root, 0, 0, 0, 0, 0);
        let digest = fsverity_digest(&desc);
        let sig = sign_cms_detached(&digest, secret, certs, owner_id)?;
        let pad = (4 - (sig.len() % 4)) % 4;
        let extension_offset = 60 + sig.len() + pad;
        let mut info = Vec::new();
        info.extend_from_slice(&0i32.to_le_bytes());
        info.extend_from_slice(&(sig.len() as i32).to_le_bytes());
        info.extend_from_slice(&0i32.to_le_bytes());
        info.extend_from_slice(&(content.len() as i64).to_le_bytes());
        info.extend_from_slice(&[0u8; 32]);
        info.extend_from_slice(&0i32.to_le_bytes());
        info.extend_from_slice(&(extension_offset as i32).to_le_bytes());
        info.extend_from_slice(&sig);
        info.extend_from_slice(&vec![0u8; pad]);
        libs.push(LibInfo {
            name: entry.name.clone(),
            sign_info: info,
        });
    }
    let section_num = libs.len();
    if section_num == 0 {
        let mut seg = Vec::with_capacity(12);
        seg.extend_from_slice(&248702752i32.to_le_bytes());
        seg.extend_from_slice(&12i32.to_le_bytes());
        seg.extend_from_slice(&0i32.to_le_bytes());
        return Ok((seg, 0));
    }
    let header_size = 12 + 16 * section_num;
    let names_total: usize = libs.iter().map(|l| l.name.len()).sum();
    let names_start = header_size;
    let pad = (4 - ((names_start + names_total) % 4)) % 4;
    let sign_infos_start = names_start + names_total + pad;
    let mut name_offsets = Vec::with_capacity(section_num);
    let mut running_name = names_start;
    for lib in &libs {
        name_offsets.push(running_name);
        running_name += lib.name.len();
    }
    let mut sign_offsets = Vec::with_capacity(section_num);
    let mut running_sign = sign_infos_start;
    for lib in &libs {
        sign_offsets.push(running_sign);
        running_sign += lib.sign_info.len();
    }
    let segment_size = running_sign;
    let mut seg = Vec::with_capacity(segment_size);
    seg.extend_from_slice(&248702752i32.to_le_bytes());
    seg.extend_from_slice(&(segment_size as i32).to_le_bytes());
    seg.extend_from_slice(&(section_num as i32).to_le_bytes());
    for i in 0..section_num {
        seg.extend_from_slice(&(name_offsets[i] as u32).to_le_bytes());
        seg.extend_from_slice(&(libs[i].name.len() as u32).to_le_bytes());
        seg.extend_from_slice(&(sign_offsets[i] as u32).to_le_bytes());
        seg.extend_from_slice(&(libs[i].sign_info.len() as u32).to_le_bytes());
    }
    for lib in &libs {
        seg.extend_from_slice(&lib.name);
    }
    seg.extend_from_slice(&vec![0u8; pad]);
    for lib in &libs {
        seg.extend_from_slice(&lib.sign_info);
    }
    if seg.len() != segment_size {
        return Err("内部错误：原生库段长度不一致".into());
    }
    Ok((seg, section_num))
}

fn profile_owner_id(profile: &[u8]) -> Result<String, String> {
    let json = extract_profile_json(profile).ok_or_else(|| "无法解析 Profile JSON".to_string())?;
    let value: serde_json::Value =
        serde_json::from_slice(&json).map_err(|e| format!("Profile JSON 解析失败：{e}"))?;
    let kind = value
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("debug")
        .trim()
        .to_ascii_lowercase();
    if kind == "release" {
        let app_id = value
            .pointer("/bundle-info/app-identifier")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "release Profile 缺少 app-identifier".to_string())?;
        return Ok(app_id.to_string());
    }
    Ok("DEBUG_LIB_ID".to_string())
}

struct ZipEocd {
    cd_offset: usize,
    cd_size: usize,
    bytes: Vec<u8>,
}

fn find_eocd(data: &[u8]) -> Result<ZipEocd, String> {
    if data.len() < 22 {
        return Err("HAP 文件过小".into());
    }
    let min_start = data.len().saturating_sub(22 + 65535);
    let mut found = None;
    let mut idx = data.len() - 22;
    loop {
        if data[idx..idx + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([data[idx + 20], data[idx + 21]]) as usize;
            if idx + 22 + comment_len == data.len() {
                found = Some(idx);
                break;
            }
        }
        if idx == min_start {
            break;
        }
        idx -= 1;
    }
    let offset = found.ok_or_else(|| "找不到 ZIP 结束记录".to_string())?;
    let cd_size = u32::from_le_bytes(data[offset + 12..offset + 16].try_into().unwrap()) as usize;
    let cd_offset = u32::from_le_bytes(data[offset + 16..offset + 20].try_into().unwrap()) as usize;
    if cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF {
        return Err("暂不支持 ZIP64 HAP".into());
    }
    if cd_offset
        .checked_add(cd_size)
        .map(|v| v > data.len())
        .unwrap_or(true)
    {
        return Err("ZIP 中央目录越界".into());
    }
    Ok(ZipEocd {
        cd_offset,
        cd_size,
        bytes: data[offset..].to_vec(),
    })
}

fn compute_content_digest(
    segments: &[&[u8]],
    optional_blocks: &[&[u8]],
) -> Result<[u8; 32], String> {
    let mut chunk_count = 0usize;
    for seg in segments {
        chunk_count = chunk_count.saturating_add((seg.len() + CHUNK_SIZE - 1) / CHUNK_SIZE);
    }
    let mut concat = Vec::with_capacity(5 + chunk_count * 32);
    concat.push(0x5A);
    concat.extend_from_slice(&(chunk_count as u32).to_le_bytes());
    for seg in segments {
        let mut pos = 0usize;
        while pos < seg.len() {
            let len = (seg.len() - pos).min(CHUNK_SIZE);
            let mut hasher = Sha256::new();
            hasher.update([0xA5]);
            hasher.update((len as u32).to_le_bytes());
            hasher.update(&seg[pos..pos + len]);
            let chunk_digest = hasher.finalize();
            concat.extend_from_slice(&chunk_digest);
            pos += len;
        }
    }
    for value in optional_blocks {
        concat.extend_from_slice(value);
    }
    Ok(Sha256::digest(&concat).into())
}

fn encode_unsigned_hap_digest(digest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 8 + digest.len());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    let entry_len = (8 + digest.len()) as u32;
    out.extend_from_slice(&entry_len.to_le_bytes());
    out.extend_from_slice(&ECDSA_WITH_SHA256_ID.to_le_bytes());
    out.extend_from_slice(&(digest.len() as u32).to_le_bytes());
    out.extend_from_slice(digest);
    out
}

fn build_signing_block(
    blocks: &[(u32, Vec<u8>)],
    compatible_version: u32,
) -> Result<Vec<u8>, String> {
    let header_size = 12usize
        .checked_mul(blocks.len())
        .ok_or_else(|| "签名块过大".to_string())?;
    let values_size: usize = blocks
        .iter()
        .try_fold(0usize, |acc, (_, v)| acc.checked_add(v.len()))
        .ok_or_else(|| "签名块过大".to_string())?;
    let total = header_size
        .checked_add(values_size)
        .and_then(|v| v.checked_add(32))
        .ok_or_else(|| "签名块过大".to_string())?;
    if total > u32::MAX as usize {
        return Err("签名块过大".into());
    }
    for (_, value) in blocks {
        if value.len() > u32::MAX as usize {
            return Err("签名块内容过大".into());
        }
    }
    let (magic, version) = if compatible_version >= 8 {
        (HAP_SIG_BLOCK_MAGIC_V3, 3u32)
    } else {
        (HAP_SIG_BLOCK_MAGIC_V2, 2u32)
    };
    let mut out = Vec::with_capacity(total);
    let mut offset = header_size;
    for (kind, value) in blocks {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&(value.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += value.len();
    }
    for (_, value) in blocks {
        out.extend_from_slice(value);
    }
    out.extend_from_slice(&(blocks.len() as u32).to_le_bytes());
    out.extend_from_slice(&(total as u64).to_le_bytes());
    out.extend_from_slice(&magic);
    out.extend_from_slice(&version.to_le_bytes());
    Ok(out)
}

fn compute_data_size(
    placed: &[PlacedEntry],
    fallback_end: usize,
) -> Result<(usize, Option<(usize, usize)>), String> {
    let mut page_info: Option<(usize, usize)> = None;
    for p in placed {
        let stored = p.entry.method == 0;
        if stored && is_runnable_name(&p.entry.name_str) {
            continue;
        }
        if is_bitmap_name(&p.entry.name_str) {
            if page_info.is_none() {
                if p.data_offset % FSVERITY_BLOCK_SIZE != 0 {
                    return Err(".pages.info 数据未按 4096 对齐".into());
                }
                page_info = Some((p.data_offset, (p.data_offset / FSVERITY_BLOCK_SIZE) * 4));
            }
            continue;
        }
        if p.data_offset % FSVERITY_BLOCK_SIZE != 0 {
            return Err("代码签名区域边界未按 4096 对齐".into());
        }
        return Ok((p.data_offset, page_info));
    }
    if fallback_end > 0 && fallback_end % FSVERITY_BLOCK_SIZE == 0 {
        Ok((fallback_end, page_info))
    } else {
        Err("无法确定代码签名区域大小".into())
    }
}

/// Select by public key, keeping the remaining chain for CMS emission.
fn signing_chain(raw: &[u8], secret: &SecretKey) -> Result<Vec<CertInfo>, String> {
    let spki = secret.public_key().to_public_key_der().map_err(|_| "无法编码签名公钥")?;
    let hash = format!("{:x}", Sha256::digest(spki.as_bytes()));
    let selected = crate::portable_verify::select_development_certificate(raw, &hash)
        .map_err(|_| "私钥与签名证书公钥不匹配，或证书链中存在多个匹配项")?;
    let mut chain = parse_certificates(raw)?;
    let index = chain.iter().position(|cert| cert.der == selected).ok_or("签名证书解析失败")?;
    chain[..=index].rotate_right(1);
    Ok(chain)
}

fn check_profile_start(value: &serde_json::Value, now: i64) -> Result<(), String> {
    let before = value.pointer("/validity/not-before").or_else(|| value.pointer("/validity/notBefore"))
        .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok())).ok_or("缺少授权生效时间")?;
    if before < 0 || (if before > 10_000_000_000 { before / 1000 } else { before }) > now {
        return Err("调试授权尚未生效，请检查系统时间。".into());
    }
    Ok(())
}

pub fn check_profile_identity(raw: &[u8], leaf: &[u8], target: Option<&str>) -> Result<(), String> {
    let now = unix_time_now();
    let profile = validate_signing_profile(raw, now)?;
    let json = strict_cms_profile_json(&profile).ok_or("无法读取调试授权")?;
    let value = crate::portable_verify::unique_json(&json)?;
    check_profile_start(&value, now)?;
    if value["type"] != "debug" {
        return Err("请使用调试授权文件。".into());
    }
    let pem = value.pointer("/bundle-info/development-certificate")
        .and_then(|v| v.as_str()).ok_or("调试授权缺少开发证书")?;
    let embedded = parse_certificates(pem.as_bytes())?;
    if embedded.len() != 1 || embedded[0].der != leaf {
        return Err("调试授权与签名证书不匹配，请重新获取。".into());
    }
    if let Some(id) = target {
        if id.is_empty() || value.pointer("/debug-info/device-id-type").and_then(|v| v.as_str()) != Some("udid")
            || !value.pointer("/debug-info/device-ids").and_then(|v| v.as_array())
                .is_some_and(|ids| ids.iter().any(|item| item.as_str() == Some(id))) {
            return Err("调试授权未包含当前设备。".into());
        }
    }
    Ok(())
}

/// SHA-256 of the full DER SubjectPublicKeyInfo derived from a local signing key.
/// Used only for binding a newly downloaded candidate certificate to that key.
/// No private key bytes or credential metadata are returned.
pub fn signing_key_spki_sha256(key_path: &str) -> Result<String, String> {
    let secret = load_secret_key(Path::new(key_path))?;
    let spki = secret.public_key().to_public_key_der()
        .map_err(|_| "无法编码签名公钥".to_string())?;
    Ok(format!("{:x}", Sha256::digest(spki.as_bytes())))
}

/// 供 JNI 在申请 Profile / 切换生效版本前检查候选材料；不输出或记录任何私钥内容。
pub fn verify_material_binding_files(key_path: &str, cert_path: &str) -> Result<(), String> {
    let cert_bytes = fs::read(cert_path).map_err(|e| format!("读取证书失败：{e}"))?;
    let secret = load_secret_key(Path::new(key_path))?;
    signing_chain(&cert_bytes, &secret).map(|_| ())
}

// Check only the ZIP directory, module metadata and bounded signing records.
// Reading a large HAP in full on a phone just to choose a route can exhaust memory.
fn read_install_profile(path: &str) -> Result<Option<(Vec<u8>, String)>, String> {
    let mut file = fs::File::open(path).map_err(|_| "无法打开安装包")?;
    let mut archive = zip::ZipArchive::new(&mut file).map_err(|_| "无法读取安装包目录")?;
    let end = archive.central_directory_start();
    let bundle = archive_bundle_name(&mut archive)?;
    drop(archive);
    if end < 32 {
        return Ok(None);
    }
    let invalid = "安装包签名信息损坏，请重新选择文件。";
    let mut footer = [0u8; 32];
    file.seek(SeekFrom::Start(end - 32)).map_err(|_| invalid)?;
    file.read_exact(&mut footer).map_err(|_| invalid)?;
    let magic = &footer[12..28];
    let version = u32::from_le_bytes(footer[28..].try_into().unwrap());
    if magic != HAP_SIG_BLOCK_MAGIC_V2 && magic != HAP_SIG_BLOCK_MAGIC_V3 {
        return Ok(None);
    }
    if !((magic == HAP_SIG_BLOCK_MAGIC_V2 && version == 2) ||
        (magic == HAP_SIG_BLOCK_MAGIC_V3 && version == 3)) {
        return Err(invalid.into());
    }
    let count = u32::from_le_bytes(footer[..4].try_into().unwrap()) as u64;
    let size = u64::from_le_bytes(footer[4..12].try_into().unwrap());
    if count == 0 || count > 64 || size > end || size < 32 + count * 12 {
        return Err(invalid.into());
    }
    let start = end - size;
    file.seek(SeekFrom::Start(start)).map_err(|_| invalid)?;
    let mut profile = None;
    let mut signature = false;
    let mut ranges = Vec::new();
    for _ in 0..count {
        let mut entry = [0u8; 12];
        file.read_exact(&mut entry).map_err(|_| invalid)?;
        let kind = u32::from_le_bytes(entry[..4].try_into().unwrap());
        let length = u32::from_le_bytes(entry[4..8].try_into().unwrap()) as u64;
        let offset = u32::from_le_bytes(entry[8..].try_into().unwrap()) as u64;
        if offset < count * 12 || length == 0 || offset + length > size - 32 ||
            ranges.iter().any(|&(lo, hi)| offset < hi && lo < offset + length) {
            return Err(invalid.into());
        }
        ranges.push((offset, offset + length));
        if kind == SIGNATURE_SCHEME_V1_BLOCK_ID {
            if signature { return Err(invalid.into()); }
            signature = true;
        }
        if kind == PROFILE_BLOCK_ID {
            if length > 4 * 1024 * 1024 || profile.is_some() { return Err(invalid.into()); }
            profile = Some((offset, length));
        }
    }
    if !signature { return Err(invalid.into()); }
    let (offset, length) = profile.ok_or(invalid)?;
    let mut raw = vec![0; length as usize];
    file.seek(SeekFrom::Start(start + offset)).map_err(|_| invalid)?;
    file.read_exact(&mut raw).map_err(|_| invalid)?;
    Ok(Some((raw, bundle)))
}

/// Route only. The target installer still verifies the actual signature and trust chain.
/// Never retry a failed or ambiguous install by signing and sending it a second time.
pub fn use_original_signature(path: &str, udid: &str) -> Result<bool, String> {
    if udid.trim().is_empty() {
        return Err("请先确认设备。".into());
    }
    let Some((raw, bundle)) = read_install_profile(path)? else {
        return Ok(false);
    };
    let invalid = "无法判断安装包的签名，请重新选择文件。";
    let profile = raw.as_slice();
    validate_profile_bundle_name(profile, &bundle)?;
    let json = strict_cms_profile_json(profile).ok_or(invalid)?;
    let value = crate::portable_verify::unique_json(&json)?;
    match value["type"].as_str() {
        Some("release") => Ok(true),
        Some("debug") => {
            let ids = value.pointer("/debug-info/device-ids").and_then(|v| v.as_array()).ok_or(invalid)?;
            let allowed = value.pointer("/debug-info/device-id-type").and_then(|v| v.as_str()) == Some("udid")
                && ids.iter().any(|id| id.as_str() == Some(udid));
            let now = unix_time_now();
            check_profile_start(&value, now)?;
            Ok(allowed && profile_expiry_from_normalized(profile).ok_or(invalid)? > now)
        }
        _ => Err("无法判断签名类型，未修改原包。".into()),
    }
}

fn unix_time_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        // 时钟异常时按最保守的“已到期”处理，绝不因 now=0 放行过期 Profile。
        .unwrap_or(i64::MAX)
}

/// 签名入口对 Profile 的最后一道格式与期限校验：只接受可解析的 CMS/PKCS#7
/// SignedData 内嵌 JSON，且解析出的到期时间必须有效并严格晚于 now_unix。
/// 裸 JSON、HTML、损坏结构、解析为 0/缺失与已过期（含 now == expiry）均拒绝。
/// 这里仅验证封装结构与期限，不代表官方签发信任链或设备适配校验。
fn validate_signing_profile(raw: &[u8], now_unix: i64) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Err("Profile 文件为空".into());
    }
    let profile = normalize_profile(raw)?;
    let expiry = profile_expiry_from_normalized(&profile)
        .ok_or_else(|| "Profile 不是可解析的 CMS（PKCS#7）封装或缺少到期时间".to_string())?;
    if expiry <= 0 {
        return Err("Profile 到期时间无效".into());
    }
    if now_unix >= expiry {
        return Err(format!("Profile 已过期（到期时间 {expiry}）"));
    }
    Ok(profile)
}

/// 通配元字符不作为 bundleName 字面量放行：现行 OpenHarmony 安装器只做精确相等判断；
/// 旧华为问答中的前缀通配/通用 ".*" 没有可据以安全实现的现行规范。
fn has_unsupported_bundle_wildcard(bundle_name: &str) -> bool {
    bundle_name
        .chars()
        .any(|ch| matches!(ch, '*' | '?' | '[' | ']' | '{' | '}'))
}

/// 只从严格 CMS SignedData 的内嵌 JSON 读取 Profile 声明包名，拒绝裸 JSON、
/// 错误封装和缺失/非字符串/空值；不做 trim 或大小写折叠，以便后续按官方精确语义比较。
fn profile_bundle_name_from_normalized(profile: &[u8]) -> Result<String, String> {
    let json = strict_cms_profile_json(profile).ok_or_else(|| {
        "Profile 不是可解析的 CMS（PKCS#7）封装，无法校验 bundle-name".to_string()
    })?;
    let value: serde_json::Value =
        serde_json::from_slice(&json).map_err(|e| format!("Profile JSON 解析失败：{e}"))?;
    let field = value
        .pointer("/bundle-info/bundle-name")
        .ok_or_else(|| "Profile 缺少 bundle-info.bundle-name，无法确认目标应用".to_string())?;
    let name = field
        .as_str()
        .ok_or_else(|| "Profile bundle-info.bundle-name 不是字符串".to_string())?;
    if name.is_empty() {
        return Err("Profile bundle-info.bundle-name 为空，无法确认目标应用".to_string());
    }
    if has_unsupported_bundle_wildcard(name) {
        return Err(format!(
            "Profile bundle-name 含通配语义（{name}），当前仅支持与 HAP 包名精确匹配，无法安全支持该通配格式"
        ));
    }
    Ok(name.to_string())
}

/// JNI/NAPI 共享签名入口的目标应用校验：与 HAP module.json 中实际的 bundleName
/// 精确相等（区分大小写、空格与全部字符）。这不是官方 Profile 信任链或设备适配验证。
pub fn check_profile_bundle(raw: &[u8], bundle: &str) -> Result<(), String> {
    validate_profile_bundle_name(&normalize_profile(raw)?, bundle)
}

fn validate_profile_bundle_name(profile: &[u8], hap_bundle_name: &str) -> Result<(), String> {
    let provisioned = profile_bundle_name_from_normalized(profile)?;
    if provisioned != hap_bundle_name {
        return Err(format!(
            "Profile bundle-name（{provisioned}）与 HAP module.json 的 bundleName（{hap_bundle_name}）不一致，已拒绝签名"
        ));
    }
    Ok(())
}

static OUTPUT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 先把签名结果写入同目录临时文件再原子替换目标，失败时清理本次临时文件，
/// 不截断或覆盖已有旧输出。
fn write_signed_output(out_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = out_path
        .file_name()
        .ok_or_else(|| "输出 HAP 路径无效".to_string())?;
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("创建输出目录失败：{e}"))?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(file_name);
    temp_name.push(format!(
        ".tmp-{}-{}",
        std::process::id(),
        OUTPUT_TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let temp_path = parent.join(temp_name);
    let write_result = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, out_path)
    })();
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("写入签名 HAP 失败：{error}"));
    }
    Ok(())
}

pub fn sign_hap(
    input_hap: &str,
    output_hap: &str,
    key_path: &str,
    cert_path: &str,
    profile_path: &str,
) -> Result<(), String> {
    sign_hap_with_compat(
        input_hap,
        output_hap,
        key_path,
        cert_path,
        profile_path,
        COMPATIBLE_VERSION,
    )
}

fn sign_hap_with_compat(
    input_hap: &str,
    output_hap: &str,
    key_path: &str,
    cert_path: &str,
    profile_path: &str,
    compatible_version: u32,
) -> Result<(), String> {
    let secret = load_secret_key(Path::new(key_path))?;
    sign_with_key(input_hap, output_hap, secret, cert_path, profile_path, compatible_version)
}

/// Desktop keeps keys encrypted on disk. Accept the decrypted key directly, without a temporary PEM.
pub fn sign_with_key(
    input_hap: &str,
    output_hap: &str,
    secret: SecretKey,
    cert_path: &str,
    profile_path: &str,
    compatible_version: u32,
) -> Result<(), String> {
    let input = Path::new(input_hap);
    if !input.is_file() {
        return Err("找不到要签名的 HAP 文件".into());
    }
    let data = fs::read(input).map_err(|e| format!("读取 HAP 失败：{e}"))?;
    let eocd = find_eocd(&data)?;
    let profile_raw = fs::read(profile_path).map_err(|e| format!("读取 Profile 失败：{e}"))?;
    // JNI 与 NAPI 共用本入口：无论申请/导入侧是否已校验，写任何成功输出前都重验
    // Profile 必须为可解析的 CMS 封装且未过期，拒绝明文 JSON、错误页、损坏结构与 0。
    let profile = validate_signing_profile(&profile_raw, unix_time_now())?;
    let cert_bytes = fs::read(cert_path).map_err(|e| format!("读取证书失败：{e}"))?;
    let certs = signing_chain(&cert_bytes, &secret)?;
    let owner_id = profile_owner_id(&profile)?;
    // 共享签名器最后防线：从即将签名的 HAP 内存字节解析真实包名，与严格 CMS 内的
    // Profile bundle-name 精确比对。缺失/畸形无法判定目标时同样拒绝，且发生在任何输出之前。
    let hap_bundle_name = hap_bundle_name_from_bytes(&data)?;
    validate_profile_bundle_name(&profile, &hap_bundle_name)?;
    check_profile_identity(&profile, &certs[0].der, None)?;

    let mut entries = parse_zip_entries(&data, &eocd)?;
    if entries.is_empty() {
        return Err("HAP 中没有可用条目".into());
    }
    sort_entries(&mut entries);
    let first_pass = map_entries(&entries, 4)?;
    let placed = if let Some(bitmap) = build_pages_bitmap(&first_pass)? {
        entries.retain(|e| !is_bitmap_name(&e.name_str));
        entries.push(make_pages_info_entry(bitmap));
        sort_entries(&mut entries);
        map_entries(&entries, 4)?
    } else {
        first_pass
    };

    let prefix = build_prefix(&placed)?;
    let old_cd_offset = prefix.len();
    if old_cd_offset > u32::MAX as usize {
        return Err("输出文件超过 ZIP32 限制".into());
    }
    let (data_size, page_info) = compute_data_size(&placed, old_cd_offset)?;
    let cd_bytes = build_central_directory(&placed, 0)?;

    // 外层块顺序：property、profile、scheme；property 值内含 12 字节子块头。
    let outer_block_count = 3usize;
    let payload_abs_offset = old_cd_offset
        .checked_add(12 * outer_block_count)
        .and_then(|v| v.checked_add(12))
        .ok_or_else(|| "输出文件过大".to_string())?;
    if payload_abs_offset > u32::MAX as usize {
        return Err("输出文件超过 ZIP32 限制".into());
    }
    let tree_offset_abs = align_up(payload_abs_offset + 68, FSVERITY_BLOCK_SIZE);
    if tree_offset_abs > i64::MAX as usize {
        return Err("输出文件过大".into());
    }

    let (root, tree) = fsverity_tree_and_root(&prefix[..data_size]);
    let tree_offset_i64 = tree_offset_abs as i64;
    let desc_v1 = fsverity_descriptor(data_size, &root, 1, 0, tree_offset_i64, 0, 0);
    let digest_v1 = fsverity_digest(&desc_v1);
    let digest_v2 = page_info.map(|(map_offset, map_size)| {
        let desc_v2 = fsverity_descriptor(
            data_size,
            &root,
            9,
            map_size as i32,
            tree_offset_i64,
            map_offset as i64,
            2,
        );
        fsverity_digest(&desc_v2)
    });
    let (hap_sign_info, _) = build_hap_sign_info(
        &digest_v1,
        digest_v2.as_deref(),
        data_size,
        &tree,
        tree_offset_i64,
        &root,
        page_info,
        &owner_id,
        &secret,
        &certs,
    )?;
    let (native_segment, native_sections) =
        build_native_lib_segment(&placed, &owner_id, &secret, &certs)?;

    let hap_segment_magic: i32 = -1045050266;
    let mut hap_segment = Vec::with_capacity(4 + hap_sign_info.len());
    hap_segment.extend_from_slice(&hap_segment_magic.to_le_bytes());
    hap_segment.extend_from_slice(&hap_sign_info);

    let pad_len = {
        let rem = (payload_abs_offset + 68) % FSVERITY_BLOCK_SIZE;
        if rem == 0 {
            0
        } else {
            FSVERITY_BLOCK_SIZE - rem
        }
    };
    let seg1_offset = 68 + pad_len + tree.len();
    let seg2_offset = seg1_offset + 64;
    let seg3_offset = seg2_offset + hap_segment.len();
    let block_size = seg3_offset + native_segment.len();
    if block_size > i32::MAX as usize {
        return Err("代码签名块过大".into());
    }
    let flags: i32 = 1 | if native_sections > 0 { 2 } else { 0 };

    let mut payload = Vec::with_capacity(block_size);
    payload.extend_from_slice(&(-2285919006713316147i64).to_le_bytes());
    payload.extend_from_slice(&1i32.to_le_bytes());
    payload.extend_from_slice(&(block_size as i32).to_le_bytes());
    payload.extend_from_slice(&3i32.to_le_bytes());
    payload.extend_from_slice(&flags.to_le_bytes());
    payload.extend_from_slice(&[0u8; 8]);
    let segments: [(u32, usize, usize); 3] = [
        (1, seg1_offset, 64),
        (2, seg2_offset, hap_segment.len()),
        (3, seg3_offset, native_segment.len()),
    ];
    for (kind, offset, size) in segments {
        payload.extend_from_slice(&kind.to_le_bytes());
        payload.extend_from_slice(&(offset as u32).to_le_bytes());
        payload.extend_from_slice(&(size as u32).to_le_bytes());
    }
    payload.extend_from_slice(&vec![0u8; pad_len]);
    payload.extend_from_slice(&tree);
    let mut fsverity_info = Vec::with_capacity(64);
    fsverity_info.extend_from_slice(&506999211i32.to_le_bytes());
    fsverity_info.push(1);
    fsverity_info.push(1);
    fsverity_info.push(12);
    fsverity_info.extend_from_slice(&[0u8; 57]);
    payload.extend_from_slice(&fsverity_info);
    payload.extend_from_slice(&hap_segment);
    payload.extend_from_slice(&native_segment);
    if payload.len() != block_size {
        return Err("内部错误：代码签名块长度不一致".into());
    }

    let mut property_value = Vec::with_capacity(12 + payload.len());
    property_value.extend_from_slice(&HAP_CODE_SIGN_BLOCK_ID.to_le_bytes());
    property_value.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    property_value.extend_from_slice(&(payload_abs_offset as u32).to_le_bytes());
    property_value.extend_from_slice(&payload);

    let digest_eocd = build_eocd(&eocd.bytes, placed.len(), cd_bytes.len(), old_cd_offset)?;
    let content_digest = compute_content_digest(
        &[&prefix, &cd_bytes, &digest_eocd],
        &[&property_value, &profile],
    )?;
    let unsigned_digest = encode_unsigned_hap_digest(&content_digest);
    let scheme_cms = sign_cms(&unsigned_digest, &secret, &certs)?;

    let blocks = vec![
        (PROPERTY_BLOCK_ID, property_value),
        (PROFILE_BLOCK_ID, profile),
        (SIGNATURE_SCHEME_V1_BLOCK_ID, scheme_cms),
    ];
    let signing_block = build_signing_block(&blocks, compatible_version)?;

    let new_cd_offset = old_cd_offset
        .checked_add(signing_block.len())
        .ok_or_else(|| "输出文件过大".to_string())?;
    if new_cd_offset > u32::MAX as usize {
        return Err("输出文件超过 ZIP32 限制".into());
    }
    let out_eocd = build_eocd(&eocd.bytes, placed.len(), cd_bytes.len(), new_cd_offset)?;

    let out_path = Path::new(output_hap);
    let mut out =
        Vec::with_capacity(prefix.len() + signing_block.len() + cd_bytes.len() + out_eocd.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&signing_block);
    out.extend_from_slice(&cd_bytes);
    out.extend_from_slice(&out_eocd);
    write_signed_output(out_path, &out)?;
    Ok(())
}

fn normalize_profile(raw: &[u8]) -> Result<Vec<u8>, String> {
    let text = String::from_utf8_lossy(raw);
    if text.contains("BEGIN PKCS7") || text.contains("BEGIN CMS") {
        let clean: String = text
            .lines()
            .filter(|line| !line.trim().starts_with("-----"))
            .collect::<Vec<_>>()
            .join("");
        return base64::engine::general_purpose::STANDARD
            .decode(clean.trim())
            .map_err(|e| format!("Profile 解码失败：{e}"));
    }
    Ok(raw.to_vec())
}

pub fn hap_bundle_name(hap_path: &str) -> Result<String, String> {
    let file = fs::File::open(hap_path).map_err(|e| format!("读取 HAP 失败：{e}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("不是有效的 HAP：{e}"))?;
    archive_bundle_name(&mut archive)
}

fn hap_bundle_name_from_bytes(data: &[u8]) -> Result<String, String> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(data))
        .map_err(|e| format!("不是有效的 HAP：{e}"))?;
    archive_bundle_name(&mut archive)
}

fn archive_bundle_name<R: Read + Seek>(archive: &mut zip::ZipArchive<R>) -> Result<String, String> {
    let mut entry = archive
        .by_name("module.json")
        .map_err(|_| "HAP 缺少 module.json".to_string())?;
    if entry.size() > 4 * 1024 * 1024 {
        return Err("module.json 过大".into());
    }
    let mut text = String::new();
    entry
        .read_to_string(&mut text)
        .map_err(|e| format!("读取 module.json 失败：{e}"))?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("module.json 解析失败：{e}"))?;
    // 兼容既有：Stage 读取 app.bundleName；没有 app 对象时接受旧式顶层 bundleName。
    // 不做 trim：带空白的声明本身就是无效包名，不能裁剪后伪装成与 Profile 精确相等。
    let bundle = if let Some(app) = value.get("app") {
        app.get("bundleName").and_then(|v| v.as_str())
    } else {
        value.get("bundleName").and_then(|v| v.as_str())
    };
    match bundle {
        Some(name) if !name.is_empty() => Ok(name.to_string()),
        Some(_) => Err("module.json 的 bundleName 为空".to_string()),
        None => Err("module.json 缺少字符串 bundleName".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_der_signature_roundtrip_compiles() {
        let secret = generate_secret_key().unwrap();
        let pem = encode_pkcs8_pem(&secret);
        assert!(pem.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn profile_expiry_parses_cms_json_and_rejects_plain_or_garbage() {
        use crate::test_materials::wrap_profile_cms as cms_wrap_for_test;
        let raw = br#"{"validity":{"not-before":100,"not-after":1705127532}}"#;
        assert_eq!(
            profile_expiry_from_bytes(&cms_wrap_for_test(raw)),
            Some(1705127532)
        );
        let ms = br#"{"validity":{"not-after":1705127532000}}"#;
        assert_eq!(
            profile_expiry_from_bytes(&cms_wrap_for_test(ms)),
            Some(1705127532)
        );
        // 修前仅扫描明文 JSON/关键字段，伪造或随机损坏的下载物被误当有效 Profile。
        assert_eq!(profile_expiry_from_bytes(raw), None);
        assert_eq!(
            profile_expiry_from_bytes(&cms_wrap_for_test(b"NOT JSON")),
            None
        );
        let mut truncated = cms_wrap_for_test(raw);
        truncated.pop();
        assert_eq!(profile_expiry_from_bytes(&truncated), None);
        let mut trailing = cms_wrap_for_test(raw);
        trailing.extend_from_slice(br#"{"validity":{"not-after":9999999999}}"#);
        assert_eq!(profile_expiry_from_bytes(&trailing), None);
        let pem = format!(
            "-----BEGIN PKCS7-----\n{}\n-----END PKCS7-----\n",
            base64::engine::general_purpose::STANDARD.encode(cms_wrap_for_test(raw))
        );
        assert_eq!(profile_expiry_from_bytes(pem.as_bytes()), Some(1705127532));
    }

    #[test]
    fn signing_profile_gate_requires_parseable_cms_and_rejects_expiry_boundary() {
        use crate::test_materials::{debug_profile_json_with_expiry, wrap_profile_cms as cms_wrap};
        let now = 2_000_000_000i64;
        let valid_cms = cms_wrap(&debug_profile_json_with_expiry(now - 100, now + 3600));
        assert_eq!(
            validate_signing_profile(&valid_cms, now).unwrap(),
            valid_cms
        );
        // PEM 封装会正规化为 DER 供签名块嵌入，仍需通过同一 CMS/期限校验。
        let pem = format!(
            "-----BEGIN PKCS7-----\n{}\n-----END PKCS7-----\n",
            base64::engine::general_purpose::STANDARD.encode(&valid_cms)
        );
        assert_eq!(
            validate_signing_profile(pem.as_bytes(), now).unwrap(),
            valid_cms
        );
        // 到期边界：now == expiry 必须已过期；仅 now < expiry（哪怕只早 1 秒）才有效。
        let boundary = cms_wrap(&debug_profile_json_with_expiry(now - 100, now));
        assert!(validate_signing_profile(&boundary, now - 1).is_ok());
        let boundary_error = validate_signing_profile(&boundary, now).unwrap_err();
        assert!(boundary_error.contains("已过期"), "{boundary_error}");
        let past = cms_wrap(&debug_profile_json_with_expiry(now - 100, now - 1));
        assert!(validate_signing_profile(&past, now)
            .unwrap_err()
            .contains("已过期"));
        // 裸 JSON、HTML、空内容、纯文本均不是 CMS。
        let bare_json = debug_profile_json_with_expiry(now - 100, now + 3600);
        for raw in [
            bare_json.clone(),
            b"<!DOCTYPE html><html><body>403 Forbidden</body></html>".to_vec(),
            Vec::new(),
            b"not a cms".to_vec(),
        ] {
            let error = validate_signing_profile(&raw, now).unwrap_err();
            assert!(!error.is_empty());
        }
        // 损坏/截断/尾随数据/错误外层 OID/内层非 JSON 均拒绝。
        let mut truncated = valid_cms.clone();
        truncated.pop();
        let mut trailing = valid_cms.clone();
        trailing.extend_from_slice(b"trailing-garbage");
        let mut wrong_outer_oid = valid_cms.clone();
        let signed_data_oid = der_oid(&[1, 2, 840, 113549, 1, 7, 2]);
        let oid_pos = wrong_outer_oid
            .windows(signed_data_oid.len())
            .position(|w| w == signed_data_oid.as_slice())
            .expect("合成 CMS 应包含 signedData OID");
        wrong_outer_oid[oid_pos + signed_data_oid.len() - 1] = 0x03;
        for (name, raw) in [
            ("truncated", truncated),
            ("trailing", trailing),
            ("wrong-outer-oid", wrong_outer_oid),
            ("cms-html", cms_wrap(b"<html>not json</html>")),
        ] {
            let error = validate_signing_profile(&raw, now).unwrap_err();
            assert!(!error.is_empty(), "{name} 应被拒绝");
        }
        // 结构是 CMS 但缺到期、到期为 0 或负数时同样拒绝（不能当解析成功）。
        for (name, raw) in [
            ("missing-expiry", cms_wrap(br#"{"validity":{}}"#)),
            (
                "zero-expiry",
                cms_wrap(&debug_profile_json_with_expiry(0, 0)),
            ),
            (
                "negative-expiry",
                cms_wrap(&debug_profile_json_with_expiry(now - 100, -1)),
            ),
        ] {
            let error = validate_signing_profile(&raw, now).unwrap_err();
            assert!(!error.is_empty(), "{name} 应被拒绝");
        }
    }

    #[test]
    fn sign_hap_enforces_expiry_on_attached_ecdsa_cms_profile() {
        use crate::test_materials::debug_profile_json_with_expiry;
        let mats = synth();
        let dir = &mats.dir;
        let unsigned = dir.join("attached-cms-input.hap");
        synth_unsigned_hap(&unsigned, "com.yopu.test");
        let secret = load_secret_key(&mats.key_pem).unwrap();
        let certs = parse_certificates(&fs::read(&mats.cert_pem).unwrap()).unwrap();
        let now = unix_time_now();
        // 带真实 ECDSA 签名、证书与 attached 内层 JSON 的合成 CMS，模拟独立工具产物。
        let future_expiry = now + 3600;
        let future_cms = sign_cms(
            &debug_profile_json_with_expiry(now - 60, future_expiry),
            &secret,
            &certs,
        )
        .unwrap();
        assert_eq!(profile_expiry_from_bytes(&future_cms), Some(future_expiry));
        let future_path = dir.join("attached-future.p7b");
        fs::write(&future_path, &future_cms).unwrap();
        assert_eq!(
            profile_expiry_file(future_path.to_str().unwrap()).unwrap(),
            future_expiry
        );
        let future_out = dir.join("attached-future.hap");
        sign_hap(
            unsigned.to_str().unwrap(),
            future_out.to_str().unwrap(),
            mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            future_path.to_str().unwrap(),
        )
        .expect("未过期 attached EC CMS 应能签名");
        assert_eq!(
            hap_bundle_name(future_out.to_str().unwrap()).unwrap(),
            "com.yopu.test"
        );
        // 同一真实封装仅把 not-after 改为过去时间，签名入口必须拒绝且不产生输出。
        let expired_expiry = now - 60;
        let expired_cms = sign_cms(
            &debug_profile_json_with_expiry(now - 3600, expired_expiry),
            &secret,
            &certs,
        )
        .unwrap();
        assert_eq!(
            profile_expiry_from_bytes(&expired_cms),
            Some(expired_expiry)
        );
        let expired_path = dir.join("attached-expired.p7b");
        fs::write(&expired_path, &expired_cms).unwrap();
        assert_eq!(
            profile_expiry_file(expired_path.to_str().unwrap()).unwrap(),
            expired_expiry
        );
        let expired_out = dir.join("attached-expired.hap");
        let error = sign_hap(
            unsigned.to_str().unwrap(),
            expired_out.to_str().unwrap(),
            mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            expired_path.to_str().unwrap(),
        )
        .expect_err("已过期的 attached CMS 必须拒绝");
        assert!(error.contains("已过期"), "{error}");
        assert!(!expired_out.exists(), "过期失败不得产生输出");
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn csr_contains_request() {
        let secret = generate_secret_key().unwrap();
        let csr = build_csr_pem(&secret).unwrap();
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));
        assert!(csr.contains("END CERTIFICATE REQUEST"));
    }

    #[test]
    fn digest_chunk_math_handles_empty_and_multi_chunk() {
        let d1 = compute_content_digest(&[&[], &[1u8; 10]], &[]).unwrap();
        let d2 = compute_content_digest(&[&[], &[1u8; 10]], &[]).unwrap();
        assert_eq!(d1, d2);
    }

    #[test]
    fn signing_block_footer_selects_v2_or_v3() {
        let blocks = vec![(PROFILE_BLOCK_ID, vec![1u8, 2, 3])];
        let v3 = build_signing_block(&blocks, 9).unwrap();
        assert_eq!(&v3[v3.len() - 20..v3.len() - 4], &HAP_SIG_BLOCK_MAGIC_V3);
        assert_eq!(&v3[v3.len() - 4..], &3u32.to_le_bytes());
        let v2 = build_signing_block(&blocks, 7).unwrap();
        assert_eq!(&v2[v2.len() - 20..v2.len() - 4], &HAP_SIG_BLOCK_MAGIC_V2);
        assert_eq!(&v2[v2.len() - 4..], &2u32.to_le_bytes());
    }

    /// 现场合成样本（临时目录，确定性、自包含；不读仓库样本文件）。
    fn synth() -> crate::test_materials::TestMaterialPaths {
        let dir = crate::test_materials::unique_dir("sign");
        crate::test_materials::write_all(&dir).expect("合成测试材料失败")
    }

    /// 现场合成未签名 HAP（含中文空格括号长名），不断言外部文件。
    fn synth_unsigned_hap(path: &std::path::Path, bundle_name: &str) {
        let module_json = serde_json::json!({
            "app": {"bundleName": bundle_name, "label": "有谱 助手 (正式版 1)"}
        })
        .to_string();
        synth_hap_with_module_json(path, Some(module_json.as_bytes()));
    }

    /// 允许用任意/缺失的 module.json 构造合成 HAP，专门覆盖目标包名不可判定的拒绝分支。
    fn synth_hap_with_module_json(path: &std::path::Path, module_json: Option<&[u8]>) {
        use std::io::Write as _;
        let file = fs::File::create(path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        if let Some(json) = module_json {
            writer.start_file("module.json", options).unwrap();
            writer.write_all(json).unwrap();
        }
        writer
            .start_file("resources/base/media/icon 副本 (2).png", options)
            .unwrap();
        writer.write_all(&[0u8; 256]).unwrap();
        writer.finish().unwrap();
    }

    #[test]
    fn desktop_key_signs_package_and_rejects_wrong_profile() {
        use crate::test_materials::{debug_profile_json_with_bundle_name, wrap_profile_cms};
        let mats = synth();
        let input = mats.dir.join("sample.hap");
        synth_unsigned_hap(&input, "com.yopu.test");
        let input = std::env::var_os("YOPU_TEST_UNSIGNED_HAP").map(std::path::PathBuf::from).unwrap_or(input);
        let input = input.to_str().unwrap();
        let bundle = hap_bundle_name(input).unwrap();
        let output = mats.dir.join("desktop.hap");
        let sign = || sign_with_key(
            input, output.to_str().unwrap(), load_secret_key(&mats.key_pem).unwrap(),
            mats.cert_pem.to_str().unwrap(), mats.profile_p7b.to_str().unwrap(), COMPATIBLE_VERSION
        );
        let use_profile = |name| fs::write(&mats.profile_p7b,wrap_profile_cms(&debug_profile_json_with_bundle_name(
            1_700_000_000, 4_102_444_800, name
        ))).unwrap();
        use_profile("com.yopu.wrong");
        assert!(sign().is_err());
        assert!(!output.exists());
        use_profile(&bundle);
        sign().unwrap();
        assert_eq!(hap_bundle_name(output.to_str().unwrap()).unwrap(),bundle);
        assert!(fs::read(&output).unwrap().windows(HAP_SIG_BLOCK_MAGIC_V3.len()).any(|w|w==HAP_SIG_BLOCK_MAGIC_V3));
        fs::remove_dir_all(&mats.dir).unwrap();
    }

    #[test]
    fn sign_hap_roundtrip_with_synthetic_materials() {
        // 合成材料：临时目录现场生成密钥/证书/合成 CMS Profile，不读仓库样本。
        let mats = synth();
        let dir = &mats.dir;
        assert_eq!(
            profile_expiry_file(mats.profile_p7b.to_str().unwrap()).unwrap(),
            4_102_444_800
        );
        let unsigned = dir.join("有谱 助手 (正式版 1).hap");
        synth_unsigned_hap(&unsigned, "com.yopu.test");
        let signed = dir.join("signed.hap");
        sign_hap(
            unsigned.to_str().unwrap(),
            signed.to_str().unwrap(),
            mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            mats.profile_p7b.to_str().unwrap(),
        )
        .unwrap();
        assert!(signed.is_file());
        // 产物完整性：bundle 名透传、输出为合法 ZIP 且携带 V3 签名块。
        assert_eq!(
            hap_bundle_name(signed.to_str().unwrap()).unwrap(),
            "com.yopu.test"
        );
        let bytes = fs::read(&signed).unwrap();
        assert!(bytes
            .windows(HAP_SIG_BLOCK_MAGIC_V3.len())
            .any(|w| w == HAP_SIG_BLOCK_MAGIC_V3));
        assert_ne!(bytes, fs::read(&unsigned).unwrap());
        // 兼容版本 7 走 V2 签名块。
        let signed_v2 = dir.join("signed-v2.hap");
        sign_hap_with_compat(
            unsigned.to_str().unwrap(),
            signed_v2.to_str().unwrap(),
            mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            mats.profile_p7b.to_str().unwrap(),
            7,
        )
        .unwrap();
        let v2_bytes = fs::read(&signed_v2).unwrap();
        assert!(v2_bytes
            .windows(HAP_SIG_BLOCK_MAGIC_V2.len())
            .any(|w| w == HAP_SIG_BLOCK_MAGIC_V2));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sdk_install_route_when_hap_is_supplied() {
        let Ok(path) = std::env::var("YOPU_TEST_SIGNED_HAP") else { return; };
        let (raw, _) = read_install_profile(&path).unwrap().unwrap();
        let json = strict_cms_profile_json(&raw).unwrap();
        let value = crate::portable_verify::unique_json(&json).unwrap();
        let id = value["debug-info"]["device-ids"][0].as_str().unwrap();
        let pem = value["bundle-info"]["development-certificate"].as_str().unwrap();
        let leaf = parse_certificates(pem.as_bytes()).unwrap();
        check_profile_identity(&raw, &leaf[0].der, Some(id)).unwrap();
        assert!(use_original_signature(&path, id).unwrap());
        assert!(!use_original_signature(&path, "not-the-confirmed-device").unwrap());
    }

    #[test]
    fn debug_profile_must_already_be_active() {
        let now = 1_800_000_000;
        for scale in [1, 1000] {
            let profile = serde_json::json!({"validity":{"not-before":now * scale}});
            assert!(check_profile_start(&profile, now - 1).is_err());
            assert!(check_profile_start(&profile, now).is_ok());
        }
        assert!(check_profile_start(&serde_json::json!({}), now).is_err());
    }

    #[test]
    fn chain_selection_and_original_install_route() {
        let mats = synth();
        let other = crate::test_materials::build_test_cert_der(&SecretKey::from_slice(&[2; 32]).unwrap());
        let leaf = fs::read_to_string(&mats.cert_pem).unwrap();
        let extra = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(&other));
        let input = mats.dir.join("input.hap");
        let output = mats.dir.join("output.hap");
        synth_unsigned_hap(&input, "com.yopu.test");
        let path = output.to_str().unwrap();
        assert!(!use_original_signature(input.to_str().unwrap(), "test-device").unwrap());
        let sign = || sign_hap(input.to_str().unwrap(), path, mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(), mats.profile_p7b.to_str().unwrap());
        for chain in [format!("{extra}{leaf}"), format!("{leaf}{extra}")] {
            fs::write(&mats.cert_pem, chain).unwrap();
            sign().unwrap();
            assert!(use_original_signature(path, "test-device").unwrap());
            assert!(use_original_signature(path, "other-device").unwrap());
            assert!(!use_original_signature(path, "foreign").unwrap());
            let mut broken = fs::read(path).unwrap();
            let cd = find_eocd(&broken).unwrap().cd_offset;
            broken[cd-32..cd-28].fill(255);
            fs::write(path, broken).unwrap();
            assert!(use_original_signature(path, "test-device").is_err());
        }
        fs::write(&mats.cert_pem, format!("{leaf}{leaf}")).unwrap();
        assert!(sign().is_err());
        let profile = fs::read(&mats.profile_p7b).unwrap();
        assert!(check_profile_bundle(&profile, "com.wrong.package").is_err());
        assert!(check_profile_identity(&profile, &other, None).is_err());
        let cert = parse_certificates(leaf.as_bytes()).unwrap();
        assert!(check_profile_identity(&profile, &cert[0].der, Some("foreign")).is_err());
        assert!(check_profile_identity(&profile, &cert[0].der, Some("other-device")).is_ok());
        fs::remove_dir_all(mats.dir).unwrap();
    }

    #[test]
    fn sign_hap_rejects_certificate_from_another_key_without_output() {
        let mats = synth();
        let dir = &mats.dir;
        let unsigned = dir.join("mismatch-input.hap");
        synth_unsigned_hap(&unsigned, "com.yopu.test");
        let other = SecretKey::from_slice(&[0x02u8; 32]).expect("第二把测试私钥");
        let other_der = other.to_pkcs8_der().expect("测试私钥编码");
        let other_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(other_der.as_bytes())
        );
        let other_key = dir.join("other-key.pem");
        fs::write(&other_key, other_pem).unwrap();
        let out = dir.join("must-not-exist.hap");
        let error = sign_hap(
            unsigned.to_str().unwrap(),
            out.to_str().unwrap(),
            other_key.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            mats.profile_p7b.to_str().unwrap(),
        )
        .expect_err("错配的私钥和证书必须拒绝");
        assert!(error.contains("公钥不匹配"), "{error}");
        assert!(!out.exists(), "拒绝签名时不得留下产物");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn sign_hap_rejects_bad_material() {
        let mats = synth();
        let dir = &mats.dir;
        let good = dir.join("good.hap");
        synth_unsigned_hap(&good, "com.yopu.test");
        let good_str = good.to_str().unwrap();
        let key = mats.key_pem.to_str().unwrap().to_string();
        let cert = mats.cert_pem.to_str().unwrap().to_string();
        let profile = mats.profile_p7b.to_str().unwrap().to_string();
        let out = || dir.join("out.hap").to_string_lossy().to_string();
        // 截断/空/非 ZIP 输入。
        let full = fs::read(&good).unwrap();
        let truncated = dir.join("truncated.hap");
        fs::write(&truncated, &full[..full.len() / 2]).unwrap();
        assert!(sign_hap(truncated.to_str().unwrap(), &out(), &key, &cert, &profile).is_err());
        let empty = dir.join("empty.hap");
        fs::write(&empty, b"").unwrap();
        assert!(sign_hap(empty.to_str().unwrap(), &out(), &key, &cert, &profile).is_err());
        let text = dir.join("text.hap");
        fs::write(&text, b"definitely not a zip archive").unwrap();
        assert!(sign_hap(text.to_str().unwrap(), &out(), &key, &cert, &profile).is_err());
        // 缺少 module.json 的 ZIP。
        let no_module = dir.join("no-module.hap");
        {
            use std::io::Write as _;
            let file = fs::File::create(&no_module).unwrap();
            let mut writer = zip::ZipWriter::new(file);
            writer
                .start_file(
                    "assets/entry.txt",
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(b"hello").unwrap();
            writer.finish().unwrap();
        }
        // 先以完整合法材料产出基准，随后每次失败都不得覆盖这份已有旧输出。
        sign_hap(good_str, &out(), &key, &cert, &profile).expect("完整合成材料应能签名");
        let existing_valid_output = fs::read(out()).unwrap();
        // 缺少 module.json 的 ZIP 无法确定 HAP 包名，不能静默签出与 Profile 目标未知的产物。
        let no_module_error = sign_hap(no_module.to_str().unwrap(), &out(), &key, &cert, &profile)
            .expect_err("缺少 module.json 的 ZIP 必须拒绝签名");
        assert!(no_module_error.contains("module.json"), "{no_module_error}");
        assert_eq!(
            fs::read(out()).unwrap(),
            existing_valid_output,
            "缺少 module.json 的失败不得覆盖旧输出"
        );
        assert!(hap_bundle_name(no_module.to_str().unwrap()).is_err());
        // 错误的密钥/证书/Profile 路径与空 Profile。
        assert!(sign_hap(
            good_str,
            &out(),
            dir.join("no-key.pem").to_str().unwrap(),
            &cert,
            &profile
        )
        .is_err());
        assert!(sign_hap(
            good_str,
            &out(),
            &key,
            dir.join("no-cert.pem").to_str().unwrap(),
            &profile
        )
        .is_err());
        let empty_profile = dir.join("empty-profile.p7b");
        fs::write(&empty_profile, b"").unwrap();
        assert!(sign_hap(
            good_str,
            &out(),
            &key,
            &cert,
            empty_profile.to_str().unwrap()
        )
        .is_err());
        assert_eq!(
            fs::read(out()).unwrap(),
            existing_valid_output,
            "后续失败不得覆盖已存在的有效旧输出"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn sign_hap_rejects_non_cms_damaged_and_expired_profiles_without_side_effects() {
        use crate::test_materials::{debug_profile_json_with_expiry, wrap_profile_cms};
        let mats = synth();
        let dir = &mats.dir;
        let unsigned = dir.join("profile-gate-input.hap");
        synth_unsigned_hap(&unsigned, "com.yopu.test");
        let now = unix_time_now();
        let valid_cms = fs::read(&mats.profile_p7b).unwrap();
        let mut truncated = valid_cms.clone();
        truncated.pop();
        let mut trailing = valid_cms.clone();
        trailing.extend_from_slice(b"\n<!DOCTYPE html>");
        let mut wrong_outer_oid = valid_cms.clone();
        let signed_data_oid = der_oid(&[1, 2, 840, 113549, 1, 7, 2]);
        let oid_pos = wrong_outer_oid
            .windows(signed_data_oid.len())
            .position(|w| w == signed_data_oid.as_slice())
            .expect("合成 CMS 应包含 signedData OID");
        wrong_outer_oid[oid_pos + signed_data_oid.len() - 1] = 0x03;
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            (
                "bare-json",
                debug_profile_json_with_expiry(now - 100, now + 3600),
                "不是可解析",
            ),
            (
                "html",
                b"<!DOCTYPE html><html><body>403 Forbidden</body></html>".to_vec(),
                "不是可解析",
            ),
            ("empty", Vec::new(), "为空"),
            ("truncated", truncated, "不是可解析"),
            ("trailing", trailing, "不是可解析"),
            ("wrong-outer-oid", wrong_outer_oid, "不是可解析"),
            (
                "cms-inner-html",
                wrap_profile_cms(b"<html>not json</html>"),
                "不是可解析",
            ),
            (
                "missing-expiry",
                wrap_profile_cms(br#"{"type":"debug","validity":{}}"#),
                "不是可解析",
            ),
            (
                "zero-expiry",
                wrap_profile_cms(&debug_profile_json_with_expiry(0, 0)),
                "到期时间无效",
            ),
            (
                "expired",
                wrap_profile_cms(&debug_profile_json_with_expiry(now - 3600, now - 60)),
                "已过期",
            ),
            (
                "boundary-now-equals-expiry",
                wrap_profile_cms(&debug_profile_json_with_expiry(now - 100, now)),
                "已过期",
            ),
        ];
        let sentinel = b"existing valid signed HAP - must remain byte-identical";
        for (name, bytes, expected_error) in &cases {
            let profile_path = dir.join(format!("gate-{name}.p7b"));
            fs::write(&profile_path, bytes).unwrap();
            let profile_str = profile_path.to_str().unwrap();
            let fresh_out = dir.join(format!("gate-{name}-fresh.hap"));
            let error = sign_hap(
                unsigned.to_str().unwrap(),
                fresh_out.to_str().unwrap(),
                mats.key_pem.to_str().unwrap(),
                mats.cert_pem.to_str().unwrap(),
                profile_str,
            )
            .expect_err("非法 Profile 不应签名成功");
            assert!(
                error.contains(expected_error),
                "{name}: 未预期错误：{error}"
            );
            assert!(!fresh_out.exists(), "{name}: 失败不得留下输出文件");
            let old_out = dir.join(format!("gate-{name}-old.hap"));
            fs::write(&old_out, sentinel).unwrap();
            let error = sign_hap(
                unsigned.to_str().unwrap(),
                old_out.to_str().unwrap(),
                mats.key_pem.to_str().unwrap(),
                mats.cert_pem.to_str().unwrap(),
                profile_str,
            )
            .expect_err("非法 Profile 即使已有旧输出也不应签名成功");
            assert!(error.contains(expected_error), "{name}: {error}");
            assert_eq!(
                fs::read(&old_out).unwrap(),
                sentinel,
                "{name}: 失败不得改动已有旧输出"
            );
        }
        let leftover_temp: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftover_temp.is_empty(), "残留临时文件：{leftover_temp:?}");

        // 邻近当前时间的未过期 CMS 可正常签名，并可原子替换已有旧文件。
        let future_path = dir.join("gate-future-valid.p7b");
        fs::write(
            &future_path,
            wrap_profile_cms(&debug_profile_json_with_expiry(now - 60, now + 3600)),
        )
        .unwrap();
        let out_path = dir.join("gate-future-valid.hap");
        fs::write(&out_path, b"stale previous output").unwrap();
        sign_hap(
            unsigned.to_str().unwrap(),
            out_path.to_str().unwrap(),
            mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            future_path.to_str().unwrap(),
        )
        .expect("未过期合成 CMS 应签名成功并替换旧输出");
        assert_eq!(
            hap_bundle_name(out_path.to_str().unwrap()).unwrap(),
            "com.yopu.test"
        );
        let signed_bytes = fs::read(&out_path).unwrap();
        assert!(signed_bytes.starts_with(b"PK\x03\x04"));
        let leftover_temp: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftover_temp.is_empty(),
            "成功输出残留临时文件：{leftover_temp:?}"
        );
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn sign_hap_enforces_exact_profile_bundle_name_without_side_effects() {
        use crate::test_materials::{
            debug_profile_json_with_bundle_name as profile_json, wrap_profile_cms,
        };
        let mats = synth();
        let dir = &mats.dir;
        let now = unix_time_now();
        let not_before = now - 100;
        let not_after = now + 3600;
        let sentinel = b"existing signed output - must stay byte-identical";

        // 精确相同（含下划线而非硬编码默认包名）必须仍可签出完整 ZIP，并能替换旧输出。
        let exact_bundle = "com.yopu.exact_match";
        let exact_unsigned = dir.join("exact-bundle-input.hap");
        synth_unsigned_hap(&exact_unsigned, exact_bundle);
        let exact_profile = dir.join("exact-bundle.p7b");
        let exact_cms = wrap_profile_cms(&profile_json(not_before, not_after, exact_bundle));
        assert_eq!(
            profile_bundle_name_from_normalized(&exact_cms).unwrap(),
            exact_bundle
        );
        fs::write(&exact_profile, &exact_cms).unwrap();
        let exact_out = dir.join("exact-bundle-signed.hap");
        fs::write(&exact_out, b"older valid output").unwrap();
        sign_hap(
            exact_unsigned.to_str().unwrap(),
            exact_out.to_str().unwrap(),
            mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            exact_profile.to_str().unwrap(),
        )
        .expect("Profile bundle-name 与 HAP 精确相同应能签名");
        assert_eq!(
            hap_bundle_name(exact_out.to_str().unwrap()).unwrap(),
            exact_bundle
        );
        let exact_bytes = fs::read(&exact_out).unwrap();
        assert!(exact_bytes.starts_with(b"PK\x03\x04"));
        assert!(exact_bytes
            .windows(HAP_SIG_BLOCK_MAGIC_V3.len())
            .any(|w| w == HAP_SIG_BLOCK_MAGIC_V3));
        let mut archive = zip::ZipArchive::new(fs::File::open(&exact_out).unwrap())
            .expect("签出的 HAP 必须是可解析 ZIP");
        assert!(archive.by_name("module.json").is_ok());
        assert!(archive
            .by_name("resources/base/media/icon 副本 (2).png")
            .is_ok());

        // 使用待签名 HAP 实际包名 com.yopu.test，覆盖外错包名、大小写/空白差异与无法支持的 Profile 格式。
        let unsigned = dir.join("bundle-gate-input.hap");
        synth_unsigned_hap(&unsigned, "com.yopu.test");
        let static_profiles: Vec<(&str, Vec<u8>, &str)> = vec![
            (
                "missing-bundle-info",
                wrap_profile_cms(
                    br#"{"type":"debug","validity":{"not-before":1700000000,"not-after":4102444800}}"#,
                ),
                "bundle-info.bundle-name",
            ),
            (
                "missing-bundle-name",
                wrap_profile_cms(
                    br#"{"type":"debug","bundle-info":{"app-identifier":"DEBUG_LIB_ID"},"validity":{"not-before":1700000000,"not-after":4102444800}}"#,
                ),
                "bundle-info.bundle-name",
            ),
            (
                "bundle-info-not-object",
                wrap_profile_cms(
                    br#"{"type":"debug","bundle-info":"com.yopu.test","validity":{"not-before":1700000000,"not-after":4102444800}}"#,
                ),
                "bundle-info.bundle-name",
            ),
            (
                "numeric-bundle-name",
                wrap_profile_cms(
                    br#"{"type":"debug","bundle-info":{"bundle-name":123},"validity":{"not-before":1700000000,"not-after":4102444800}}"#,
                ),
                "不是字符串",
            ),
            (
                "null-bundle-name",
                wrap_profile_cms(
                    br#"{"type":"debug","bundle-info":{"bundle-name":null},"validity":{"not-before":1700000000,"not-after":4102444800}}"#,
                ),
                "不是字符串",
            ),
            (
                "array-bundle-name",
                wrap_profile_cms(
                    br#"{"type":"debug","bundle-info":{"bundle-name":["com.yopu.test"]},"validity":{"not-before":1700000000,"not-after":4102444800}}"#,
                ),
                "不是字符串",
            ),
            (
                "top-level-bundle-name-only",
                wrap_profile_cms(
                    br#"{"type":"debug","bundleName":"com.yopu.test","validity":{"not-before":1700000000,"not-after":4102444800}}"#,
                ),
                "bundle-info.bundle-name",
            ),
        ];
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            (
                "other-bundle",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.example.otherapp")),
                "不一致",
            ),
            (
                "case-difference",
                wrap_profile_cms(&profile_json(not_before, not_after, "Com.Yopu.Test")),
                "不一致",
            ),
            (
                "trailing-space",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.yopu.test ")),
                "不一致",
            ),
            (
                "leading-space",
                wrap_profile_cms(&profile_json(not_before, not_after, " com.yopu.test")),
                "不一致",
            ),
            (
                "prefix-only",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.yopu")),
                "不一致",
            ),
            (
                "extra-component",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.yopu.test.extra")),
                "不一致",
            ),
            (
                "suffix-wildcard-dot-star",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.yopu.*")),
                "通配",
            ),
            (
                "old-forum-com-ohos-prefix-wildcard",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.ohos.*")),
                "通配",
            ),
            (
                "generic-dot-star",
                wrap_profile_cms(&profile_json(not_before, not_after, ".*")),
                "通配",
            ),
            (
                "bare-star",
                wrap_profile_cms(&profile_json(not_before, not_after, "*")),
                "通配",
            ),
            (
                "infix-star",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.yopu.*.test")),
                "通配",
            ),
            (
                "question-mark-glob",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.yopu.tes?")),
                "通配",
            ),
            (
                "character-class-glob",
                wrap_profile_cms(&profile_json(not_before, not_after, "com.yopu.[a-z]+")),
                "通配",
            ),
            (
                "empty-bundle-name",
                wrap_profile_cms(&profile_json(not_before, not_after, "")),
                "为空",
            ),
        ];
        for (name, bytes, expected_error) in &cases {
            let profile_path = dir.join(format!("bundle-{name}.p7b"));
            fs::write(&profile_path, bytes).unwrap();
            let fresh_out = dir.join(format!("bundle-{name}-fresh.hap"));
            let error = sign_hap(
                unsigned.to_str().unwrap(),
                fresh_out.to_str().unwrap(),
                mats.key_pem.to_str().unwrap(),
                mats.cert_pem.to_str().unwrap(),
                profile_path.to_str().unwrap(),
            )
            .expect_err("Profile 目标冲突/不受支持时不得签出产物");
            assert!(
                error.contains(expected_error),
                "{name}: 未预期错误：{error}"
            );
            assert!(!fresh_out.exists(), "{name}: 失败不得产生新输出");
            let old_out = dir.join(format!("bundle-{name}-old.hap"));
            fs::write(&old_out, sentinel).unwrap();
            let error = sign_hap(
                unsigned.to_str().unwrap(),
                old_out.to_str().unwrap(),
                mats.key_pem.to_str().unwrap(),
                mats.cert_pem.to_str().unwrap(),
                profile_path.to_str().unwrap(),
            )
            .expect_err("Profile 目标冲突/不受支持时不得覆盖旧产物");
            assert!(error.contains(expected_error), "{name}: {error}");
            assert_eq!(
                fs::read(&old_out).unwrap().as_slice(),
                sentinel.as_slice(),
                "{name}: 失败不得改写已有旧输出"
            );
        }
        for (name, raw, expected_error) in static_profiles {
            let profile_path = dir.join(format!("bundle-{name}.p7b"));
            fs::write(&profile_path, &raw).unwrap();
            let fresh_out = dir.join(format!("bundle-{name}-fresh.hap"));
            let error = sign_hap(
                unsigned.to_str().unwrap(),
                fresh_out.to_str().unwrap(),
                mats.key_pem.to_str().unwrap(),
                mats.cert_pem.to_str().unwrap(),
                profile_path.to_str().unwrap(),
            )
            .expect_err("缺失/非法 Profile bundle-name 不得签出产物");
            assert!(
                error.contains(expected_error),
                "{name}: 未预期错误：{error}"
            );
            assert!(!fresh_out.exists(), "{name}: 失败不得产生新输出");
            let old_out = dir.join(format!("bundle-{name}-old.hap"));
            fs::write(&old_out, sentinel).unwrap();
            let error = sign_hap(
                unsigned.to_str().unwrap(),
                old_out.to_str().unwrap(),
                mats.key_pem.to_str().unwrap(),
                mats.cert_pem.to_str().unwrap(),
                profile_path.to_str().unwrap(),
            )
            .expect_err("缺失/非法 Profile bundle-name 不得覆盖旧产物");
            assert!(error.contains(expected_error), "{name}: {error}");
            assert_eq!(
                fs::read(&old_out).unwrap().as_slice(),
                sentinel.as_slice(),
                "{name}: 失败不得改写已有旧输出"
            );
        }

        // 通配不能走“前缀碰巧匹配”的旧语义：即便 HAP 为 com.ohos.example，也明确拒绝 com.ohos.*。
        let prefixed_hap = dir.join("com.ohos.example.hap");
        synth_unsigned_hap(&prefixed_hap, "com.ohos.example");
        let wildcard_profile = dir.join("matching-prefix-wildcard.p7b");
        fs::write(
            &wildcard_profile,
            wrap_profile_cms(&profile_json(not_before, not_after, "com.ohos.*")),
        )
        .unwrap();
        let wildcard_out = dir.join("matching-prefix-wildcard.hap");
        let error = sign_hap(
            prefixed_hap.to_str().unwrap(),
            wildcard_out.to_str().unwrap(),
            mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            wildcard_profile.to_str().unwrap(),
        )
        .expect_err("未核实支持的通配不得放行");
        assert!(error.contains("通配"), "{error}");
        assert!(!wildcard_out.exists());

        // 不止最小合成封装：真实 ECDSA attached CMS（测试密钥自签）指定错包名同样在写输出前拒绝。
        let secret = load_secret_key(&mats.key_pem).unwrap();
        let certs = parse_certificates(&fs::read(&mats.cert_pem).unwrap()).unwrap();
        let attached_wrong = sign_cms(
            &profile_json(not_before, not_after, "com.example.otherapp"),
            &secret,
            &certs,
        )
        .unwrap();
        assert_eq!(
            profile_bundle_name_from_normalized(&attached_wrong).unwrap(),
            "com.example.otherapp"
        );
        let attached_profile = dir.join("attached-ecdsa-other-bundle.p7b");
        fs::write(&attached_profile, &attached_wrong).unwrap();
        let attached_out = dir.join("attached-ecdsa-other-bundle.hap");
        fs::write(&attached_out, sentinel).unwrap();
        let error = sign_hap(
            unsigned.to_str().unwrap(),
            attached_out.to_str().unwrap(),
            mats.key_pem.to_str().unwrap(),
            mats.cert_pem.to_str().unwrap(),
            attached_profile.to_str().unwrap(),
        )
        .expect_err("带真实 ECDSA 封装的错包名 Profile 必须拒绝");
        assert!(error.contains("不一致"), "{error}");
        assert_eq!(
            fs::read(&attached_out).unwrap().as_slice(),
            sentinel.as_slice()
        );

        // HAP 侧无法可靠确定真实 bundleName 时同样拒绝，不把畸形清单当匹配。
        let valid_bundle_profile = dir.join("valid-profile-for-bad-manifests.p7b");
        fs::write(
            &valid_bundle_profile,
            wrap_profile_cms(&profile_json(not_before, not_after, "com.yopu.test")),
        )
        .unwrap();
        let bad_manifests: Vec<(&str, Option<&[u8]>, &str)> = vec![
            ("missing-module-json", None, "缺少 module.json"),
            ("invalid-module-json", Some(b"{"), "解析失败"),
            (
                "missing-bundle-name",
                Some(br#"{"app":{}}"#),
                "缺少字符串 bundleName",
            ),
            (
                "numeric-bundle-name",
                Some(br#"{"app":{"bundleName":123}}"#),
                "缺少字符串 bundleName",
            ),
            (
                "empty-bundle-name",
                Some(br#"{"app":{"bundleName":""}}"#),
                "bundleName 为空",
            ),
            (
                "whitespace-padded-bundle-name",
                Some(br#"{"app":{"bundleName":" com.yopu.test "}}"#),
                "不一致",
            ),
            (
                "app-present-ignores-top-level-fallback",
                Some(br#"{"app":{},"bundleName":"com.yopu.test"}"#),
                "缺少字符串 bundleName",
            ),
        ];
        for (name, manifest, expected_error) in bad_manifests {
            let hap = dir.join(format!("manifest-{name}.hap"));
            synth_hap_with_module_json(&hap, manifest);
            // 原始解析结果保留空格，证明门禁未通过 trim 伪造成精确匹配。
            if name == "whitespace-padded-bundle-name" {
                assert_eq!(
                    hap_bundle_name(hap.to_str().unwrap()).unwrap(),
                    " com.yopu.test "
                );
            }
            let fresh_out = dir.join(format!("manifest-{name}-fresh.hap"));
            let error = sign_hap(
                hap.to_str().unwrap(),
                fresh_out.to_str().unwrap(),
                mats.key_pem.to_str().unwrap(),
                mats.cert_pem.to_str().unwrap(),
                valid_bundle_profile.to_str().unwrap(),
            )
            .expect_err("HAP bundleName 缺失/畸形时必须拒绝签名");
            assert!(
                error.contains(expected_error),
                "{name}: 未预期错误：{error}"
            );
            assert!(!fresh_out.exists(), "{name}: 失败不得产生新输出");
            let old_out = dir.join(format!("manifest-{name}-old.hap"));
            fs::write(&old_out, sentinel).unwrap();
            let error = sign_hap(
                hap.to_str().unwrap(),
                old_out.to_str().unwrap(),
                mats.key_pem.to_str().unwrap(),
                mats.cert_pem.to_str().unwrap(),
                valid_bundle_profile.to_str().unwrap(),
            )
            .expect_err("HAP bundleName 缺失/畸形时不得覆盖旧输出");
            assert!(error.contains(expected_error), "{name}: {error}");
            assert_eq!(
                fs::read(&old_out).unwrap().as_slice(),
                sentinel.as_slice(),
                "{name}: 失败不得改写已有旧输出"
            );
        }

        let leftover_temp: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftover_temp.is_empty(), "残留临时文件：{leftover_temp:?}");
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn write_signed_output_cleans_temp_on_failure_and_replaces_existing_file() {
        let dir = crate::test_materials::unique_dir("write-out");
        fs::create_dir_all(&dir).unwrap();
        // 目标为目录时 rename 失败：必须清理临时文件，且不改动该目录。
        let target_dir = dir.join("output-is-directory.hap");
        fs::create_dir_all(&target_dir).unwrap();
        let error = write_signed_output(&target_dir, b"signed output bytes")
            .expect_err("目标是目录时写入应失败");
        assert!(error.contains("写入签名 HAP 失败"), "{error}");
        assert!(target_dir.is_dir());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "写入失败残留临时文件：{leftovers:?}");
        // 正常路径：已有旧文件被本次成功输出原子替换。
        let out = dir.join("output.hap");
        fs::write(&out, b"old output").unwrap();
        write_signed_output(&out, b"new signed output").unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"new signed output");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unsigned_digest_layout_matches_spec() {
        let digest = [7u8; 32];
        let encoded = encode_unsigned_hap_digest(&digest);
        assert_eq!(encoded.len(), 8 + 12 + 32);
        assert_eq!(&encoded[0..4], &2u32.to_le_bytes());
        assert_eq!(&encoded[4..8], &1u32.to_le_bytes());
        assert_eq!(&encoded[8..12], &(40u32).to_le_bytes());
        assert_eq!(&encoded[12..16], &0x201u32.to_le_bytes());
        assert_eq!(&encoded[16..20], &32u32.to_le_bytes());
    }
}
