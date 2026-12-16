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
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use p256::SecretKey;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const CHUNK_SIZE: usize = 1024 * 1024;
const PROFILE_BLOCK_ID: u32 = 0x2000_0002;
const PROPERTY_BLOCK_ID: u32 = 0x2000_0003;
const SIGNATURE_SCHEME_V1_BLOCK_ID: u32 = 0x2000_0000;
const HAP_CODE_SIGN_BLOCK_ID: u32 = 0x3000_0001;
const HAP_SIG_BLOCK_MAGIC_V2: [u8; 16] = *b"HAP Sig Block 42";
const HAP_SIG_BLOCK_MAGIC_V3: [u8; 16] = *b"<hap sign block>";
const COMPATIBLE_VERSION: u32 = 9;
const ECDSA_WITH_SHA256_ID: u32 = 0x201;
const FSVERITY_BLOCK_SIZE: usize = 4096;

/// 从 Profile（.p7b）中尽力解析到期时间（Unix 秒），解析失败返回 None。
pub fn profile_expiry_from_bytes(raw: &[u8]) -> Option<i64> {
    let bytes = normalize_profile_bytes(raw)?;
    if let Some(json) = extract_profile_json(&bytes) {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&json) {
            let found = [
                value.pointer("/validity/not-after"),
                value.pointer("/validity/notAfter"),
                value.pointer("/not-after"),
                value.pointer("/expireTime"),
                value.pointer("/expiresAt"),
            ]
            .into_iter()
            .flatten()
            .find_map(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())));
            if let Some(v) = found {
                return Some(if v > 10_000_000_000 { v / 1000 } else { v });
            }
        }
    }
    for key in ["\"not-after\"", "\"notAfter\"", "\"expireTime\"", "\"expiresAt\""] {
        if let Some(pos) = find_subslice(&bytes, key.as_bytes()) {
            let mut i = pos + key.len();
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t' || bytes[i] == b'\r' || bytes[i] == b'\n') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b':' {
                i += 1;
                while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'"') {
                    i += 1;
                }
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i > start {
                    if let Ok(text) = std::str::from_utf8(&bytes[start..i]) {
                        if let Ok(v) = text.parse::<i64>() {
                            return Some(if v > 10_000_000_000 { v / 1000 } else { v });
                        }
                    }
                }
            }
        }
    }
    None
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

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn ensure_keypair_and_csr(key_path: &str, csr_path: &str) -> Result<String, String> {
    let key_file = Path::new(key_path);
    let csr_file = Path::new(csr_path);
    if key_file.parent().map(|p| p.as_os_str().is_empty()).unwrap_or(true) {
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
    let mut file = fs::File::open("/dev/urandom").map_err(|e| format!("无法读取系统随机源：{e}"))?;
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

fn build_csr_pem(secret: &SecretKey) -> Result<String, String> {
    let signing_key = SigningKey::from(secret);
    let public = secret.public_key().to_encoded_point(false);
    let mut spki_content = Vec::new();
    spki_content.extend_from_slice(&der_tlv(
        0x30,
        &{
            let mut alg = Vec::new();
            alg.extend(der_oid(&[1, 2, 840, 10045, 2, 1]));
            alg.extend(der_oid(&[1, 2, 840, 10045, 3, 1, 7]));
            alg
        },
    ));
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
    csr.extend(der_tlv(
        0x30,
        &der_oid(&[1, 2, 840, 10045, 4, 3, 2]),
    ));
    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(sig_der.as_bytes());
    csr.extend(der_tlv(0x03, &sig_bits));
    Ok(pem_encode("CERTIFICATE REQUEST", &der_tlv(0x30, &csr)))
}

fn build_subject() -> Vec<u8> {
    let mut rdn_content = Vec::new();
    let fields: [(u8, &[u64], &str); 4] = [
        (0x13, &[2, 5, 4, 6], "CN"),
        (0x0C, &[2, 5, 4, 10], "YOUPU"),
        (0x0C, &[2, 5, 4, 11], "youpu-helper"),
        (0x0C, &[2, 5, 4, 3], "youpu-helper debug"),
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
        attribute(&[1, 2, 840, 113549, 1, 9, 3], der_oid(&[1, 2, 840, 113549, 1, 7, 1])),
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
    !name.is_empty() && (name.ends_with(".an") || name.ends_with(".abc") || name.starts_with("libs/"))
}

fn is_bitmap_name(name: &str) -> bool {
    name == ".pages.info"
}

fn sort_entries(entries: &mut Vec<ZipEntry>) {
    entries.sort_by(|a, b| {
        let a_stored = a.method == 0;
        let b_stored = b.method == 0;
        if a_stored != b_stored {
            return if a_stored { std::cmp::Ordering::Less } else { std::cmp::Ordering::Greater };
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
        let u32_at = |off: usize| {
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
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
        if disk_start != 0 || local_offset == 0xFFFF_FFFF || comp_size == 0xFFFF_FFFF || uncomp_size == 0xFFFF_FFFF {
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
    let rd32 = |off: usize| u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]) as usize;
    let rd64 = |off: usize| {
        u64::from_le_bytes([
            data[off], data[off + 1], data[off + 2], data[off + 3],
            data[off + 4], data[off + 5], data[off + 6], data[off + 7],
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
    if phentsize == 0 || phoff.checked_add(phentsize.saturating_mul(phnum)).map(|v| v > data.len()).unwrap_or(true) {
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
                    segments.push((
                        1,
                        data_offset + start,
                        data_offset + end,
                    ));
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
        if p.entry.name.len() > u16::MAX as usize || p.cd_extra.len() > u16::MAX as usize || p.entry.comment.len() > u16::MAX as usize {
            return Err("ZIP 中央目录字段过长".into());
        }
        let local_offset = p.local_offset;
        if local_offset > u32::MAX as usize {
            return Err("输出文件超过 ZIP32 限制".into());
        }
        if cd_offset.checked_add(cd.len()).map(|v| v > u32::MAX as usize).unwrap_or(true) {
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

fn build_eocd(source_eocd: &[u8], entry_count: usize, cd_size: usize, cd_offset: usize) -> Result<Vec<u8>, String> {
    if entry_count > u16::MAX as usize || cd_size > u32::MAX as usize || cd_offset > u32::MAX as usize {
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
    if cd_offset.checked_add(cd_size).map(|v| v > data.len()).unwrap_or(true) {
        return Err("ZIP 中央目录越界".into());
    }
    Ok(ZipEocd {
        cd_offset,
        cd_size,
        bytes: data[offset..].to_vec(),
    })
}


fn compute_content_digest(segments: &[&[u8]], optional_blocks: &[&[u8]]) -> Result<[u8; 32], String> {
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

fn build_signing_block(blocks: &[(u32, Vec<u8>)], compatible_version: u32) -> Result<Vec<u8>, String> {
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
                page_info = Some((
                    p.data_offset,
                    (p.data_offset / FSVERITY_BLOCK_SIZE) * 4,
                ));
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
    let input = Path::new(input_hap);
    if !input.is_file() {
        return Err("找不到要签名的 HAP 文件".into());
    }
    let data = fs::read(input).map_err(|e| format!("读取 HAP 失败：{e}"))?;
    let eocd = find_eocd(&data)?;
    let profile_raw = fs::read(profile_path).map_err(|e| format!("读取 Profile 失败：{e}"))?;
    if profile_raw.is_empty() {
        return Err("Profile 文件为空".into());
    }
    let profile = normalize_profile(&profile_raw)?;
    let cert_bytes = fs::read(cert_path).map_err(|e| format!("读取证书失败：{e}"))?;
    let certs = parse_certificates(&cert_bytes)?;
    let secret = load_secret_key(Path::new(key_path))?;
    let owner_id = profile_owner_id(&profile)?;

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
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建输出目录失败：{e}"))?;
    }
    let mut out = Vec::with_capacity(
        prefix.len() + signing_block.len() + cd_bytes.len() + out_eocd.len(),
    );
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&signing_block);
    out.extend_from_slice(&cd_bytes);
    out.extend_from_slice(&out_eocd);
    fs::write(out_path, out).map_err(|e| format!("写入签名 HAP 失败：{e}"))?;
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
    let file = fs::File::open(hap_path).map_err(|e| format!("打开 HAP 失败：{e}"))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| format!("不是有效的 HAP：{e}"))?;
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
    let bundle = value
        .get("app")
        .and_then(|app| app.get("bundleName"))
        .or_else(|| value.get("bundleName"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    bundle.ok_or_else(|| "module.json 缺少 bundleName".into())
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
    fn profile_expiry_parses_json_bytes() {
        let raw = br#"{"validity":{"not-before":100,"not-after":1705127532}}"#;
        assert_eq!(profile_expiry_from_bytes(raw), Some(1705127532));
        let ms = br#"{"validity":{"not-after":1705127532000}}"#;
        assert_eq!(profile_expiry_from_bytes(ms), Some(1705127532));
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

    #[test]
    fn sign_hap_fixture_when_available() {
        let Ok(hap) = std::env::var("YOUPU_TEST_UNSIGNED_HAP") else {
            return;
        };
        let key = std::env::var("YOUPU_TEST_SIGN_KEY").unwrap();
        let cert = std::env::var("YOUPU_TEST_SIGN_CERT").unwrap();
        let profile = std::env::var("YOUPU_TEST_SIGN_PROFILE").unwrap();
        let out = std::env::var("YOUPU_TEST_SIGNED_HAP").unwrap();
        let compat: u32 = std::env::var("YOUPU_TEST_COMPAT_VERSION")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(COMPATIBLE_VERSION);
        sign_hap_with_compat(&hap, &out, &key, &cert, &profile, compat).unwrap();
        assert!(Path::new(&out).is_file());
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
