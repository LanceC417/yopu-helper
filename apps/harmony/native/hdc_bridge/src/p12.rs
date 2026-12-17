//! 纯 Rust PKCS#12（.p12 / .pfx）导入：校验口令并提取 PKCS#8 私钥与 X.509 证书。
//!
//! 仅支持本项目签名路径需要的格式：PBES2（PBKDF2-HMAC-SHA1/256/384/512 +
//! AES-128/192/256-CBC），以及未加密的 keyBag / certBag。DevEco Studio 与
//! hap-sign-tool 导出的签名 p12 均使用该格式；不支持的老式 RC2/3DES 包会
//! 给出明确错误提示。

use aes::{Aes128, Aes192, Aes256};
use base64::Engine;
use block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use std::fs;
use std::path::Path;

const OID_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 1];
const OID_ENCRYPTED_DATA: &[u32] = &[1, 2, 840, 113549, 1, 7, 6];
const OID_PBES2: &[u32] = &[1, 2, 840, 113549, 1, 5, 13];
const OID_PBKDF2: &[u32] = &[1, 2, 840, 113549, 1, 5, 12];
const OID_KEY_BAG: &[u32] = &[1, 2, 840, 113549, 1, 12, 10, 1, 1];
const OID_SHROUDED_KEY_BAG: &[u32] = &[1, 2, 840, 113549, 1, 12, 10, 1, 2];
const OID_CERT_BAG: &[u32] = &[1, 2, 840, 113549, 1, 12, 10, 1, 3];
const OID_PRF_SHA1: &[u32] = &[1, 2, 840, 113549, 2, 7];
const OID_PRF_SHA256: &[u32] = &[1, 2, 840, 113549, 2, 9];
const OID_PRF_SHA384: &[u32] = &[1, 2, 840, 113549, 2, 10];
const OID_PRF_SHA512: &[u32] = &[1, 2, 840, 113549, 2, 11];
const OID_AES128_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 2];
const OID_AES192_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 22];
const OID_AES256_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];

#[derive(Debug, Clone)]
struct Node<'a> {
    tag: u8,
    raw: &'a [u8],
    content: &'a [u8],
}

fn read_node(data: &[u8], offset: usize) -> Result<(Node<'_>, usize), String> {
    if offset + 2 > data.len() {
        return Err(format!(
            "PKCS#12 DER 数据不完整 (offset {offset}, len {})",
            data.len()
        ));
    }
    let tag = data[offset];
    let first = data[offset + 1] as usize;
    let (len, header_len) = if first < 0x80 {
        (first, 2)
    } else {
        let count = first & 0x7f;
        if count == 0 || count > 4 || offset + 2 + count > data.len() {
            return Err("PKCS#12 DER 长度无效".into());
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | data[offset + 2 + i] as usize;
        }
        (len, 2 + count)
    };
    let start = offset
        .checked_add(header_len)
        .ok_or_else(|| "PKCS#12 DER 长度溢出".to_string())?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| "PKCS#12 DER 长度溢出".to_string())?;
    if end > data.len() {
        return Err("PKCS#12 DER 越界".into());
    }
    Ok((
        Node {
            tag,
            raw: &data[offset..end],
            content: &data[start..end],
        },
        end,
    ))
}

fn children<'a>(node: &Node<'a>) -> Result<Vec<Node<'a>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < node.content.len() {
        let (child, next) = read_node(node.content, pos)?;
        out.push(child);
        pos = next;
    }
    Ok(out)
}

fn decode_oid(node: &Node<'_>) -> Result<Vec<u32>, String> {
    if node.tag != 0x06 || node.content.is_empty() {
        return Err("PKCS#12 OID 格式无效".into());
    }
    let first = node.content[0] as u32;
    let mut arcs = vec![(first / 40).min(2), first % 40];
    let mut value: u32 = 0;
    let mut in_arc = false;
    for &byte in &node.content[1..] {
        value = value
            .checked_shl(7)
            .ok_or_else(|| "PKCS#12 OID 过长".to_string())?
            | (byte & 0x7f) as u32;
        if byte & 0x80 == 0 {
            arcs.push(value);
            value = 0;
            in_arc = false;
        } else {
            in_arc = true;
        }
    }
    if in_arc {
        return Err("PKCS#12 OID 截断".into());
    }
    Ok(arcs)
}

fn decode_uint(node: &Node<'_>) -> Result<u64, String> {
    if node.tag != 0x02 || node.content.is_empty() || node.content.len() > 8 {
        return Err("PKCS#12 整数格式无效".into());
    }
    let mut value = 0u64;
    for &b in node.content {
        value = (value << 8) | b as u64;
    }
    Ok(value)
}

fn explicit_inner<'a>(node: &Node<'a>, label: &str) -> Result<Node<'a>, String> {
    if node.tag != 0xa0 {
        return Err(format!("PKCS#12 {label} 缺少显式标签"));
    }
    let (inner, _) = read_node(node.content, 0)?;
    Ok(inner)
}

fn octets(node: &Node<'_>, label: &str) -> Result<Vec<u8>, String> {
    match node.tag {
        0x04 | 0x80 => Ok(node.content.to_vec()),
        0xa0 => {
            let kids = children(node)?;
            if kids.len() == 1 && (kids[0].tag == 0x04 || kids[0].tag == 0x80) {
                return Ok(kids[0].content.to_vec());
            }
            let mut out = Vec::new();
            for kid in kids {
                if kid.tag != 0x04 {
                    return Err(format!("PKCS#12 {label} 不是 OCTET STRING"));
                }
                out.extend_from_slice(&kid.content);
            }
            if out.is_empty() {
                Err(format!("PKCS#12 {label} 为空"))
            } else {
                Ok(out)
            }
        }
        _ => Err(format!("PKCS#12 {label} 格式无效")),
    }
}

#[derive(Clone, Copy)]
enum Prf {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy)]
enum CipherKind {
    Aes128,
    Aes192,
    Aes256,
}

struct Pbes2 {
    salt: Vec<u8>,
    iterations: u32,
    prf: Prf,
    cipher: CipherKind,
    iv: Vec<u8>,
}

fn parse_pbes2(alg: &Node<'_>) -> Result<Pbes2, String> {
    if alg.tag != 0x30 {
        return Err("PKCS#12 算法标识格式无效".into());
    }
    let alg_fields = children(alg)?;
    let oid = alg_fields
        .first()
        .ok_or_else(|| "PKCS#12 缺少算法 OID".to_string())?;
    let oid = decode_oid(oid)?;
    if oid != OID_PBES2 {
        return Err(
            "不支持的 PKCS#12 加密算法（仅支持 PBES2 + AES-CBC；请使用 DevEco Studio 或 hap-sign-tool 重新导出 p12）".into(),
        );
    }
    let params = alg_fields
        .get(1)
        .ok_or_else(|| "PKCS#12 缺少 PBES2 参数".to_string())?;
    let param_fields = children(params)?;
    let kdf = param_fields
        .first()
        .ok_or_else(|| "PKCS#12 缺少 KDF 参数".to_string())?;
    let enc = param_fields
        .get(1)
        .ok_or_else(|| "PKCS#12 缺少加密方案".to_string())?;
    let kdf_fields = children(kdf)?;
    let kdf_oid = decode_oid(
        kdf_fields
            .first()
            .ok_or_else(|| "PKCS#12 缺少 KDF OID".to_string())?,
    )?;
    if kdf_oid != OID_PBKDF2 {
        return Err("PKCS#12 KDF 不是 PBKDF2".into());
    }
    let kdf_params = kdf_fields
        .get(1)
        .ok_or_else(|| "PKCS#12 缺少 PBKDF2 参数".to_string())?;
    let kdf_param_fields = children(kdf_params)?;
    let salt = octets(
        kdf_param_fields
            .first()
            .ok_or_else(|| "PKCS#12 缺少 salt".to_string())?,
        "salt",
    )?;
    let iterations = decode_uint(
        kdf_param_fields
            .get(1)
            .ok_or_else(|| "PKCS#12 缺少迭代次数".to_string())?,
    )? as u32;
    if iterations == 0 || iterations > 10_000_000 {
        return Err("PKCS#12 迭代次数异常".into());
    }
    let mut prf = Prf::Sha1;
    if let Some(prf_node) = kdf_param_fields.iter().skip(2).find(|n| n.tag == 0x30) {
        let prf_fields = children(prf_node)?;
        let prf_oid = decode_oid(
            prf_fields
                .first()
                .ok_or_else(|| "PKCS#12 缺少 PRF OID".to_string())?,
        )?;
        prf = if prf_oid == OID_PRF_SHA1 {
            Prf::Sha1
        } else if prf_oid == OID_PRF_SHA256 {
            Prf::Sha256
        } else if prf_oid == OID_PRF_SHA384 {
            Prf::Sha384
        } else if prf_oid == OID_PRF_SHA512 {
            Prf::Sha512
        } else {
            return Err("不支持的 PKCS#12 PBKDF2 PRF".into());
        };
    }
    let enc_fields = children(enc)?;
    let enc_oid = decode_oid(
        enc_fields
            .first()
            .ok_or_else(|| "PKCS#12 缺少加密算法 OID".to_string())?,
    )?;
    let cipher = if enc_oid == OID_AES128_CBC {
        CipherKind::Aes128
    } else if enc_oid == OID_AES192_CBC {
        CipherKind::Aes192
    } else if enc_oid == OID_AES256_CBC {
        CipherKind::Aes256
    } else {
        return Err("不支持的 PKCS#12 加密算法（仅支持 AES-128/192/256-CBC）".into());
    };
    let iv = octets(
        enc_fields
            .get(1)
            .ok_or_else(|| "PKCS#12 缺少 IV".to_string())?,
        "IV",
    )?;
    Ok(Pbes2 {
        salt,
        iterations,
        prf,
        cipher,
        iv,
    })
}

fn prf_mac(prf: Prf, key: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    macro_rules! mac_with {
        ($hash:ty) => {{
            let mut mac = <Hmac<$hash>>::new_from_slice(key)
                .map_err(|_| "PKCS#12 HMAC 密钥无效".to_string())?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }};
    }
    match prf {
        Prf::Sha1 => mac_with!(Sha1),
        Prf::Sha256 => mac_with!(Sha256),
        Prf::Sha384 => mac_with!(Sha384),
        Prf::Sha512 => mac_with!(Sha512),
    }
}

fn pbkdf2(
    prf: Prf,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Result<Vec<u8>, String> {
    let hash_len = match prf {
        Prf::Sha1 => 20,
        Prf::Sha256 => 32,
        Prf::Sha384 => 48,
        Prf::Sha512 => 64,
    };
    let blocks = key_len.div_ceil(hash_len);
    let mut out = Vec::with_capacity(blocks * hash_len);
    for block in 1..=blocks {
        let mut input = Vec::with_capacity(salt.len() + 4);
        input.extend_from_slice(salt);
        input.extend_from_slice(&(block as u32).to_be_bytes());
        let mut u = prf_mac(prf, password, &input)?;
        let mut t = u.clone();
        for _ in 1..iterations {
            u = prf_mac(prf, password, &u)?;
            for (dst, src) in t.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(key_len);
    Ok(out)
}

fn password_candidates(password: &str) -> Vec<Vec<u8>> {
    let mut out = vec![password.as_bytes().to_vec()];
    let mut bmp = Vec::with_capacity(password.len() * 2 + 2);
    for unit in password.encode_utf16() {
        bmp.extend_from_slice(&unit.to_be_bytes());
    }
    out.push({
        let mut with_nul = bmp.clone();
        with_nul.extend_from_slice(&[0, 0]);
        with_nul
    });
    out.push(bmp);
    out
}

fn aes_decrypt(cipher: CipherKind, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    if iv.len() != 16 {
        return Err("PKCS#12 IV 长度无效".into());
    }
    let mut buf = data.to_vec();
    let plain = match cipher {
        CipherKind::Aes128 => {
            if key.len() != 16 {
                return Err("PKCS#12 AES-128 密钥长度无效".into());
            }
            let dec = cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
                .map_err(|_| "PKCS#12 密钥初始化失败".to_string())?;
            dec.decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| "PKCS#12 口令错误或数据损坏".to_string())?
                .to_vec()
        }
        CipherKind::Aes192 => {
            if key.len() != 24 {
                return Err("PKCS#12 AES-192 密钥长度无效".into());
            }
            let dec = cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
                .map_err(|_| "PKCS#12 密钥初始化失败".to_string())?;
            dec.decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| "PKCS#12 口令错误或数据损坏".to_string())?
                .to_vec()
        }
        CipherKind::Aes256 => {
            if key.len() != 32 {
                return Err("PKCS#12 AES-256 密钥长度无效".into());
            }
            let dec = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|_| "PKCS#12 密钥初始化失败".to_string())?;
            dec.decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| "PKCS#12 口令错误或数据损坏".to_string())?
                .to_vec()
        }
    };
    Ok(plain)
}

fn decrypt_pbes2(alg: &Node<'_>, data: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let params = parse_pbes2(alg)?;
    let key_len = match params.cipher {
        CipherKind::Aes128 => 16,
        CipherKind::Aes192 => 24,
        CipherKind::Aes256 => 32,
    };
    let mut last_err = "PKCS#12 解密失败".to_string();
    for candidate in password_candidates(password) {
        match pbkdf2(
            params.prf,
            &candidate,
            &params.salt,
            params.iterations,
            key_len,
        )
        .and_then(|key| aes_decrypt(params.cipher, &key, &params.iv, data))
        {
            Ok(plain) => return Ok(plain),
            Err(err) => last_err = err,
        }
    }
    Err(format!("PKCS#12 解密失败（请检查口令）：{last_err}"))
}

fn decrypt_encrypted_content_info(
    alg: &Node<'_>,
    encrypted: &Node<'_>,
    password: &str,
) -> Result<Vec<u8>, String> {
    let ciphertext = octets(encrypted, "encryptedContent")?;
    decrypt_pbes2(alg, &ciphertext, password)
}

fn decrypt_content_info(node: &Node<'_>, password: &str) -> Result<(Vec<u32>, Vec<u8>), String> {
    let fields = children(node)?;
    let content_type = decode_oid(
        fields
            .first()
            .ok_or_else(|| "PKCS#12 ContentInfo 缺少类型".to_string())?,
    )?;
    let content = fields
        .get(1)
        .ok_or_else(|| "PKCS#12 ContentInfo 缺少内容".to_string())?;
    let inner = explicit_inner(content, "ContentInfo 内容")?;
    if content_type == OID_DATA {
        return Ok((content_type, octets(&inner, "data")?));
    }
    if content_type == OID_ENCRYPTED_DATA {
        if inner.tag != 0x30 {
            return Err("PKCS#12 EncryptedData 格式无效".into());
        }
        let ed_fields = children(&inner)?;
        let eci = ed_fields
            .get(1)
            .ok_or_else(|| "PKCS#12 EncryptedData 缺少 encryptedContentInfo".to_string())?;
        let eci_fields = children(eci)?;
        let alg = eci_fields
            .get(1)
            .ok_or_else(|| "PKCS#12 缺少加密算法".to_string())?;
        let encrypted = eci_fields
            .get(2)
            .ok_or_else(|| "PKCS#12 缺少加密内容".to_string())?;
        let plain = decrypt_encrypted_content_info(alg, encrypted, password)?;
        return Ok((content_type, plain));
    }
    Err("PKCS#12 包含不支持的内容类型".into())
}

fn decrypt_encrypted_private_key(
    alg: &Node<'_>,
    encrypted: &Node<'_>,
    password: &str,
) -> Result<Vec<u8>, String> {
    let data = octets(encrypted, "encryptedData")?;
    decrypt_pbes2(alg, &data, password)
}

fn parse_safe_contents(
    der: &[u8],
    password: &str,
    keys: &mut Vec<Vec<u8>>,
    certs: &mut Vec<Vec<u8>>,
) -> Result<(), String> {
    let (seq, _) = read_node(der, 0)?;
    if seq.tag != 0x30 {
        return Err("PKCS#12 SafeContents 格式无效".into());
    }
    for bag in children(&seq)? {
        if bag.tag != 0x30 {
            continue;
        }
        let fields = children(&bag)?;
        let bag_id = decode_oid(
            fields
                .first()
                .ok_or_else(|| "PKCS#12 SafeBag 缺少类型".to_string())?,
        )?;
        let value = fields
            .get(1)
            .ok_or_else(|| "PKCS#12 SafeBag 缺少内容".to_string())?;
        let inner = explicit_inner(value, "SafeBag 内容")?;
        if bag_id == OID_KEY_BAG {
            keys.push(inner.raw.to_vec());
        } else if bag_id == OID_SHROUDED_KEY_BAG {
            if inner.tag != 0x30 {
                return Err("PKCS#12 加密私钥格式无效".into());
            }
            let k_fields = children(&inner)?;
            let alg = k_fields
                .first()
                .ok_or_else(|| "PKCS#12 加密私钥缺少算法".to_string())?;
            let data = k_fields
                .get(1)
                .ok_or_else(|| "PKCS#12 加密私钥缺少密文".to_string())?;
            keys.push(decrypt_encrypted_private_key(alg, data, password)?);
        } else if bag_id == OID_CERT_BAG {
            if inner.tag != 0x30 {
                return Err("PKCS#12 证书格式无效".into());
            }
            let c_fields = children(&inner)?;
            let cert_value = c_fields
                .get(1)
                .ok_or_else(|| "PKCS#12 证书缺少内容".to_string())?;
            let cert_inner = explicit_inner(cert_value, "证书内容")?;
            certs.push(octets(&cert_inner, "证书")?);
        }
    }
    Ok(())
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

pub fn import_p12(
    p12_path: &str,
    password: &str,
    key_out: &str,
    cert_out: &str,
) -> Result<(), String> {
    let raw = fs::read(p12_path).map_err(|e| format!("读取 p12 文件失败：{e}"))?;
    if raw.len() < 32 || raw.len() > 16 * 1024 * 1024 {
        return Err("p12 文件大小异常".into());
    }
    let (pfx, _) = read_node(&raw, 0)?;
    if pfx.tag != 0x30 {
        return Err("不是有效的 PKCS#12 文件".into());
    }
    let pfx_fields = children(&pfx)?;
    if pfx_fields.len() < 2 {
        return Err("PKCS#12 文件结构不完整".into());
    }
    let auth_safe = pfx_fields
        .get(1)
        .ok_or_else(|| "PKCS#12 缺少 authSafe".to_string())?;
    let (_, auth_safe_bytes) = decrypt_content_info(auth_safe, password)?;
    let (auth_seq, _) = read_node(&auth_safe_bytes, 0)?;
    if auth_seq.tag != 0x30 {
        return Err("PKCS#12 authSafe 内容格式无效".into());
    }
    let mut keys = Vec::new();
    let mut certs = Vec::new();
    for content_info in children(&auth_seq)? {
        let (kind, bytes) = decrypt_content_info(&content_info, password)?;
        if kind == OID_DATA || kind == OID_ENCRYPTED_DATA {
            parse_safe_contents(&bytes, password, &mut keys, &mut certs)?;
        }
    }
    let key = keys
        .into_iter()
        .next()
        .ok_or_else(|| "p12 中没有找到私钥，请确认文件是签名密钥库".to_string())?;
    if certs.is_empty() {
        return Err("p12 中没有找到证书，请同时提供 .cer 证书文件或重新导出完整 p12".into());
    }
    if let Some(parent) = Path::new(key_out).parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建密钥目录失败：{e}"))?;
    }
    if let Some(parent) = Path::new(cert_out).parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建证书目录失败：{e}"))?;
    }
    fs::write(key_out, pem_encode("PRIVATE KEY", &key))
        .map_err(|e| format!("保存私钥失败：{e}"))?;
    let mut cert_pem = String::new();
    for cert in &certs {
        cert_pem.push_str(&pem_encode("CERTIFICATE", cert));
    }
    fs::write(cert_out, cert_pem).map_err(|e| format!("保存证书失败：{e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_matches_rfc6070_sha1_vector() {
        let out = pbkdf2(Prf::Sha1, b"password", b"salt", 1, 20).unwrap();
        assert_eq!(
            out,
            vec![
                0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9, 0xb5, 0x24, 0xaf, 0x60,
                0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6
            ]
        );
    }

    #[test]
    fn password_candidates_include_bmpstring() {
        let list = password_candidates("ab");
        assert_eq!(list[0], b"ab");
        assert_eq!(list[1], vec![0, b'a', 0, b'b', 0, 0]);
    }

    /// 现场合成样本（临时目录，确定性、自包含；不读仓库样本文件）。
    fn synth() -> crate::test_materials::TestMaterialPaths {
        let dir = crate::test_materials::unique_dir("p12");
        crate::test_materials::write_all(&dir).expect("合成测试材料失败")
    }

    fn pem_der(pem_text: &str, label: &str) -> Vec<u8> {
        let begin = format!("-----BEGIN {label}-----");
        let end = format!("-----END {label}-----");
        let start = pem_text.find(&begin).unwrap() + begin.len();
        let stop = pem_text.find(&end).unwrap();
        let clean: String = pem_text[start..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        base64::engine::general_purpose::STANDARD
            .decode(clean)
            .unwrap()
    }

    #[test]
    fn import_p12_roundtrip_with_generated_material() {
        // 合成材料：临时目录现场生成（PBES2/AES-256-CBC），不读仓库样本。
        let mats = synth();
        let key = mats.dir.join("out-key.pem");
        let cert = mats.dir.join("out-cert.pem");
        import_p12(
            mats.p12.to_str().unwrap(),
            crate::test_materials::TEST_P12_PASSWORD,
            key.to_str().unwrap(),
            cert.to_str().unwrap(),
        )
        .unwrap();
        let key_pem = fs::read_to_string(&key).unwrap();
        let cert_pem = fs::read_to_string(&cert).unwrap();
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(cert_pem.contains("BEGIN CERTIFICATE"));
        // 产物完整性：导出的 DER 与合成原文逐字节一致。
        let expected = crate::test_materials::generate_bytes();
        assert_eq!(pem_der(&key_pem, "PRIVATE KEY"), expected.key_der);
        assert_eq!(pem_der(&cert_pem, "CERTIFICATE"), expected.cert_der);
        // 确定性：二次生成字节一致。
        let again_dir = crate::test_materials::unique_dir("p12-determinism");
        let again = crate::test_materials::write_all(&again_dir).expect("合成测试材料失败");
        assert_eq!(fs::read(&mats.p12).unwrap(), fs::read(&again.p12).unwrap());
        assert_eq!(
            fs::read_to_string(&mats.key_pem).unwrap(),
            fs::read_to_string(&again.key_pem).unwrap()
        );
        std::fs::remove_dir_all(&mats.dir).ok();
        std::fs::remove_dir_all(&again_dir).ok();
    }

    #[test]
    fn synth_crypto_matches_independent_vectors() {
        // 合成 writer 的派生/加密与外部实现一致（已知答案，防漂移）。
        // PBKDF2 参考值来自 Python hashlib.pbkdf2_hmac，AES 参考值来自
        // `openssl enc -aes-256-cbc`（同密钥/IV/明文逐字节比对过）。
        // 口令取原始字节，与 openssl pkcs12 -export 行为一致。
        let pw = b"yopu-test-p12";
        let salt = b"YOPU-TEST-SALT-00";
        let key = crate::test_materials::pbkdf2_hmac_sha256_pub(pw, salt, 2048, 32);
        let expected_key: [u8; 32] = [
            0x73, 0x1e, 0x4b, 0xd7, 0xe1, 0xa2, 0x42, 0xc6, 0x09, 0x5d, 0xf8, 0x03, 0xb9, 0x0e,
            0x58, 0xd9, 0x14, 0x19, 0x82, 0x6d, 0xeb, 0xb0, 0x73, 0x96, 0x06, 0xa8, 0x65, 0x2b,
            0x1f, 0xaf, 0xd8, 0x4c,
        ];
        assert_eq!(key, expected_key.to_vec());
        // 导入侧同一份 PBKDF2 实现也必须一致（双实现互锁）。
        let from_importer = pbkdf2(Prf::Sha256, pw, salt, 2048, 32).unwrap();
        assert_eq!(from_importer, key);
        let pt = b"hello world test!!!hello world test!!!";
        let ct = crate::test_materials::aes_cbc_encrypt_pub(&key, b"YOPU-TEST-IV-000", pt);
        let expected_ct: [u8; 48] = [
            0x6c, 0xe9, 0x3e, 0xa9, 0xe3, 0x6a, 0x76, 0x90, 0x5e, 0x98, 0x5d, 0x83, 0x08, 0x5d,
            0x7f, 0x6f, 0x09, 0x0a, 0xf4, 0xad, 0xdc, 0xdd, 0x08, 0x1c, 0x4f, 0xca, 0xf0, 0xd8,
            0x88, 0x6e, 0xeb, 0xde, 0xef, 0x03, 0x95, 0x49, 0x43, 0x62, 0xd2, 0x3e, 0x44, 0x68,
            0xb4, 0xe4, 0xe9, 0x97, 0xeb, 0x8a,
        ];
        assert_eq!(ct, expected_ct.to_vec());
    }

    #[test]
    fn import_p12_rejects_bad_material() {
        let mats = synth();
        let dir = &mats.dir;
        let key = dir.join("key.pem");
        let cert = dir.join("cert.pem");
        let key_str = key.to_str().unwrap();
        let cert_str = cert.to_str().unwrap();
        let good = mats.p12.to_str().unwrap();
        let password = crate::test_materials::TEST_P12_PASSWORD;
        // 错误口令。
        assert!(import_p12(good, "wrong-password", key_str, cert_str).is_err());
        // 截断的 P12。
        let full = fs::read(good).unwrap();
        let truncated = dir.join("truncated.p12");
        fs::write(&truncated, &full[..full.len() / 2]).unwrap();
        assert!(import_p12(truncated.to_str().unwrap(), password, key_str, cert_str).is_err());
        // 空文件与非 P12 文本。
        let empty = dir.join("empty.p12");
        fs::write(&empty, b"").unwrap();
        assert!(import_p12(empty.to_str().unwrap(), password, key_str, cert_str).is_err());
        let text = dir.join("text.p12");
        fs::write(&text, b"not a p12 file at all").unwrap();
        assert!(import_p12(text.to_str().unwrap(), password, key_str, cert_str).is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
