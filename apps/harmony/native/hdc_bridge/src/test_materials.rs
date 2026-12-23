//! 测试初始化用的合成签名材料：确定性、自包含，不依赖维护者真实密钥。
//!
//! 背景（P1-2）：测试曾依赖仓库外（.gitignore 忽略）的样本文件，干净检出下
//! 因缺样本失败。本模块在临时目录现场生成一次性合成样本：固定测试向量私钥
//! （非真实凭据）→ 自签 X.509 证书 → PBES2/AES-256-CBC PKCS#12 → debug
//! Profile JSON → 合成 CMS SignedData 封装（.p7b）。只用本 crate 已有依赖，
//! ECDSA 取 RFC6979 确定性 nonce，盐/IV/迭代次数固定，同一工具链下字节级可重复。
//! 合成 CMS 仅用于结构/到期往返测试，不是官方签发的可信 Profile。

use aes::Aes256;
use base64::Engine;
use cbc::cipher::{block_padding, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use p256::ecdsa::{signature::Signer, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::EncodePrivateKey;
use p256::SecretKey;
use sha2::Sha256;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// 合成 P12 口令（测试专用，与真实凭据无关）。
pub(crate) const TEST_P12_PASSWORD: &str = "yopu-test-p12";

/// 固定测试向量私钥标量（小于曲线阶、非零；仅测试用，不是真实密钥）。
const TEST_SCALAR: [u8; 32] = [
    0x3f, 0x7a, 0x2c, 0x91, 0x5d, 0xe4, 0x0b, 0x88, 0x13, 0x6f, 0xc9, 0x27, 0x4a, 0xb1, 0x5e, 0xd3,
    0x09, 0x71, 0x44, 0xaa, 0xc6, 0x2e, 0x8b, 0x07, 0x53, 0xdd, 0x19, 0xf0, 0x36, 0x62, 0x9c, 0x4e,
];

const TEST_CN: &str = "yopu-test-sign";
const P12_SALT: &[u8] = b"YOPU-TEST-SALT-00";
const P12_IV: &[u8] = b"YOPU-TEST-IV-000";
const P12_ITERATIONS: u32 = 2048;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 并行测试互不干扰的唯一临时目录。
pub(crate) fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "yopu-synth-{}-{}-{}-{}",
        std::process::id(),
        tag,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        DIR_COUNTER.fetch_add(1, Ordering::SeqCst),
    ));
    std::fs::create_dir_all(&dir).expect("创建合成材料临时目录失败");
    dir
}

pub(crate) struct TestMaterialPaths {
    pub dir: PathBuf,
    pub key_pem: PathBuf,
    pub cert_pem: PathBuf,
    pub p12: PathBuf,
    pub profile_p7b: PathBuf,
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::new();
        let mut rest = len;
        while rest > 0 {
            bytes.push((rest & 0xff) as u8);
            rest >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(&bytes);
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn der_integer(value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut rest = value;
    while rest > 0 {
        bytes.push((rest & 0xff) as u8);
        rest >>= 8;
    }
    if bytes.is_empty() {
        bytes.push(0);
    }
    bytes.reverse();
    if bytes[0] & 0x80 != 0 {
        bytes.insert(0, 0);
    }
    tlv(0x02, &bytes)
}

fn oid_body(arcs: &[u32]) -> Vec<u8> {
    let mut out = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut stack = Vec::new();
        let mut rest = arc;
        loop {
            stack.push((rest & 0x7f) as u8);
            rest >>= 7;
            if rest == 0 {
                break;
            }
        }
        while stack.len() > 1 {
            out.push(stack.pop().unwrap() | 0x80);
        }
        out.push(stack.pop().unwrap());
    }
    out
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    tlv(0x06, &oid_body(arcs))
}

fn test_secret() -> SecretKey {
    SecretKey::from_slice(&TEST_SCALAR).expect("固定测试向量私钥无效")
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
/// 自签测试证书 DER：结构真实（v3/TBS/有效期/SPKI/真实 ECDSA 签名），
/// 且满足签名流水线 parse_certificates 的解析要求。
pub(crate) fn build_test_cert_der(secret: &SecretKey) -> Vec<u8> {
    let point = secret.public_key().to_encoded_point(false);
    let ec_alg = {
        let mut content = der_oid(&[1, 2, 840, 10045, 2, 1]);
        content.extend_from_slice(&der_oid(&[1, 2, 840, 10045, 3, 1, 7]));
        tlv(0x30, &content)
    };
    let mut bit_string = vec![0x00];
    bit_string.extend_from_slice(point.as_bytes());
    let mut spki_content = ec_alg;
    spki_content.extend_from_slice(&tlv(0x03, &bit_string));
    let spki = tlv(0x30, &spki_content);
    let atv = {
        let mut content = der_oid(&[2, 5, 4, 3]);
        content.extend_from_slice(&tlv(0x0c, TEST_CN.as_bytes()));
        tlv(0x30, &content)
    };
    let name = tlv(0x30, &tlv(0x31, &atv));
    let sig_alg = {
        let mut content = der_oid(&[1, 2, 840, 10045, 4, 3, 2]);
        content.extend_from_slice(&tlv(0x05, &[]));
        tlv(0x30, &content)
    };
    let mut validity_content = tlv(0x17, b"260101000000Z");
    validity_content.extend_from_slice(&tlv(0x17, b"490101000000Z"));
    let validity = tlv(0x30, &validity_content);
    let mut tbs_content = tlv(0xa0, &tlv(0x02, &[0x02]));
    tbs_content.extend_from_slice(&der_integer(1));
    tbs_content.extend_from_slice(&sig_alg);
    tbs_content.extend_from_slice(&name);
    tbs_content.extend_from_slice(&validity);
    tbs_content.extend_from_slice(&name);
    tbs_content.extend_from_slice(&spki);
    let tbs = tlv(0x30, &tbs_content);
    // RFC6979 确定性签名：同一工具链下字节稳定。
    let signing_key = SigningKey::from(secret);
    let signature: p256::ecdsa::Signature = signing_key.sign(&tbs);
    let sig_der = signature.to_der();
    let mut sig_bits = vec![0x00];
    sig_bits.extend_from_slice(sig_der.as_bytes());
    let mut cert_content = tbs;
    cert_content.extend_from_slice(&sig_alg);
    cert_content.extend_from_slice(&tlv(0x03, &sig_bits));
    tlv(0x30, &cert_content)
}

pub(crate) fn pbkdf2_hmac_sha256_pub(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Vec<u8> {
    pbkdf2_hmac_sha256(password, salt, iterations, key_len)
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len);
    let mut block_no = 1u32;
    while out.len() < key_len {
        let mut mac = Hmac::<Sha256>::new_from_slice(password).expect("HMAC 密钥无效");
        mac.update(salt);
        mac.update(&block_no.to_be_bytes());
        let mut u = mac.finalize().into_bytes().to_vec();
        let mut t = u.clone();
        for _ in 1..iterations {
            let mut again = Hmac::<Sha256>::new_from_slice(password).expect("HMAC 密钥无效");
            again.update(&u);
            u = again.finalize().into_bytes().to_vec();
            for (dst, src) in t.iter_mut().zip(u.iter()) {
                *dst ^= *src;
            }
        }
        out.extend_from_slice(&t);
        block_no += 1;
    }
    out.truncate(key_len);
    out
}

pub(crate) fn aes_cbc_encrypt_pub(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Vec<u8> {
    cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
        .expect("AES 初始化失败")
        .encrypt_padded_vec_mut::<block_padding::Pkcs7>(plaintext)
}

/// PBES2(PBKDF2-HMAC-SHA256 + AES-256-CBC) 加密，返回（算法标识，密文）。
fn pbes2_encrypt(password_bmp: &[u8], plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let key = pbkdf2_hmac_sha256(password_bmp, P12_SALT, P12_ITERATIONS, 32);
    let ciphertext = cbc::Encryptor::<Aes256>::new_from_slices(&key, P12_IV)
        .expect("AES 初始化失败")
        .encrypt_padded_vec_mut::<block_padding::Pkcs7>(plaintext);
    let kdf = {
        let mut params = tlv(0x04, P12_SALT);
        params.extend_from_slice(&der_integer(P12_ITERATIONS as u64));
        let prf = tlv(0x30, &der_oid(&[1, 2, 840, 113549, 2, 9]));
        params.extend_from_slice(&prf);
        let mut content = der_oid(&[1, 2, 840, 113549, 1, 5, 12]);
        content.extend_from_slice(&tlv(0x30, &params));
        tlv(0x30, &content)
    };
    let enc = {
        let mut content = der_oid(&[2, 16, 840, 1, 101, 3, 4, 1, 42]);
        content.extend_from_slice(&tlv(0x04, P12_IV));
        tlv(0x30, &content)
    };
    let mut params = kdf;
    params.extend_from_slice(&enc);
    let mut alg = der_oid(&[1, 2, 840, 113549, 1, 5, 13]);
    alg.extend_from_slice(&tlv(0x30, &params));
    (tlv(0x30, &alg), ciphertext)
}

/// 最小 PKCS#12：DATA SafeContents 分开放（加密私钥包 + 明文证书包），无 MAC
///（导入侧不校验 MAC，只解析 authSafe）。
pub(crate) fn build_test_p12_pub(private_key_info: &[u8], cert_der: &[u8]) -> Vec<u8> {
    build_test_p12(private_key_info, cert_der, TEST_P12_PASSWORD)
}

fn build_test_p12(private_key_info: &[u8], cert_der: &[u8], password: &str) -> Vec<u8> {
    // 与 openssl pkcs12 -export 一致：PBES2 口令取原始字节，不做 BMP 转换。
    let (alg_id, ciphertext) = pbes2_encrypt(password.as_bytes(), private_key_info);
    let mut epki_content = alg_id;
    epki_content.extend_from_slice(&tlv(0x04, &ciphertext));
    let epki = tlv(0x30, &epki_content);
    let key_bag = {
        let mut content = der_oid(&[1, 2, 840, 113549, 1, 12, 10, 1, 2]);
        content.extend_from_slice(&tlv(0xa0, &epki));
        tlv(0x30, &content)
    };
    let cert_bag = {
        let mut value = der_oid(&[1, 2, 840, 113549, 1, 9, 22, 1]);
        value.extend_from_slice(&tlv(0xa0, &tlv(0x04, cert_der)));
        let mut content = der_oid(&[1, 2, 840, 113549, 1, 12, 10, 1, 3]);
        content.extend_from_slice(&tlv(0xa0, &tlv(0x30, &value)));
        tlv(0x30, &content)
    };
    let content_info = |safe_contents: Vec<u8>| {
        let mut content = der_oid(&[1, 2, 840, 113549, 1, 7, 1]);
        content.extend_from_slice(&tlv(0xa0, &tlv(0x04, &safe_contents)));
        tlv(0x30, &content)
    };
    let mut auth_safe = content_info(tlv(0x30, &key_bag));
    auth_safe.extend_from_slice(&content_info(tlv(0x30, &cert_bag)));
    let auth_safe_seq = tlv(0x30, &auth_safe);
    let mut pfx = der_integer(3);
    pfx.extend_from_slice(&content_info(auth_safe_seq));
    tlv(0x30, &pfx)
}

/// 合成 CMS SignedData 外层：把 Profile JSON 作为 attached 内层数据封装。
/// 结构与真实 .p7b 的外层一致，仅用于格式/到期解析测试，不含官方信任链。
pub(crate) fn wrap_profile_cms(json: &[u8]) -> Vec<u8> {
    let encap = tlv(
        0x30,
        &[
            der_oid(&[1, 2, 840, 113549, 1, 7, 1]),
            tlv(0xa0, &tlv(0x04, json)),
        ]
        .concat(),
    );
    let signed_data = tlv(
        0x30,
        &[der_integer(1), tlv(0x31, &[]), encap, tlv(0x31, &[])].concat(),
    );
    tlv(
        0x30,
        &[
            der_oid(&[1, 2, 840, 113549, 1, 7, 2]),
            tlv(0xa0, &signed_data),
        ]
        .concat(),
    )
}

/// 生成指定 bundle-name 与有效期的 debug Profile JSON（供精确匹配、错包名与到期边界用例复用）。
pub(crate) fn debug_profile_json_with_bundle_name(
    not_before: i64,
    not_after: i64,
    bundle_name: &str,
) -> Vec<u8> {
    // 用 serde_json 编码，确保含引号/反斜杠/通配元字符的测试包名仍是合法 JSON 字符串。
    let developer = pem_encode("CERTIFICATE", &build_test_cert_der(&test_secret()));
    serde_json::to_vec(&serde_json::json!({
        "type": "debug",
        "bundle-info": {"app-identifier":"DEBUG_LIB_ID", "bundle-name": bundle_name, "development-certificate": developer},
        "debug-info": {"device-id-type":"udid","device-ids":["test-device", "other-device"]},
        "validity": {"not-before":not_before, "not-after":not_after}
    })).unwrap()
}

/// 生成带默认测试包名（com.yopu.test）的 debug Profile JSON（保留既有调用方）。
pub(crate) fn debug_profile_json_with_expiry(not_before: i64, not_after: i64) -> Vec<u8> {
    debug_profile_json_with_bundle_name(not_before, not_after, "com.yopu.test")
}

fn debug_profile_json() -> Vec<u8> {
    debug_profile_json_with_expiry(1_700_000_000, 4_102_444_800)
}

/// 在 `dir` 下生成全套合成样本并落盘，返回路径。
pub(crate) fn write_all(dir: &Path) -> Result<TestMaterialPaths, String> {
    let secret = test_secret();
    let pkcs8 = secret
        .to_pkcs8_der()
        .map_err(|e| format!("测试私钥编码失败：{e}"))?;
    let key_der = pkcs8.as_bytes().to_vec();
    let cert_der = build_test_cert_der(&secret);
    let p12_der = build_test_p12(&key_der, &cert_der, TEST_P12_PASSWORD);
    let key_pem = dir.join("test-key.pem");
    let cert_pem = dir.join("test-cert.pem");
    let p12 = dir.join("test.p12");
    let profile_p7b = dir.join("test-profile-debug.p7b");
    std::fs::write(&key_pem, pem_encode("PRIVATE KEY", &key_der))
        .map_err(|e| format!("写入测试私钥失败：{e}"))?;
    std::fs::write(&cert_pem, pem_encode("CERTIFICATE", &cert_der))
        .map_err(|e| format!("写入测试证书失败：{e}"))?;
    std::fs::write(&p12, &p12_der).map_err(|e| format!("写入测试 P12 失败：{e}"))?;
    std::fs::write(&profile_p7b, wrap_profile_cms(&debug_profile_json()))
        .map_err(|e| format!("写入测试 Profile 失败：{e}"))?;
    Ok(TestMaterialPaths {
        dir: dir.to_path_buf(),
        key_pem,
        cert_pem,
        p12,
        profile_p7b,
    })
}

/// 合成材料原文（断言导入往返一致性用，不经过文件口令路径）。
pub(crate) struct TestMaterialBytes {
    pub key_der: Vec<u8>,
    pub cert_der: Vec<u8>,
}

pub(crate) fn generate_bytes() -> TestMaterialBytes {
    let secret = test_secret();
    let key_der = secret
        .to_pkcs8_der()
        .expect("测试私钥编码失败")
        .as_bytes()
        .to_vec();
    let cert_der = build_test_cert_der(&secret);
    TestMaterialBytes { key_der, cert_der }
}
