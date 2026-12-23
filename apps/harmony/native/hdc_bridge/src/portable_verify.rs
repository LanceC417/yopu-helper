//! SDK/JDK-free, fail-closed verifier for Huawei AppGallery debug Profiles.
//!
//! Trust policy is deliberately narrower than generic CMS/PKIX: one SHA-256 CMS
//! signer, the official AppGallery debug Profile identity, one signing-service
//! intermediate, and the exact pinned Huawei production root. A root supplied
//! inside the CMS is never promoted to a trust anchor. This is offline signature
//! validation, not an assertion of current online revocation status.
//!
//! Public root and signer policy source (OpenHarmony, Apache-2.0):
//! https://github.com/openharmony/security_appverify/blob/2aad634e874337fbce59687dfde4333e20018989/interfaces/innerkits/appverify/config/trusted_root_ca.json
//! https://github.com/openharmony/security_appverify/blob/2aad634e874337fbce59687dfde4333e20018989/interfaces/innerkits/appverify/config/trusted_apps_sources.json
//! Only the Huawei CBG G2 production root is admitted; OpenHarmony sample/test
//! certificates (whose private keys are public) are intentionally NOT admitted.

use base64::{engine::general_purpose::STANDARD, Engine};
use ring::signature;
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt;
use x509_parser::prelude::*;

const ROOT_B64: &str = concat!(
    "MIICGjCCAaGgAwIBAgIIShhpn519jNAwCgYIKoZIzj0EAwMwUzELMAkGA1UEBhMC",
    "Q04xDzANBgNVBAoMBkh1YXdlaTETMBEGA1UECwwKSHVhd2VpIENCRzEeMBwGA1UE",
    "AwwVSHVhd2VpIENCRyBSb290IENBIEcyMB4XDTIwMDMxNjAzMDQzOVoXDTQ5MDMx",
    "NjAzMDQzOVowUzELMAkGA1UEBhMCQ04xDzANBgNVBAoMBkh1YXdlaTETMBEGA1UE",
    "CwwKSHVhd2VpIENCRzEeMBwGA1UEAwwVSHVhd2VpIENCRyBSb290IENBIEcyMHYw",
    "EAYHKoZIzj0CAQYFK4EEACIDYgAEWidkGnDSOw3/HE2y2GHl+fpWBIa5S+IlnNrs",
    "GUvwC1I2QWvtqCHWmwFlFK95zKXiM8s9yV3VVXh7ivN8ZJO3SC5N1TCrvB2lpHMB",
    "wcz4DA0kgHCMm/wDec6kOHx1xvCRo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T",
    "AQH/BAUwAwEB/zAdBgNVHQ4EFgQUo45a9Vq8cYwqaiVyfkiS4pLcIAAwCgYIKoZI",
    "zj0EAwMDZwAwZAIwMypeB7P0IbY7c6gpWcClhRznOJFj8uavrNu2PIoz9KIqr3jn",
    "BlBHJs0myI7ntYpEAjBbm8eDMZY5zq5iMZUC6H7UzYSix4Uy1YlsLVV738PtKP9h",
    "FTjgDHctXJlC5L7+ZDY="
);
const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1];
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
const SHA256_OID: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, 1];
const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 3];
const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 4];
const SIGNING_TIME: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 5];
const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
const RSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11];
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];

#[derive(Clone, Debug)]
pub struct ProfileExpectation {
    pub bundle_name: String,
    pub device_id: String,
    pub allowed_acls: Vec<String>,
    /// DER leaf matched to the locally held signing key, never an arbitrary chain root.
    pub development_certificate_der: Vec<u8>,
    pub now_unix: i64,
}
#[derive(Clone, Debug)]
pub struct VerifiedDebugProfile {
    pub expires_at: i64,
    pub certificate_not_after: i64,
    /// Authentic signed content. Contains device identifiers; never log this value.
    pub content: Value,
}
pub fn verifier_available() -> bool {
    true
}
fn err(s: &str) -> String {
    format!("Profile verification: {s}")
}

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    raw: &'a [u8],
    body: &'a [u8],
}
fn take(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    if input.len() < 2 || input[0] & 0x1f == 0x1f {
        return Err(err("invalid DER tag"));
    }
    let first = input[1];
    let (n, h) = if first < 128 {
        (first as usize, 2)
    } else {
        let count = (first & 127) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count || input[2] == 0 {
            return Err(err("noncanonical DER length"));
        }
        let n = input[2..2 + count]
            .iter()
            .fold(0usize, |n, b| (n << 8) | *b as usize);
        if n < 128 {
            return Err(err("noncanonical DER length"));
        }
        (n, 2 + count)
    };
    let end = h.checked_add(n).ok_or_else(|| err("DER overflow"))?;
    if end > input.len() {
        return Err(err("truncated DER"));
    }
    Ok((
        Tlv {
            tag: input[0],
            raw: &input[..end],
            body: &input[h..end],
        },
        &input[end..],
    ))
}
fn one(input: &[u8], tag: u8) -> Result<Tlv<'_>, String> {
    let (n, rest) = take(input)?;
    if n.tag != tag || !rest.is_empty() {
        Err(err("unexpected DER structure"))
    } else {
        Ok(n)
    }
}
fn children(n: Tlv<'_>) -> Result<Vec<Tlv<'_>>, String> {
    let mut r = n.body;
    let mut v = vec![];
    while !r.is_empty() {
        if v.len() >= 128 {
            return Err(err("DER item limit"));
        }
        let (n, next) = take(r)?;
        v.push(n);
        r = next;
    }
    Ok(v)
}
fn is_oid(n: Tlv<'_>, oid: &[u8]) -> bool {
    n.tag == 6 && n.body == oid
}
fn algorithm(n: Tlv<'_>, oid: &[u8]) -> bool {
    if n.tag != 0x30 {
        return false;
    }
    let Ok(v) = children(n) else { return false };
    (v.len() == 1 || (v.len() == 2 && v[1].raw == [5, 0])) && is_oid(v[0], oid)
}
fn expect(cond: bool, why: &str) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(err(why))
    }
}
fn der(input: &[u8], label: &str) -> Result<Vec<u8>, String> {
    if input.starts_with(b"-----BEGIN ") {
        let text = std::str::from_utf8(input).map_err(|_| err("invalid PEM"))?;
        let header = format!("-----BEGIN {label}-----");
        let footer = format!("-----END {label}-----");
        let text = text.trim();
        let body = text
            .strip_prefix(&header)
            .and_then(|x| x.strip_suffix(&footer))
            .ok_or_else(|| err("invalid PEM boundary"))?;
        STANDARD
            .decode(
                body.chars()
                    .filter(|x| x.is_ascii_whitespace() == false)
                    .collect::<String>(),
            )
            .map_err(|_| err("invalid PEM base64"))
    } else {
        Ok(input.to_vec())
    }
}
/// Complete DER SubjectPublicKeyInfo, including its SEQUENCE tag and length.
pub fn certificate_spki(raw: &[u8]) -> Result<Vec<u8>, String> {
    Ok(certificate(raw)?.public_key().raw.to_vec())
}

fn certificate(raw: &[u8]) -> Result<X509Certificate<'_>, String> {
    // Check outer DER separately so trailing bytes and BER length tricks fail.
    one(raw, 0x30)?;
    let (rest, c) = X509Certificate::from_der(raw).map_err(|_| err("invalid X509 certificate"))?;
    expect(rest.is_empty(), "certificate trailing bytes")?;
    Ok(c)
}
fn check_certificate(c: &X509Certificate<'_>, now: i64, ca: bool) -> Result<(), String> {
    expect(
        c.signature_algorithm == c.tbs_certificate.signature,
        "certificate signature algorithms disagree",
    )?;
    expect(
        matches!(
            c.signature_algorithm.algorithm.to_id_string().as_str(),
            "1.2.840.10045.4.3.2"
                | "1.2.840.10045.4.3.3"
                | "1.2.840.113549.1.1.11"
                | "1.2.840.113549.1.1.12"
                | "1.2.840.113549.1.1.13"
        ),
        "unsupported certificate signature algorithm",
    )?;
    expect(
        c.validity().not_before.timestamp() <= now && now < c.validity().not_after.timestamp(),
        "certificate outside validity",
    )?;
    let bc = c
        .basic_constraints()
        .map_err(|_| err("duplicate basic constraints"))?;
    expect(
        bc.as_ref().map(|v| v.value.ca).unwrap_or(false) == ca,
        "certificate CA role mismatch",
    )?;
    if ca {
        expect(bc.is_some(), "CA constraints missing")?;
    }
    let ku = c
        .key_usage()
        .map_err(|_| err("duplicate key usage"))?
        .ok_or_else(|| err("key usage missing"))?;
    expect(
        if ca {
            ku.value.key_cert_sign()
        } else {
            ku.value.digital_signature() && !ku.value.key_cert_sign()
        },
        "certificate key usage mismatch",
    )?;
    let mut seen = BTreeSet::new();
    for e in c.extensions() {
        let oid = e.oid.to_id_string();
        expect(seen.insert(oid.clone()), "duplicate certificate extension")?;
        // Unimplemented critical extensions fail closed (including name constraints).
        if e.critical {
            expect(
                matches!(oid.as_str(), "2.5.29.19" | "2.5.29.15"),
                "unsupported critical certificate extension",
            )?;
        }
        expect(
            !matches!(
                e.parsed_extension(),
                x509_parser::extensions::ParsedExtension::ParseError { .. }
            ),
            "malformed certificate extension",
        )?;
    }
    Ok(())
}
fn identity(n: &X509Name<'_>, ou: &str, cn: &str) -> bool {
    let wanted = [
        ("2.5.4.6", "CN"),
        ("2.5.4.10", "Huawei"),
        ("2.5.4.11", ou),
        ("2.5.4.3", cn),
    ];
    let attrs: Vec<_> = n.iter_attributes().collect();
    attrs.len() == 4
        && wanted.iter().all(|(oid, value)| {
            attrs
                .iter()
                .filter(|a| a.attr_type().to_id_string() == *oid && a.as_str().ok() == Some(*value))
                .count()
                == 1
        })
}
fn verify_chain(
    leaf: &X509Certificate<'_>,
    certs: &[X509Certificate<'_>],
    now: i64,
) -> Result<(), String> {
    check_certificate(leaf, now, false)?;
    expect(
        identity(
            leaf.subject(),
            "HOS AppGallery",
            "HOS Profile Management Debug",
        ),
        "signer is not AppGallery debug Profile authority",
    )?;
    let root_der = STANDARD
        .decode(ROOT_B64)
        .map_err(|_| err("built-in trust anchor invalid"))?;
    let root = certificate(&root_der)?;
    check_certificate(&root, now, true)?;
    root.verify_signature(None)
        .map_err(|_| err("built-in root signature failed"))?;
    let issuers: Vec<_> = certs
        .iter()
        .filter(|c| {
            c.subject() == leaf.issuer()
                && identity(
                    c.subject(),
                    "Huawei CBG",
                    "Huawei CBG Software Signing Service CA",
                )
        })
        .collect();
    expect(
        issuers.len() == 1,
        "missing or ambiguous official signing intermediate",
    )?;
    let issuer = issuers[0];
    check_certificate(issuer, now, true)?;
    for c in certs {
        expect(
            c.as_raw() == leaf.as_raw() || c.as_raw() == issuer.as_raw() || c.as_raw() == root_der,
            "unrelated or untrusted certificate in CMS",
        )?;
    }
    let eku = leaf
        .extended_key_usage()
        .map_err(|_| err("invalid Profile signer EKU"))?
        .ok_or_else(|| err("Profile signer EKU missing"))?;
    expect(
        eku.value.code_signing,
        "Profile signer not permitted for code signing",
    )?;
    expect(
        issuer.issuer() == root.subject(),
        "intermediate not issued by pinned root",
    )?;
    issuer
        .verify_signature(Some(root.public_key()))
        .map_err(|_| err("intermediate signature failed"))?;
    leaf.verify_signature(Some(issuer.public_key()))
        .map_err(|_| err("Profile signer certificate signature failed"))?;
    // Both root and intermediate must permit this exact three-certificate path.
    for (c, required) in [(&root, 1), (issuer, 0)] {
        if let Some(b) = c
            .basic_constraints()
            .map_err(|_| err("invalid CA constraints"))?
        {
            if let Some(limit) = b.value.path_len_constraint {
                expect(limit >= required, "CA path length exceeded")?;
            }
        }
    }
    Ok(())
}
fn verify_cms_signature(
    c: &X509Certificate<'_>,
    alg: Tlv<'_>,
    message: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    let spki = c.public_key();
    let key = &spki.subject_public_key.data;
    let algorithm: &dyn signature::VerificationAlgorithm = if algorithm(alg, ECDSA_SHA256) {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|v| v.as_oid().ok())
            .map(|v| v.to_id_string())
            .unwrap_or_default();
        expect(
            spki.algorithm.algorithm.to_id_string() == "1.2.840.10045.2.1",
            "CMS key type mismatch",
        )?;
        match curve.as_str() {
            "1.2.840.10045.3.1.7" => &signature::ECDSA_P256_SHA256_ASN1,
            "1.3.132.0.34" => &signature::ECDSA_P384_SHA256_ASN1,
            _ => return Err(err("unsupported CMS EC curve")),
        }
    } else if algorithm(alg, RSA_SHA256) || algorithm(alg, RSA_ENCRYPTION) {
        expect(
            spki.algorithm.algorithm.to_id_string() == "1.2.840.113549.1.1.1",
            "CMS key type mismatch",
        )?;
        &signature::RSA_PKCS1_2048_8192_SHA256
    } else {
        return Err(err("unsupported CMS signature algorithm"));
    };
    signature::UnparsedPublicKey::new(algorithm, key.as_ref())
        .verify(message, sig)
        .map_err(|_| err("CMS signature invalid"))
}

fn authenticate_profile(raw: &[u8], now: i64) -> Result<Vec<u8>, String> {
    expect(
        !raw.is_empty() && raw.len() <= 1024 * 1024,
        "Profile size limit",
    )?;
    let bytes = if raw.starts_with(b"-----BEGIN CMS-----") {
        der(raw, "CMS")?
    } else {
        der(raw, "PKCS7")?
    };
    let ci = children(one(&bytes, 0x30)?)?;
    expect(
        ci.len() == 2 && is_oid(ci[0], SIGNED_DATA) && ci[1].tag == 0xa0,
        "not CMS SignedData",
    )?;
    let sd = children(one(ci[1].body, 0x30)?)?;
    expect(
        sd.len() == 5
            && sd[0].raw == [2, 1, 1]
            && sd[1].tag == 0x31
            && sd[3].tag == 0xa0
            && sd[4].tag == 0x31,
        "unsupported SignedData form",
    )?;
    let digests = children(sd[1])?;
    expect(
        digests.len() == 1 && algorithm(digests[0], SHA256_OID),
        "unsupported digest algorithms",
    )?;
    let encap = children(sd[2])?;
    expect(
        sd[2].tag == 0x30 && encap.len() == 2 && is_oid(encap[0], DATA) && encap[1].tag == 0xa0,
        "missing embedded Profile",
    )?;
    let content = one(encap[1].body, 4)?.body;
    let cert_nodes = children(sd[3])?;
    expect(
        !cert_nodes.is_empty() && cert_nodes.len() <= 4,
        "certificate count limit",
    )?;
    let certs: Vec<_> = cert_nodes
        .iter()
        .map(|n| certificate(n.raw))
        .collect::<Result<_, _>>()?;
    let mut cert_set = BTreeSet::new();
    for n in &cert_nodes {
        expect(cert_set.insert(n.raw), "duplicate CMS certificate")?;
    }
    let signers = children(sd[4])?;
    expect(
        signers.len() == 1 && signers[0].tag == 0x30,
        "exactly one CMS signer required",
    )?;
    let si = children(signers[0])?;
    expect(
        si.len() == 6
            && si[0].raw == [2, 1, 1]
            && si[1].tag == 0x30
            && algorithm(si[2], SHA256_OID)
            && si[3].tag == 0xa0
            && si[5].tag == 4,
        "unsupported CMS signer",
    )?;
    let sid = children(si[1])?;
    expect(
        sid.len() == 2 && sid[0].tag == 0x30 && sid[1].tag == 2,
        "invalid signer identifier",
    )?;
    let matches: Vec<_> = certs
        .iter()
        .filter(|c| c.issuer().as_raw() == sid[0].raw && c.raw_serial() == sid[1].body)
        .collect();
    expect(
        matches.len() == 1,
        "CMS signer certificate missing or ambiguous",
    )?;
    let leaf = matches[0];
    verify_chain(leaf, &certs, now)?;
    let attrs = children(si[3])?;
    expect(
        (2..=3).contains(&attrs.len()),
        "unsupported signed attributes",
    )?;
    let mut last: Option<&[u8]> = None;
    let mut ct = false;
    let mut md = false;
    let mut time = false;
    for a in attrs {
        expect(
            a.tag == 0x30 && last.map(|l| l < a.raw).unwrap_or(true),
            "noncanonical signed attribute SET",
        )?;
        last = Some(a.raw);
        let f = children(a)?;
        expect(f.len() == 2 && f[1].tag == 0x31, "invalid signed attribute")?;
        let values = children(f[1])?;
        expect(values.len() == 1, "attribute must have one value")?;
        let v = values[0];
        if is_oid(f[0], CONTENT_TYPE) {
            expect(!ct && is_oid(v, DATA), "invalid contentType attribute")?;
            ct = true;
        } else if is_oid(f[0], MESSAGE_DIGEST) {
            expect(
                !md && v.tag == 4 && v.body == Sha256::digest(content).as_slice(),
                "CMS content digest mismatch",
            )?;
            md = true;
        } else if is_oid(f[0], SIGNING_TIME) {
            expect(
                !time && matches!(v.tag, 0x17 | 0x18),
                "invalid signing time",
            )?;
            time = true;
        } else {
            return Err(err("unsupported signed attribute"));
        }
    }
    expect(ct && md, "required signed attributes missing")?;
    let mut signed = si[3].raw.to_vec();
    signed[0] = 0x31;
    verify_cms_signature(leaf, si[4], &signed, si[5].body)?;
    Ok(content.to_vec())
}

/// Validates signature, pinned authority chain, validity, and exact least-privilege
/// bindings. Call with freshly queried device identity and the locally key-matched
/// DER certificate, not values echoed by the download worker.
pub fn verify_debug_profile(
    raw: &[u8],
    expected: &ProfileExpectation,
) -> Result<VerifiedDebugProfile, String> {
    expect(
        !expected.bundle_name.is_empty() && !expected.device_id.is_empty() && expected.now_unix > 0,
        "missing local expectation",
    )?;
    let json = authenticate_profile(raw, expected.now_unix)?;
    let content = unique_json(&json)?;
    check_profile_bindings(content, expected)
}
fn check_profile_bindings(
    content: Value,
    expected: &ProfileExpectation,
) -> Result<VerifiedDebugProfile, String> {
    expect(
        content.get("type").and_then(Value::as_str) == Some("debug"),
        "not a debug Profile",
    )?;
    expect(
        content
            .pointer("/bundle-info/bundle-name")
            .and_then(Value::as_str)
            == Some(expected.bundle_name.as_str()),
        "bundle does not match",
    )?;
    let ids = content
        .pointer("/debug-info/device-ids")
        .and_then(Value::as_array)
        .ok_or_else(|| err("device list missing"))?;
    expect(
        ids.len() == 1 && ids[0].as_str() == Some(expected.device_id.as_str()),
        "device binding must be exact single device",
    )?;
    expect(
        content
            .pointer("/debug-info/device-id-type")
            .and_then(Value::as_str)
            == Some("udid"),
        "unsupported device ID type",
    )?;
    let acl = content
        .pointer("/acls/allowed-acls")
        .and_then(Value::as_array)
        .ok_or_else(|| err("ACL list missing"))?;
    let acl: Vec<_> = acl
        .iter()
        .map(|v| v.as_str().ok_or_else(|| err("ACL value is not a string")))
        .collect::<Result<_, _>>()?;
    let actual: BTreeSet<_> = acl.iter().copied().collect();
    let approved: BTreeSet<_> = expected.allowed_acls.iter().map(String::as_str).collect();
    expect(
        actual.len() == acl.len()
            && approved.len() == expected.allowed_acls.len()
            && actual == approved,
        "ACL must exactly match approved permissions",
    )?;
    let pem = content
        .pointer("/bundle-info/development-certificate")
        .and_then(Value::as_str)
        .ok_or_else(|| err("development certificate missing"))?;
    let dev_der = der(pem.as_bytes(), "CERTIFICATE")?;
    expect(
        dev_der == expected.development_certificate_der,
        "development certificate differs from local signing identity",
    )?;
    let dev = certificate(&dev_der)?;
    check_certificate(&dev, expected.now_unix, false)?;
    let before = content
        .pointer("/validity/not-before")
        .and_then(Value::as_i64)
        .ok_or_else(|| err("invalid not-before"))?;
    let after = content
        .pointer("/validity/not-after")
        .and_then(Value::as_i64)
        .ok_or_else(|| err("invalid not-after"))?;
    expect(
        before <= expected.now_unix && expected.now_unix < after && before < after,
        "Profile outside validity",
    )?;
    expect(
        before >= dev.validity().not_before.timestamp()
            && after <= dev.validity().not_after.timestamp(),
        "Profile validity exceeds development certificate",
    )?;
    Ok(VerifiedDebugProfile {
        expires_at: after,
        certificate_not_after: dev.validity().not_after.timestamp(),
        content,
    })
}

/// Extract the unique non-CA certificate whose full DER SubjectPublicKeyInfo SHA256
/// matches the locally generated key/CSR. No caller-supplied chain root is trusted.
pub fn select_development_certificate(
    pem: &[u8],
    expected_spki_hash: &str,
) -> Result<Vec<u8>, String> {
    expect(
        !pem.is_empty()
            && pem.len() <= 256 * 1024
            && expected_spki_hash.len() == 64
            && expected_spki_hash.bytes().all(|x| x.is_ascii_hexdigit()),
        "invalid certificate selection input",
    )?;
    // AGC may return a single DER .cer instead of a PEM chain.
    if pem.first() == Some(&0x30) {
        let c = certificate(pem)?;
        let hash = format!("{:x}", Sha256::digest(c.public_key().raw));
        expect(
            !c.is_ca() && hash.eq_ignore_ascii_case(expected_spki_hash),
            "DER certificate does not match locally generated public key",
        )?;
        return Ok(pem.to_vec());
    }
    let mut remaining = pem;
    let mut selected = None;
    let mut count = 0;
    while !remaining.iter().all(u8::is_ascii_whitespace) {
        let start = remaining
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(remaining.len());
        remaining = &remaining[start..];
        expect(
            remaining.starts_with(b"-----BEGIN CERTIFICATE-----"),
            "unexpected content in certificate chain",
        )?;
        let (rest, p) = x509_parser::pem::parse_x509_pem(remaining)
            .map_err(|_| err("invalid certificate chain PEM"))?;
        expect(p.label == "CERTIFICATE", "unexpected PEM label")?;
        count += 1;
        expect(count <= 4, "certificate chain limit")?;
        let c = certificate(&p.contents)?;
        let hash = Sha256::digest(c.public_key().raw)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>();
        if !c.is_ca() && hash.eq_ignore_ascii_case(expected_spki_hash) {
            expect(selected.is_none(), "ambiguous signing certificate")?;
            selected = Some(p.contents);
        }
        remaining = rest;
    }
    selected.ok_or_else(|| err("no certificate matches locally generated public key"))
}

/// Safe cross-platform receipt; never contains Profile content, IDs or keys.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CandidateReceipt {
    pub expires_at: i64,
    pub certificate_not_after: i64,
    pub profile_sha256: String,
    pub certificate_sha256: String,
}

/// Candidate-only mobile boundary. Existing imported/multi-device Profiles must
/// continue through their legacy contract, not silently enter this strict gate.
pub fn verify_candidate_files(
    key_path: &str,
    cert_path: &str,
    profile_path: &str,
    bundle_name: &str,
    device_id: &str,
    approved_acls_json: &str,
) -> Result<CandidateReceipt, String> {
    use std::io::Read;
    fn read_limited(path: &str, maximum: usize) -> Result<Vec<u8>, String> {
        let f = std::fs::File::open(path).map_err(|_| err("candidate material unavailable"))?;
        let mut bytes = Vec::new();
        f.take((maximum + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| err("cannot read candidate material"))?;
        expect(
            !bytes.is_empty() && bytes.len() <= maximum,
            "candidate material size limit",
        )?;
        Ok(bytes)
    }
    expect(approved_acls_json.len() <= 4096, "approved ACL size limit")?;
    let allowed_acls: Vec<String> = serde_json::from_str(approved_acls_json)
        .map_err(|_| err("approved ACL must be a JSON string array"))?;
    let unique: BTreeSet<_> = allowed_acls.iter().collect();
    expect(
        unique.len() == allowed_acls.len()
            && allowed_acls.len() <= 128
            && allowed_acls.iter().all(|v| !v.is_empty() && v.len() <= 256),
        "invalid approved ACL set",
    )?;
    // Bound local-key input before the existing key decoder reads it.
    let _ = read_limited(key_path, 64 * 1024)?;
    let spki = crate::signing::signing_key_spki_sha256(key_path)?;
    let certs = read_limited(cert_path, 256 * 1024)?;
    let leaf = select_development_certificate(&certs, &spki)?;
    let profile = read_limited(profile_path, 1024 * 1024)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| err("system clock unavailable"))?
        .as_secs();
    let now = i64::try_from(now).map_err(|_| err("system clock overflow"))?;
    let verified = verify_debug_profile(
        &profile,
        &ProfileExpectation {
            bundle_name: bundle_name.into(),
            device_id: device_id.into(),
            allowed_acls,
            development_certificate_der: leaf.clone(),
            now_unix: now,
        },
    )?;
    Ok(CandidateReceipt {
        expires_at: verified.expires_at,
        certificate_not_after: verified.certificate_not_after,
        profile_sha256: format!("{:x}", Sha256::digest(&profile)),
        certificate_sha256: format!("{:x}", Sha256::digest(&leaf)),
    })
}

// serde_json normally accepts duplicate object keys (last wins). Signed security
// policy must have one interpretation across the native and mobile parsers.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON with unique object keys")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Unique, E> {
                Ok(Unique(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Unique, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| Unique(n.into()))
                    .ok_or_else(|| E::custom("invalid number"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_none<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut v = vec![];
                while let Some(Unique(x)) = a.next_element()? {
                    v.push(x);
                }
                Ok(Unique(v.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut m = serde_json::Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if m.contains_key(&k) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    let Unique(v) = a.next_value()?;
                    m.insert(k, v);
                }
                Ok(Unique(m.into()))
            }
        }
        d.deserialize_any(V)
    }
}
pub(crate) fn unique_json(raw: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<Unique>(raw)
        .map(|x| x.0)
        .map_err(|_| err("invalid or ambiguous Profile JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pinned_root_is_self_signed_production_ca() {
        let d = STANDARD.decode(ROOT_B64).unwrap();
        let c = certificate(&d).unwrap();
        check_certificate(&c, 1800000000, true).unwrap();
        c.verify_signature(None).unwrap();
        assert!(identity(c.subject(), "Huawei CBG", "Huawei CBG Root CA G2"));
    }
    #[test]
    fn der_rejects_noncanonical_and_trailing() {
        for x in [
            vec![0x30, 0x80, 0, 0],
            vec![0x30, 0x81, 0],
            vec![0x30, 0x82, 0, 128],
            vec![0x30, 0, 0],
            vec![0x30, 3, 0],
        ] {
            assert!(one(&x, 0x30).is_err());
        }
    }
    #[test]
    fn duplicate_json_is_rejected_at_all_depths() {
        assert!(unique_json(br#"{"type":"debug","type":"release"}"#).is_err());
        assert!(unique_json(br#"{"x":[{"a":1,"a":2}]}"#).is_err());
        assert!(unique_json(br#"{"x":[{"a":1}]}"#).is_ok());
    }
    #[test]
    fn plaintext_and_empty_are_never_profiles() {
        for x in [
            b"".as_slice(),
            br#"{"verifiedPassed":true,"type":"debug"}"#,
            b"\x30\x00",
        ] {
            assert!(authenticate_profile(x, 1800000000).is_err());
        }
    }
    #[test]
    fn root_cannot_be_selected_as_development_certificate() {
        let pem = format!("-----BEGIN CERTIFICATE-----\n{ROOT_B64}\n-----END CERTIFICATE-----\n");
        let d = STANDARD.decode(ROOT_B64).unwrap();
        let c = certificate(&d).unwrap();
        let h = Sha256::digest(c.public_key().raw)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>();
        assert!(select_development_certificate(pem.as_bytes(), &h).is_err());
    }
    // Optional read-only local real-world check. Fixture bytes are never copied to
    // Git or printed; used only when the test runner explicitly supplies a path.
    #[test]
    #[ignore = "requires explicitly supplied read-only private Profile fixture"]
    fn external_profile_signature_and_tamper() {
        let path = std::env::var("YHELPER_PROFILE_VERIFY_TEST").expect("set fixture path");
        let raw = std::fs::read(path).unwrap();
        let now = std::env::var("YHELPER_PROFILE_VERIFY_TIME")
            .unwrap()
            .parse()
            .unwrap();
        assert!(authenticate_profile(&raw, now).is_ok());
        let mut changed = raw.clone();
        let i = changed.iter().position(|b| *b == b'{').unwrap();
        changed[i + 1] ^= 1;
        assert!(authenticate_profile(&changed, now).is_err());
        let mut changed = raw.clone();
        let n = changed.len();
        changed[n - 1] ^= 1;
        assert!(authenticate_profile(&changed, now).is_err());
        assert!(authenticate_profile(&raw, 1).is_err());
        assert!(authenticate_profile(&raw, 4_000_000_000).is_err());
    }
    #[test]
    fn synthetic_valid_signature_cannot_bypass_pinned_trust() {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use p256::pkcs8::DecodePrivateKey;
        let m = crate::test_materials::generate_bytes();
        let c = certificate(&m.cert_der).unwrap();
        let key = SigningKey::from_pkcs8_der(&m.key_der).unwrap();
        let msg = b"offline synthetic CMS signed attributes";
        let sig: Signature = key.sign(msg);
        let mut alg = vec![
            0x30,
            (ECDSA_SHA256.len() + 2) as u8,
            6,
            ECDSA_SHA256.len() as u8,
        ];
        alg.extend(ECDSA_SHA256);
        verify_cms_signature(&c, one(&alg, 0x30).unwrap(), msg, sig.to_der().as_bytes()).unwrap();
        assert!(verify_cms_signature(
            &c,
            one(&alg, 0x30).unwrap(),
            b"tampered",
            sig.to_der().as_bytes()
        )
        .is_err());
        assert!(verify_chain(&c, &[c.clone()], 1800000000).is_err());
    }
    #[test]
    fn synthetic_der_spki_selects_only_key_matched_leaf() {
        let m = crate::test_materials::generate_bytes();
        let c = certificate(&m.cert_der).unwrap();
        let h = Sha256::digest(c.public_key().raw)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>();
        let p = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&m.cert_der)
        );
        assert_eq!(
            select_development_certificate(p.as_bytes(), &h).unwrap(),
            m.cert_der
        );
        assert_eq!(
            select_development_certificate(&m.cert_der, &h).unwrap(),
            m.cert_der
        );

        assert!(select_development_certificate(p.repeat(2).as_bytes(), &h).is_err());
        assert!(select_development_certificate(p.as_bytes(), &"0".repeat(64)).is_err());
    }
    #[test]
    #[ignore = "requires explicitly supplied read-only single-device Profile and local expectations"]
    fn external_full_bindings() {
        let path = std::env::var("YHELPER_PROFILE_VERIFY_TEST").unwrap();
        let raw = std::fs::read(path).unwrap();
        let dir =
            std::path::PathBuf::from(std::env::var("YHELPER_PROFILE_VERIFY_FIXTURE_DIR").unwrap());
        let now = std::env::var("YHELPER_PROFILE_VERIFY_TIME")
            .unwrap()
            .parse()
            .unwrap();
        let content = unique_json(&authenticate_profile(&raw, now).unwrap()).unwrap();
        let id = content
            .pointer("/debug-info/device-ids/0")
            .and_then(Value::as_str)
            .unwrap()
            .to_string();
        let observed = Sha256::digest(id.to_ascii_lowercase().as_bytes())
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>();
        assert!(
            observed
                == std::fs::read_to_string(dir.join("device-sha256.txt"))
                    .unwrap()
                    .trim(),
            "device fixture pin mismatch"
        );
        let leaf = der(
            &std::fs::read(dir.join("expected-leaf.pem")).unwrap(),
            "CERTIFICATE",
        )
        .unwrap();
        let acl: Vec<String> =
            serde_json::from_slice(&std::fs::read(dir.join("approved-acl.json")).unwrap()).unwrap();
        let hap = std::env::var("YHELPER_PROFILE_VERIFY_HAP").unwrap();
        let expected = ProfileExpectation {
            bundle_name: crate::signing::hap_bundle_name(&hap).unwrap(),
            device_id: id,
            allowed_acls: acl,
            development_certificate_der: leaf,
            now_unix: now,
        };
        assert!(
            verify_debug_profile(&raw, &expected).is_ok(),
            "full native verification failed"
        );
        let mut bad = expected.clone();
        bad.bundle_name.push_str(".wrong");
        assert!(verify_debug_profile(&raw, &bad).is_err());
        let mut bad = expected.clone();
        bad.device_id.push('0');
        assert!(verify_debug_profile(&raw, &bad).is_err());
        let mut bad = expected.clone();
        bad.allowed_acls.push("ohos.permission.UNKNOWN".into());
        assert!(verify_debug_profile(&raw, &bad).is_err());
        let mut bad = expected.clone();
        bad.allowed_acls.extend(expected.allowed_acls.clone());
        assert!(verify_debug_profile(&raw, &bad).is_err());
        let mut bad = expected.clone();
        bad.development_certificate_der[10] ^= 1;
        assert!(verify_debug_profile(&raw, &bad).is_err());
        for key in [
            "/debug-info/device-ids",
            "/acls/allowed-acls",
            "/validity/not-before",
            "/validity/not-after",
        ] {
            let mut v = content.clone();
            *v.pointer_mut(key).unwrap() = Value::Null;
            assert!(check_profile_bindings(v, &expected).is_err());
        }
        let mut v = content.clone();
        v["debug-info"]["device-ids"]
            .as_array_mut()
            .unwrap()
            .push("other-device".into());
        assert!(check_profile_bindings(v, &expected).is_err());
        let mut v = content.clone();
        v["type"] = "release".into();
        assert!(check_profile_bindings(v, &expected).is_err());
        let mut v = content.clone();
        v["validity"]["not-after"] = (now + 100000000).into();
        assert!(check_profile_bindings(v, &expected).is_err());
    }
    // Self-contained binding tests use a freshly signed synthetic certificate;
    // it is NEVER added to production trust or accepted by authenticate_profile.
    fn synthetic_binding_fixture() -> (Value, ProfileExpectation) {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use p256::pkcs8::DecodePrivateKey;
        fn tlv(tag: u8, bytes: &[u8]) -> Vec<u8> {
            let mut v = vec![tag];
            if bytes.len() < 128 {
                v.push(bytes.len() as u8);
            } else if bytes.len() < 256 {
                v.extend([0x81, bytes.len() as u8]);
            } else {
                v.extend([0x82, (bytes.len() >> 8) as u8, bytes.len() as u8]);
            }
            v.extend(bytes);
            v
        }
        let m = crate::test_materials::generate_bytes();
        let fields = children(one(&m.cert_der, 0x30).unwrap()).unwrap();
        let mut tbs = fields[0].body.to_vec();
        // Critical digitalSignature key usage, no CA capability.
        let ext = [
            0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02,
            0x07, 0x80,
        ];
        tbs.extend(tlv(0xa3, &tlv(0x30, &ext)));
        let tbs = tlv(0x30, &tbs);
        let key = SigningKey::from_pkcs8_der(&m.key_der).unwrap();
        let sig: Signature = key.sign(&tbs);
        let mut cert = tbs;
        cert.extend(fields[1].raw);
        let mut bits = vec![0];
        bits.extend(sig.to_der().as_bytes());
        cert.extend(tlv(3, &bits));
        let cert = tlv(0x30, &cert);
        certificate(&cert).unwrap().verify_signature(None).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(&cert)
        );
        let expected = ProfileExpectation {
            bundle_name: "com.example.offline".into(),
            device_id: "SYNTHETIC-DEVICE".into(),
            allowed_acls: vec!["ohos.permission.TEST".into()],
            development_certificate_der: cert,
            now_unix: 1_800_000_000,
        };
        let json = serde_json::json!({"type":"debug","bundle-info":{"bundle-name":expected.bundle_name,"development-certificate":pem},"debug-info":{"device-id-type":"udid","device-ids":[expected.device_id]},"acls":{"allowed-acls":expected.allowed_acls},"validity":{"not-before":expected.now_unix-1000,"not-after":expected.now_unix+1000}});
        (json, expected)
    }
    #[test]
    fn exact_policy_bindings_are_tested_offline() {
        let (json, expected) = synthetic_binding_fixture();
        let verified = check_profile_bindings(json.clone(), &expected).unwrap();
        assert_eq!(verified.expires_at, expected.now_unix + 1000);
        // An unsigned wrapper around identical JSON still cannot enter public API.
        let fake = crate::test_materials::wrap_profile_cms(&serde_json::to_vec(&json).unwrap());
        assert!(verify_debug_profile(&fake, &expected).is_err());
        for (path, value) in [
            ("/type", serde_json::json!("release")),
            (
                "/bundle-info/bundle-name",
                serde_json::json!("com.example.other"),
            ),
            ("/debug-info/device-id-type", serde_json::json!("imei")),
            (
                "/debug-info/device-ids",
                serde_json::json!(["SYNTHETIC-DEVICE", "other"]),
            ),
            ("/debug-info/device-ids", serde_json::json!([])),
            (
                "/debug-info/device-ids",
                serde_json::json!(["synthetic-device"]),
            ),
            (
                "/acls/allowed-acls",
                serde_json::json!(["ohos.permission.TEST", "ohos.permission.TEST"]),
            ),
            (
                "/acls/allowed-acls",
                serde_json::json!(["ohos.permission.EXTRA"]),
            ),
            ("/acls/allowed-acls", serde_json::json!([1])),
            (
                "/validity/not-before",
                serde_json::json!(expected.now_unix + 1),
            ),
            ("/validity/not-after", serde_json::json!(expected.now_unix)),
            ("/validity/not-after", serde_json::json!(4_000_000_000_i64)),
            ("/validity/not-after", serde_json::json!("1800001000")),
            (
                "/bundle-info/development-certificate",
                serde_json::json!("not a certificate"),
            ),
        ] {
            let mut changed = json.clone();
            *changed.pointer_mut(path).unwrap() = value;
            assert!(
                check_profile_bindings(changed, &expected).is_err(),
                "accepted invalid policy field"
            );
        }
    }
    #[test]
    fn candidate_file_boundary_derives_local_key_and_rejects_untrusted_synthetic_profile() {
        let dir = crate::test_materials::unique_dir("candidate-ffi");
        let paths = crate::test_materials::write_all(&dir).unwrap();
        let cert_bytes = std::fs::read(&paths.cert_pem).unwrap();
        let hash =
            crate::signing::signing_key_spki_sha256(paths.key_pem.to_str().unwrap()).unwrap();
        assert!(select_development_certificate(&cert_bytes, &hash).is_ok());
        assert!(verify_candidate_files(
            paths.key_pem.to_str().unwrap(),
            paths.cert_pem.to_str().unwrap(),
            paths.profile_p7b.to_str().unwrap(),
            "com.example.offline",
            "SYNTHETIC-DEVICE",
            "[]"
        )
        .is_err());
        assert!(verify_candidate_files(
            "missing",
            "missing",
            "missing",
            "bundle",
            "device",
            r#"["a","a"]"#
        )
        .unwrap_err()
        .contains("approved ACL"));
        assert!(verify_candidate_files(
            "missing",
            "missing",
            "missing",
            "bundle",
            "device",
            r#"{"verifiedPassed":true}"#
        )
        .is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
    #[test]
    fn candidate_ffi_null_argument_fails_without_output_or_panic() {
        let mut output = [0x5a_u8; 512];
        let mut length = 0usize;
        let mut error = [0_i8; 256];
        let result = crate::yopu_sign_verify_candidate(
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            output.as_mut_ptr(),
            output.len(),
            &mut length,
            error.as_mut_ptr(),
            error.len(),
        );
        assert_eq!(result, 1);
        assert_eq!(length, 0);
        assert_eq!(output, [0x5a; 512]);
        assert_ne!(error[0], 0);
    }
}
