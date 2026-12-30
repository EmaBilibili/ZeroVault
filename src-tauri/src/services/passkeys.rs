//! WebAuthn / FIDO2 passkey cryptographic engine (`ES256` P-256 and `Ed25519`),
//! minimal canonical CBOR encoder, strict anti-phishing `rpId`/`origin` validation,
//! and FIDO Credential Exchange (`zerovault-cxf-v1`) JSON export/import.
//!
//! Security invariants:
//! - Private key material is decoded strictly inside `Zeroizing` wrappers and cleared
//!   immediately after signing or validation.
//! - `rpId` is strictly checked against the requesting `origin` to block suffix lookalikes
//!   (`github.com.estafa.xyz`), bare public suffixes (`com`, `com.ar`), userinfo (`@`)
//!   spoofing, and insecure `http://` origins outside loopback hosts.
//! - No `println!`, `eprintln!`, or `dbg!`; error messages never include private key material.

use std::net::IpAddr;

use chrono::Utc;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::Signer;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::ZEROVAULT_AAGUID;
use crate::error::{AppError, AppResult};
use crate::models::{
    PasskeyAlgorithm, PasskeyCredential, VaultItemDetail, WebAuthnCreateResult, WebAuthnGetResult,
};
use crate::services::domain_match::extract_base_domain;
use crate::services::sync_engine::{b64url_decode, b64url_encode};

const CREDENTIAL_ID_LEN: usize = 32;
const COSE_ALG_ES256: i32 = -7;
const COSE_ALG_EDDSA: i32 = -8;
const COSE_KTY_OKP: i64 = 1;
const COSE_KTY_EC2: i64 = 2;
const COSE_CRV_P256: i64 = 1;
const COSE_CRV_ED25519: i64 = 6;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;

const CXF_FORMAT: &str = "zerovault-cxf-v1";
const CXF_VERSION: u32 = 1;

#[derive(Serialize)]
struct ClientData<'a> {
    #[serde(rename = "type")]
    typ: &'a str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin")]
    cross_origin: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CxfEnvelope {
    format: String,
    version: u32,
    exported_at: i64,
    credentials: Vec<CxfCredentialEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CxfCredentialEntry {
    item_title: String,
    credential: PasskeyCredential,
}

fn passkey_err(message: impl Into<String>) -> AppError {
    AppError::PasskeyError {
        message: message.into(),
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_loopback_host(unbracketed_host: &str) -> bool {
    matches!(unbracketed_host, "localhost" | "127.0.0.1" | "::1")
}

/// Validates and normalizes a WebAuthn Relying Party ID (lowercase, trailing `.` trimmed).
///
/// Rejects empty values, whitespace/control chars, schemes, paths, ports, userinfo (`@`),
/// malformed labels, and bare public suffixes (e.g. `com`, `org`, `com.ar`, `co.uk`).
fn normalize_and_validate_rp_id(rp_id: &str) -> AppResult<String> {
    if rp_id.is_empty() {
        return Err(passkey_err("RP ID cannot be empty"));
    }
    if rp_id.bytes().any(|b| {
        b.is_ascii_control()
            || b.is_ascii_whitespace()
            || matches!(b, b'/' | b'@' | b'?' | b'#' | b'\\')
    }) {
        return Err(passkey_err("RP ID contains invalid characters"));
    }
    if rp_id.contains("://") {
        return Err(passkey_err("RP ID must not contain a scheme"));
    }

    let lowered = rp_id.to_ascii_lowercase();
    let trimmed = lowered.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(passkey_err("RP ID cannot be empty"));
    }

    let unbracketed = strip_ipv6_brackets(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        // Reject bracketed IPv4 or trailing-dot IP literals.
        if trimmed.contains('[') && !matches!(ip, IpAddr::V6(_)) {
            return Err(passkey_err("RP ID IP literal is invalid"));
        }
        return Ok(unbracketed.to_string());
    }

    if trimmed.contains(':') {
        return Err(passkey_err("RP ID must not contain a port or scheme"));
    }
    if trimmed == "localhost" {
        return Ok("localhost".to_string());
    }

    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return Err(passkey_err("RP ID contains an invalid domain label"));
    }

    // Reject single-label domains (e.g. `com`, `org`, `ar`) so a TLD can never be claimed.
    if labels.len() < 2 {
        return Err(passkey_err("RP ID must be a registrable domain"));
    }

    // Reject bare multi-part public suffixes (e.g. `com.ar`, `co.uk`).
    let Some(base_domain) = extract_base_domain(trimmed) else {
        return Err(passkey_err("RP ID cannot be a bare public suffix"));
    };
    if trimmed != base_domain && !trimmed.ends_with(&format!(".{base_domain}")) {
        return Err(passkey_err("RP ID is not a valid registrable domain"));
    }

    Ok(trimmed.to_string())
}

/// Strictly validates that `rp_id` is authorized for the given WebAuthn `origin`.
///
/// Rules:
/// - `rp_id` is normalized (lowercase, trailing `.` removed) and must not be empty,
///   contain whitespace, `/`, `@`, port, scheme, or be a bare public suffix.
/// - `origin` must parse with `url::Url`, must not contain userinfo (`@`), and must
///   use `https://` — or `http://` exclusively for `localhost`, `127.0.0.1`, or `::1`.
/// - IP origins require exact equality with `rp_id`.
/// - Domain origins must match `rp_id` exactly or be a dot-prefixed subdomain
///   (`host.ends_with(&format!(".{rp_id}"))`), blocking lookalikes like
///   `github.com.estafa.xyz`.
pub fn validate_rp_id_for_origin(rp_id: &str, origin: &str) -> AppResult<()> {
    let norm_rp_id = normalize_and_validate_rp_id(rp_id)?;

    if origin.is_empty()
        || origin
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(passkey_err(
            "Origin is empty or contains invalid characters",
        ));
    }

    let parsed = Url::parse(origin).map_err(|_| passkey_err("Origin is not a valid URL"))?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(passkey_err(
            "Origin must use https:// (or http:// on localhost)",
        ));
    }

    // Reject any `@` inside the authority section, including empty userinfo (`https://@host`).
    let after_scheme = origin
        .get(scheme.len() + 3..)
        .ok_or_else(|| passkey_err("Origin is malformed"))?;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.contains('@') || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(passkey_err("Origin must not contain userinfo"));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| passkey_err("Origin is missing a host"))?;
    let origin_host_lower = raw_host.to_ascii_lowercase();
    let origin_host = strip_ipv6_brackets(origin_host_lower.trim_end_matches('.'));
    if origin_host.is_empty() {
        return Err(passkey_err("Origin host cannot be empty"));
    }

    if scheme == "http" && !is_loopback_host(origin_host) {
        return Err(passkey_err(
            "Insecure http:// origin is only allowed for localhost, 127.0.0.1, or ::1",
        ));
    }

    let rp_is_ip = norm_rp_id.parse::<IpAddr>().is_ok();
    let origin_is_ip = origin_host.parse::<IpAddr>().is_ok();
    if rp_is_ip || origin_is_ip {
        if origin_host != norm_rp_id {
            return Err(passkey_err("IP origin must exactly match RP ID"));
        }
        return Ok(());
    }

    if origin_host == "localhost" || norm_rp_id == "localhost" {
        if origin_host != norm_rp_id {
            return Err(passkey_err("Localhost origin must exactly match RP ID"));
        }
        return Ok(());
    }

    let is_exact = origin_host == norm_rp_id;
    let is_subdomain = origin_host.ends_with(&format!(".{norm_rp_id}"));
    if !is_exact && !is_subdomain {
        return Err(passkey_err("Origin host does not match RP ID"));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Minimal canonical CBOR encoder (RFC 7049 §3.9 / CTAP2 §6 / RFC 8949)
// ---------------------------------------------------------------------------

fn cbor_encode_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let prefix = major << 5;
    if value <= 23 {
        out.push(prefix | value as u8);
    } else if value <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(value as u8);
    } else if value <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn cbor_int(value: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(9);
    if value >= 0 {
        cbor_encode_head(&mut out, 0, value as u64);
    } else {
        // Compute -1 - value without overflow for i64::MIN.
        let mag = (-1_i128 - i128::from(value)) as u64;
        cbor_encode_head(&mut out, 1, mag);
    }
    out
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + bytes.len());
    cbor_encode_head(&mut out, 2, bytes.len() as u64);
    out.extend_from_slice(bytes);
    out
}

fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + text.len());
    cbor_encode_head(&mut out, 3, text.len() as u64);
    out.extend_from_slice(text.as_bytes());
    out
}

fn cbor_map(mut entries: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    // Canonical order: shorter encoded key first, then bytewise lexicographic.
    entries.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));

    let total_bytes: usize = entries.iter().map(|(k, v)| k.len() + v.len()).sum();
    let mut out = Vec::with_capacity(9 + total_bytes);
    cbor_encode_head(&mut out, 5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(&k);
        out.extend_from_slice(&v);
    }
    out
}

fn encode_cose_key_es256(x: &[u8], y: &[u8]) -> AppResult<Vec<u8>> {
    if x.len() != 32 || y.len() != 32 {
        return Err(passkey_err("Invalid P-256 coordinate length"));
    }
    Ok(cbor_map(vec![
        (cbor_int(1), cbor_int(COSE_KTY_EC2)),
        (cbor_int(3), cbor_int(i64::from(COSE_ALG_ES256))),
        (cbor_int(-1), cbor_int(COSE_CRV_P256)),
        (cbor_int(-2), cbor_bytes(x)),
        (cbor_int(-3), cbor_bytes(y)),
    ]))
}

fn encode_cose_key_ed25519(public_key_bytes: &[u8; 32]) -> Vec<u8> {
    cbor_map(vec![
        (cbor_int(1), cbor_int(COSE_KTY_OKP)),
        (cbor_int(3), cbor_int(i64::from(COSE_ALG_EDDSA))),
        (cbor_int(-1), cbor_int(COSE_CRV_ED25519)),
        (cbor_int(-2), cbor_bytes(public_key_bytes)),
    ])
}

fn encode_attestation_object_none(auth_data: &[u8]) -> Vec<u8> {
    cbor_map(vec![
        (cbor_text("fmt"), cbor_text("none")),
        (cbor_text("attStmt"), cbor_map(Vec::new())),
        (cbor_text("authData"), cbor_bytes(auth_data)),
    ])
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn build_client_data_json(typ: &str, challenge_b64url: &str, origin: &str) -> AppResult<Vec<u8>> {
    if challenge_b64url.is_empty() {
        return Err(passkey_err("WebAuthn challenge cannot be empty"));
    }
    b64url_decode(challenge_b64url)
        .map_err(|_| passkey_err("WebAuthn challenge is not valid base64url"))?;

    let payload = ClientData {
        typ,
        challenge: challenge_b64url,
        origin,
        cross_origin: false,
    };
    serde_json::to_vec(&payload).map_err(|_| AppError::SerializationError)
}

fn algorithm_to_cose(algorithm: PasskeyAlgorithm) -> i32 {
    match algorithm {
        PasskeyAlgorithm::Es256 => COSE_ALG_ES256,
        PasskeyAlgorithm::Ed25519 => COSE_ALG_EDDSA,
    }
}

/// Generates a new WebAuthn passkey credential and returns both the encrypted-vault
/// record (`PasskeyCredential`) and the relying-party attestation payload.
#[allow(clippy::too_many_arguments)]
pub fn create_passkey(
    rp_id: &str,
    rp_name: &str,
    origin: &str,
    user_id_bytes: &[u8],
    user_name: &str,
    user_display_name: &str,
    challenge_b64url: &str,
    algorithm: PasskeyAlgorithm,
) -> AppResult<(PasskeyCredential, WebAuthnCreateResult)> {
    validate_rp_id_for_origin(rp_id, origin)?;
    let norm_rp_id = normalize_and_validate_rp_id(rp_id)?;

    let client_data_json = build_client_data_json("webauthn.create", challenge_b64url, origin)?;

    let mut cred_id = [0u8; CREDENTIAL_ID_LEN];
    OsRng.fill_bytes(&mut cred_id);
    let credential_id_b64url = b64url_encode(&cred_id);

    let (private_key_pkcs8_b64url, public_key_spki_b64url, cose_key) = match algorithm {
        PasskeyAlgorithm::Es256 => {
            let signing_key = p256::ecdsa::SigningKey::random(&mut OsRng);
            let verifying_key = *signing_key.verifying_key();

            let pkcs8_doc = signing_key
                .to_pkcs8_der()
                .map_err(|_| AppError::CryptoFailure)?;
            let pkcs8_bytes = Zeroizing::new(pkcs8_doc.as_bytes().to_vec());
            let priv_b64 = b64url_encode(&pkcs8_bytes);

            let spki_doc = verifying_key
                .to_public_key_der()
                .map_err(|_| AppError::CryptoFailure)?;
            let pub_b64 = b64url_encode(spki_doc.as_bytes());

            let encoded_point = verifying_key.to_encoded_point(false);
            let x = encoded_point
                .x()
                .ok_or_else(|| passkey_err("Failed to extract P-256 X coordinate"))?;
            let y = encoded_point
                .y()
                .ok_or_else(|| passkey_err("Failed to extract P-256 Y coordinate"))?;
            let cose = encode_cose_key_es256(x.as_slice(), y.as_slice())?;

            (priv_b64, pub_b64, cose)
        }
        PasskeyAlgorithm::Ed25519 => {
            let signing_key = ed25519_dalek::SigningKey::generate(&mut OsRng);
            let verifying_key = signing_key.verifying_key();

            let pkcs8_doc = signing_key
                .to_pkcs8_der()
                .map_err(|_| AppError::CryptoFailure)?;
            let pkcs8_bytes = Zeroizing::new(pkcs8_doc.as_bytes().to_vec());
            let priv_b64 = b64url_encode(&pkcs8_bytes);

            let spki_doc = verifying_key
                .to_public_key_der()
                .map_err(|_| AppError::CryptoFailure)?;
            let pub_b64 = b64url_encode(spki_doc.as_bytes());

            let cose = encode_cose_key_ed25519(&verifying_key.to_bytes());

            (priv_b64, pub_b64, cose)
        }
    };

    let rp_id_hash = sha256(norm_rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(32 + 1 + 4 + 16 + 2 + cred_id.len() + cose_key.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(FLAG_UP | FLAG_UV | FLAG_AT);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&ZEROVAULT_AAGUID);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_key);

    let attestation_object = encode_attestation_object_none(&auth_data);

    let credential = PasskeyCredential {
        id: Uuid::new_v4().to_string(),
        credential_id_b64url: credential_id_b64url.clone(),
        rp_id: norm_rp_id,
        rp_name: rp_name.to_string(),
        user_id_b64url: b64url_encode(user_id_bytes),
        user_name: user_name.to_string(),
        user_display_name: user_display_name.to_string(),
        algorithm,
        private_key_pkcs8_b64url,
        public_key_spki_b64url: public_key_spki_b64url.clone(),
        sign_count: 0,
        created_at: Utc::now().timestamp(),
        last_used_at: None,
    };

    let result = WebAuthnCreateResult {
        id: credential_id_b64url.clone(),
        raw_id_b64url: credential_id_b64url,
        client_data_json_b64url: b64url_encode(&client_data_json),
        attestation_object_b64url: b64url_encode(&attestation_object),
        public_key_spki_b64url,
        algorithm: algorithm_to_cose(algorithm),
    };

    Ok((credential, result))
}

/// Signs a WebAuthn authentication assertion for `cred`, advancing its signature
/// counter and `last_used_at` timestamp only after validation and signing succeed.
pub fn sign_passkey_assertion(
    cred: &mut PasskeyCredential,
    origin: &str,
    challenge_b64url: &str,
) -> AppResult<WebAuthnGetResult> {
    validate_rp_id_for_origin(&cred.rp_id, origin)?;
    let norm_rp_id = normalize_and_validate_rp_id(&cred.rp_id)?;

    let client_data_json = build_client_data_json("webauthn.get", challenge_b64url, origin)?;
    let next_sign_count = cred.sign_count.saturating_add(1);

    let rp_id_hash = sha256(norm_rp_id.as_bytes());
    let mut auth_data = Vec::with_capacity(32 + 1 + 4);
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(FLAG_UP | FLAG_UV);
    auth_data.extend_from_slice(&next_sign_count.to_be_bytes());

    let client_data_hash = sha256(&client_data_json);
    let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_data.extend_from_slice(&auth_data);
    signed_data.extend_from_slice(&client_data_hash);

    let priv_der = Zeroizing::new(
        b64url_decode(&cred.private_key_pkcs8_b64url)
            .map_err(|_| passkey_err("Stored passkey private key encoding is invalid"))?,
    );

    let signature_bytes: Vec<u8> = match cred.algorithm {
        PasskeyAlgorithm::Es256 => {
            let signing_key = p256::ecdsa::SigningKey::from_pkcs8_der(&priv_der)
                .map_err(|_| passkey_err("Stored ES256 passkey private key is invalid"))?;
            let sig: p256::ecdsa::Signature = signing_key.sign(&signed_data);
            sig.to_der().as_bytes().to_vec()
        }
        PasskeyAlgorithm::Ed25519 => {
            let signing_key = ed25519_dalek::SigningKey::from_pkcs8_der(&priv_der)
                .map_err(|_| passkey_err("Stored Ed25519 passkey private key is invalid"))?;
            let sig = signing_key.sign(&signed_data);
            sig.to_bytes().to_vec()
        }
    };
    drop(priv_der);

    cred.sign_count = next_sign_count;
    cred.last_used_at = Some(Utc::now().timestamp());

    Ok(WebAuthnGetResult {
        id: cred.credential_id_b64url.clone(),
        raw_id_b64url: cred.credential_id_b64url.clone(),
        client_data_json_b64url: b64url_encode(&client_data_json),
        authenticator_data_b64url: b64url_encode(&auth_data),
        signature_b64url: b64url_encode(&signature_bytes),
        user_handle_b64url: cred.user_id_b64url.clone(),
    })
}

/// Exports all non-deleted passkey credentials from `items` into a FIDO Credential
/// Exchange-inspired JSON envelope (`zerovault-cxf-v1`).
pub fn export_passkeys_cxf(items: &[VaultItemDetail]) -> AppResult<String> {
    let mut credentials = Vec::new();
    for item in items {
        if item.deleted_at.is_some() {
            continue;
        }
        let Some(passkeys) = item.payload.passkeys.as_deref() else {
            continue;
        };
        for pk in passkeys {
            credentials.push(CxfCredentialEntry {
                item_title: item.payload.title.clone(),
                credential: pk.clone(),
            });
        }
    }

    let envelope = CxfEnvelope {
        format: CXF_FORMAT.to_string(),
        version: CXF_VERSION,
        exported_at: Utc::now().timestamp(),
        credentials,
    };

    serde_json::to_string_pretty(&envelope).map_err(|_| AppError::SerializationError)
}

fn validate_imported_credential(cred: &mut PasskeyCredential) -> AppResult<()> {
    if cred.id.trim().is_empty() {
        return Err(AppError::ImportError {
            message: "Passkey credential ID field cannot be empty".to_string(),
        });
    }

    let norm_rp_id =
        normalize_and_validate_rp_id(&cred.rp_id).map_err(|e| AppError::ImportError {
            message: format!("Invalid passkey RP ID: {e}"),
        })?;
    cred.rp_id = norm_rp_id;

    if cred.credential_id_b64url.is_empty() {
        return Err(AppError::ImportError {
            message: "Passkey credentialId cannot be empty".to_string(),
        });
    }
    let raw_cred_id =
        b64url_decode(&cred.credential_id_b64url).map_err(|_| AppError::ImportError {
            message: "Passkey credentialId is not valid base64url".to_string(),
        })?;
    if raw_cred_id.is_empty() {
        return Err(AppError::ImportError {
            message: "Passkey credentialId cannot decode to empty bytes".to_string(),
        });
    }

    b64url_decode(&cred.user_id_b64url).map_err(|_| AppError::ImportError {
        message: "Passkey userId is not valid base64url".to_string(),
    })?;

    if cred.private_key_pkcs8_b64url.is_empty() || cred.public_key_spki_b64url.is_empty() {
        return Err(AppError::ImportError {
            message: "Passkey key material cannot be empty".to_string(),
        });
    }

    let priv_der = Zeroizing::new(b64url_decode(&cred.private_key_pkcs8_b64url).map_err(|_| {
        AppError::ImportError {
            message: "Passkey private key is not valid base64url".to_string(),
        }
    })?);
    let pub_der =
        b64url_decode(&cred.public_key_spki_b64url).map_err(|_| AppError::ImportError {
            message: "Passkey public key is not valid base64url".to_string(),
        })?;

    match cred.algorithm {
        PasskeyAlgorithm::Es256 => {
            let signing_key = p256::ecdsa::SigningKey::from_pkcs8_der(&priv_der).map_err(|_| {
                AppError::ImportError {
                    message: "Passkey ES256 private key is not valid PKCS#8 DER".to_string(),
                }
            })?;
            let verifying_key =
                p256::ecdsa::VerifyingKey::from_public_key_der(&pub_der).map_err(|_| {
                    AppError::ImportError {
                        message: "Passkey ES256 public key is not valid SPKI DER".to_string(),
                    }
                })?;
            if *signing_key.verifying_key() != verifying_key {
                return Err(AppError::ImportError {
                    message: "Passkey ES256 public key does not match private key".to_string(),
                });
            }
        }
        PasskeyAlgorithm::Ed25519 => {
            let signing_key =
                ed25519_dalek::SigningKey::from_pkcs8_der(&priv_der).map_err(|_| {
                    AppError::ImportError {
                        message: "Passkey Ed25519 private key is not valid PKCS#8 DER".to_string(),
                    }
                })?;
            let verifying_key = ed25519_dalek::VerifyingKey::from_public_key_der(&pub_der)
                .map_err(|_| AppError::ImportError {
                    message: "Passkey Ed25519 public key is not valid SPKI DER".to_string(),
                })?;
            if signing_key.verifying_key() != verifying_key {
                return Err(AppError::ImportError {
                    message: "Passkey Ed25519 public key does not match private key".to_string(),
                });
            }
        }
    }

    Ok(())
}

/// Parses and validates a `zerovault-cxf-v1` JSON export, returning `(item_title, credential)` pairs.
pub fn import_passkeys_cxf(raw_json: &str) -> AppResult<Vec<(String, PasskeyCredential)>> {
    let envelope: CxfEnvelope =
        serde_json::from_str(raw_json).map_err(|_| AppError::ImportError {
            message: "Invalid CXF passkey JSON envelope".to_string(),
        })?;

    if envelope.format != CXF_FORMAT {
        return Err(AppError::ImportError {
            message: "Unsupported CXF passkey export format".to_string(),
        });
    }
    if envelope.version != CXF_VERSION {
        return Err(AppError::ImportError {
            message: "Unsupported CXF passkey export version".to_string(),
        });
    }

    let mut imported = Vec::with_capacity(envelope.credentials.len());
    for mut entry in envelope.credentials {
        validate_imported_credential(&mut entry.credential)?;
        imported.push((entry.item_title, entry.credential));
    }

    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ItemKind, VaultItemPayload};
    use ed25519_dalek::Verifier;

    fn sample_challenge() -> String {
        b64url_encode(b"zerovault-webauthn-test-challenge-0123")
    }

    fn verify_assertion_signed_data(res: &WebAuthnGetResult) -> (Vec<u8>, Vec<u8>) {
        let client_data_json = b64url_decode(&res.client_data_json_b64url).expect("clientDataJSON");
        let auth_data = b64url_decode(&res.authenticator_data_b64url).expect("authData");
        let sig_bytes = b64url_decode(&res.signature_b64url).expect("signature");

        let client_data_hash = sha256(&client_data_json);
        let mut signed_data = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        signed_data.extend_from_slice(&auth_data);
        signed_data.extend_from_slice(&client_data_hash);

        (signed_data, sig_bytes)
    }

    #[test]
    fn es256_create_sign_and_verify_with_p256_verifying_key() {
        let challenge = sample_challenge();
        let (mut cred, created) = create_passkey(
            "github.com",
            "GitHub",
            "https://github.com",
            b"user-handle-42",
            "octocat",
            "The Octocat",
            &challenge,
            PasskeyAlgorithm::Es256,
        )
        .expect("create ES256 passkey");

        assert_eq!(created.algorithm, -7);
        assert_eq!(created.id, cred.credential_id_b64url);
        assert_eq!(created.raw_id_b64url, cred.credential_id_b64url);
        assert_eq!(created.public_key_spki_b64url, cred.public_key_spki_b64url);
        assert_eq!(cred.sign_count, 0);
        assert!(cred.last_used_at.is_none());

        let client_json =
            b64url_decode(&created.client_data_json_b64url).expect("decode clientDataJSON");
        let client_val: serde_json::Value =
            serde_json::from_slice(&client_json).expect("parse clientDataJSON");
        assert_eq!(client_val["type"], "webauthn.create");
        assert_eq!(client_val["challenge"], challenge);
        assert_eq!(client_val["origin"], "https://github.com");
        assert_eq!(client_val["crossOrigin"], false);

        let attestation =
            b64url_decode(&created.attestation_object_b64url).expect("decode attestationObject");
        // Map of 3 entries (0xa3), first key "fmt" (0x63 "fmt"), value "none" (0x64 "none").
        assert_eq!(attestation[0], 0xa3);
        assert_eq!(&attestation[1..5], b"\x63fmt");
        assert_eq!(&attestation[5..10], b"\x64none");

        let sign_challenge = b64url_encode(b"assertion-challenge-es256");
        let assertion =
            sign_passkey_assertion(&mut cred, "https://app.github.com", &sign_challenge)
                .expect("sign ES256 assertion");

        assert_eq!(cred.sign_count, 1);
        assert!(cred.last_used_at.is_some());
        assert_eq!(
            assertion.user_handle_b64url,
            b64url_encode(b"user-handle-42")
        );

        let auth_data = b64url_decode(&assertion.authenticator_data_b64url).expect("authData");
        assert_eq!(auth_data.len(), 37);
        assert_eq!(&auth_data[0..32], &sha256(b"github.com"));
        assert_eq!(auth_data[32], FLAG_UP | FLAG_UV);
        assert_eq!(
            u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]),
            1
        );

        let (signed_data, sig_der) = verify_assertion_signed_data(&assertion);
        let pub_der = b64url_decode(&cred.public_key_spki_b64url).expect("decode SPKI");
        let verifying_key =
            p256::ecdsa::VerifyingKey::from_public_key_der(&pub_der).expect("parse P-256 SPKI");
        let signature = p256::ecdsa::Signature::from_der(&sig_der).expect("parse DER signature");
        verifying_key
            .verify(&signed_data, &signature)
            .expect("verify ES256 signature");
    }

    #[test]
    fn ed25519_create_sign_and_verify_with_ed25519_verifying_key() {
        let challenge = sample_challenge();
        let (mut cred, created) = create_passkey(
            "example.org",
            "Example Org",
            "https://example.org",
            b"ed-user-7",
            "alice@example.org",
            "Alice",
            &challenge,
            PasskeyAlgorithm::Ed25519,
        )
        .expect("create Ed25519 passkey");

        assert_eq!(created.algorithm, -8);

        let sign_challenge = b64url_encode(b"assertion-challenge-ed25519");
        let assertion = sign_passkey_assertion(&mut cred, "https://example.org", &sign_challenge)
            .expect("sign Ed25519 assertion");

        let (signed_data, sig_bytes) = verify_assertion_signed_data(&assertion);
        assert_eq!(sig_bytes.len(), 64);

        let pub_der = b64url_decode(&cred.public_key_spki_b64url).expect("decode SPKI");
        let verifying_key =
            ed25519_dalek::VerifyingKey::from_public_key_der(&pub_der).expect("parse Ed25519 SPKI");
        let sig_arr: [u8; 64] = sig_bytes.try_into().expect("64-byte Ed25519 signature");
        let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);
        verifying_key
            .verify(&signed_data, &signature)
            .expect("verify Ed25519 signature");
    }

    #[test]
    fn sign_count_increments_monotonically_across_assertions() {
        let (mut cred, _) = create_passkey(
            "vault.example.com",
            "Vault",
            "https://vault.example.com",
            b"uid",
            "bob",
            "Bob",
            &sample_challenge(),
            PasskeyAlgorithm::Es256,
        )
        .expect("create passkey");

        assert_eq!(cred.sign_count, 0);
        for expected in 1..=5u32 {
            let res = sign_passkey_assertion(
                &mut cred,
                "https://vault.example.com",
                &b64url_encode(&expected.to_be_bytes()),
            )
            .expect("sign assertion");
            assert_eq!(cred.sign_count, expected);
            let auth_data = b64url_decode(&res.authenticator_data_b64url).expect("authData");
            let encoded_count =
                u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
            assert_eq!(encoded_count, expected);
        }
    }

    #[test]
    fn anti_phishing_rp_id_and_origin_rejections() {
        // Suffix lookalike and prefix lookalike
        assert!(validate_rp_id_for_origin("github.com", "https://github.com.estafa.xyz").is_err());
        assert!(validate_rp_id_for_origin("github.com", "https://evil-github.com").is_err());
        assert!(validate_rp_id_for_origin("app.github.com", "https://github.com").is_err());

        // Bare public suffixes (including private shared-hosting suffixes)
        assert!(validate_rp_id_for_origin("com", "https://github.com").is_err());
        assert!(validate_rp_id_for_origin("org", "https://example.org").is_err());
        assert!(validate_rp_id_for_origin("com.ar", "https://bank.com.ar").is_err());
        assert!(validate_rp_id_for_origin("co.uk", "https://service.co.uk").is_err());
        assert!(validate_rp_id_for_origin("github.io", "https://victim.github.io").is_err());
        assert!(validate_rp_id_for_origin("vercel.app", "https://app.vercel.app").is_err());
        assert!(validate_rp_id_for_origin("pages.dev", "https://site.pages.dev").is_err());
        assert!(validate_rp_id_for_origin("app.vercel.app", "https://app.vercel.app").is_ok());
        assert!(
            validate_rp_id_for_origin("victim.github.io", "https://attacker.github.io").is_err()
        );

        // Insecure HTTP outside loopback
        assert!(validate_rp_id_for_origin("github.com", "http://github.com").is_err());
        assert!(validate_rp_id_for_origin("example.com", "http://sub.example.com").is_err());
        assert!(validate_rp_id_for_origin("evil.localhost", "http://evil.localhost").is_err());

        // Userinfo spoofing
        assert!(validate_rp_id_for_origin("github.com", "https://github.com@evil.xyz").is_err());
        assert!(validate_rp_id_for_origin("github.com", "https://user:pass@github.com").is_err());
        assert!(validate_rp_id_for_origin("github.com", "https://@github.com").is_err());

        // Malformed rpId
        assert!(validate_rp_id_for_origin("", "https://github.com").is_err());
        assert!(validate_rp_id_for_origin("github.com ", "https://github.com").is_err());
        assert!(validate_rp_id_for_origin("github.com/login", "https://github.com").is_err());
        assert!(validate_rp_id_for_origin("user@github.com", "https://github.com").is_err());
        assert!(validate_rp_id_for_origin("github.com:443", "https://github.com").is_err());
        assert!(validate_rp_id_for_origin("https://github.com", "https://github.com").is_err());

        // IP mismatch
        assert!(validate_rp_id_for_origin("127.0.0.1", "http://127.0.0.2:8080").is_err());
    }

    #[test]
    fn valid_rp_id_and_origin_combinations_pass() {
        assert!(validate_rp_id_for_origin("github.com", "https://github.com").is_ok());
        assert!(validate_rp_id_for_origin("GITHUB.COM.", "https://app.github.com").is_ok());
        assert!(validate_rp_id_for_origin("bank.com.ar", "https://login.bank.com.ar").is_ok());
        assert!(validate_rp_id_for_origin("localhost", "http://localhost:3000").is_ok());
        assert!(validate_rp_id_for_origin("127.0.0.1", "http://127.0.0.1:8080").is_ok());
        assert!(validate_rp_id_for_origin("::1", "http://[::1]:5173").is_ok());
    }

    #[test]
    fn cbor_deterministic_map_and_integer_encoding() {
        let map = cbor_map(vec![
            (cbor_text("authData"), cbor_bytes(&[1, 2])),
            (cbor_text("fmt"), cbor_text("none")),
            (cbor_text("attStmt"), cbor_map(Vec::new())),
        ]);
        let expected = [
            0xa3, // map(3)
            0x63, b'f', b'm', b't', // "fmt" (4 bytes)
            0x64, b'n', b'o', b'n', b'e', // "none"
            0x67, b'a', b't', b't', b'S', b't', b'm', b't', // "attStmt" (8 bytes)
            0xa0, // {}
            0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a', // "authData" (9 bytes)
            0x42, 0x01, 0x02, // h'0102'
        ];
        assert_eq!(map, expected);

        assert_eq!(cbor_int(0), vec![0x00]);
        assert_eq!(cbor_int(23), vec![0x17]);
        assert_eq!(cbor_int(24), vec![0x18, 0x18]);
        assert_eq!(cbor_int(-1), vec![0x20]);
        assert_eq!(cbor_int(-7), vec![0x26]);
        assert_eq!(cbor_int(-8), vec![0x27]);
    }

    #[test]
    fn create_and_sign_reject_phishing_origin_without_mutating_state() {
        let challenge = sample_challenge();
        assert!(create_passkey(
            "github.com",
            "GitHub",
            "https://github.com.estafa.xyz",
            b"u1",
            "alice",
            "Alice",
            &challenge,
            PasskeyAlgorithm::Es256,
        )
        .is_err());

        let (mut cred, _) = create_passkey(
            "github.com",
            "GitHub",
            "https://github.com",
            b"u1",
            "alice",
            "Alice",
            &challenge,
            PasskeyAlgorithm::Ed25519,
        )
        .expect("create passkey");

        assert!(
            sign_passkey_assertion(&mut cred, "https://github.com.evil.xyz", &challenge).is_err()
        );
        assert_eq!(cred.sign_count, 0);
        assert!(cred.last_used_at.is_none());
    }

    #[test]
    fn cxf_export_import_round_trip_and_skips_deleted_items() {
        let (es_cred, _) = create_passkey(
            "github.com",
            "GitHub",
            "https://github.com",
            b"uid-es",
            "alice",
            "Alice",
            &sample_challenge(),
            PasskeyAlgorithm::Es256,
        )
        .expect("es256");
        let (ed_cred, _) = create_passkey(
            "gitlab.com",
            "GitLab",
            "https://gitlab.com",
            b"uid-ed",
            "bob",
            "Bob",
            &sample_challenge(),
            PasskeyAlgorithm::Ed25519,
        )
        .expect("ed25519");

        let items = vec![
            VaultItemDetail {
                id: "item-1".to_string(),
                payload: VaultItemPayload {
                    kind: ItemKind::Login,
                    title: "GitHub Main".to_string(),
                    passkeys: Some(vec![es_cred.clone()]),
                    ..Default::default()
                },
                created_at: 100,
                updated_at: 200,
                deleted_at: None,
            },
            VaultItemDetail {
                id: "item-2".to_string(),
                payload: VaultItemPayload {
                    kind: ItemKind::Login,
                    title: "GitLab Deleted".to_string(),
                    passkeys: Some(vec![ed_cred]),
                    ..Default::default()
                },
                created_at: 100,
                updated_at: 200,
                deleted_at: Some(300),
            },
        ];

        let json = export_passkeys_cxf(&items).expect("export CXF");
        let imported = import_passkeys_cxf(&json).expect("import CXF");
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].0, "GitHub Main");
        assert_eq!(imported[0].1, es_cred);
    }

    #[test]
    fn cxf_import_rejects_malformed_and_invalid_entries() {
        assert!(import_passkeys_cxf("not json").is_err());
        assert!(import_passkeys_cxf(
            r#"{"format":"wrong","version":1,"exportedAt":0,"credentials":[]}"#
        )
        .is_err());
        assert!(import_passkeys_cxf(
            r#"{"format":"zerovault-cxf-v1","version":99,"exportedAt":0,"credentials":[]}"#
        )
        .is_err());

        let (mut bad_cred, _) = create_passkey(
            "github.com",
            "GitHub",
            "https://github.com",
            b"u1",
            "alice",
            "Alice",
            &sample_challenge(),
            PasskeyAlgorithm::Es256,
        )
        .expect("create");
        let (other_cred, _) = create_passkey(
            "github.com",
            "GitHub",
            "https://github.com",
            b"u2",
            "bob",
            "Bob",
            &sample_challenge(),
            PasskeyAlgorithm::Es256,
        )
        .expect("create other");

        // Mismatched public/private key pair must fail validation.
        bad_cred.public_key_spki_b64url = other_cred.public_key_spki_b64url.clone();
        let bad_env = serde_json::to_string(&CxfEnvelope {
            format: CXF_FORMAT.to_string(),
            version: CXF_VERSION,
            exported_at: 0,
            credentials: vec![CxfCredentialEntry {
                item_title: "Mismatch".to_string(),
                credential: bad_cred,
            }],
        })
        .expect("serialize");
        assert!(import_passkeys_cxf(&bad_env).is_err());

        // Bare public suffix rpId must fail validation.
        let (mut suffix_cred, _) = create_passkey(
            "github.com",
            "GitHub",
            "https://github.com",
            b"u3",
            "carol",
            "Carol",
            &sample_challenge(),
            PasskeyAlgorithm::Ed25519,
        )
        .expect("create");
        suffix_cred.rp_id = "com.ar".to_string();
        let suffix_env = serde_json::to_string(&CxfEnvelope {
            format: CXF_FORMAT.to_string(),
            version: CXF_VERSION,
            exported_at: 0,
            credentials: vec![CxfCredentialEntry {
                item_title: "Suffix".to_string(),
                credential: suffix_cred,
            }],
        })
        .expect("serialize");
        assert!(import_passkeys_cxf(&suffix_env).is_err());
    }
}
