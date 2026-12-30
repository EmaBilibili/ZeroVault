//! TLS-pinned HTTPS synchronization client using Hyper 1.x and `tokio-rustls`.
//!
//! Security invariants:
//! - Every peer connection verifies the server's leaf certificate `BLAKE3` fingerprint in
//!   constant time via [`sync_tls::build_pinned_client_config`]; mismatches return
//!   [`AppError::TlsPinMismatch`] before any pairing token or ciphertext is transmitted.
//! - On the **server** side, `sync_peers.auth_token_hash` stores `BLAKE3(token)` hex.
//! - On the **client** side, `sync_peers.auth_token_hash` stores the peer's bearer token
//!   prefixed with `"bearer:<token>"` inside the local `0o600` SQLite vault database.
//!   That token authorizes ciphertext-only sync and is NEVER sent anywhere except inside
//!   the `Authorization: Bearer <token>` header over certificate-pinned TLS.

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::{header, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use image::imageops::{self, FilterType};
use image::{DynamicImage, GrayImage, ImageDecoder, ImageReader};
use rustls::pki_types::ServerName;
use secrecy::SecretBox;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::config::NONCE_LEN;
use crate::error::{AppError, AppResult};
use crate::models::{AttachmentChunkRow, SyncPeerInfo, SyncRecord, SyncSummary};
use crate::services::crypto::constant_time_eq;
use crate::services::db::{self, SyncPeerRow, VaultMetaRow};
use crate::services::{sync_engine, sync_tls};
use crate::state::VaultKeyBytes;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
const CLIENT_TOKEN_PREFIX: &str = "bearer:";
pub const INBOUND_CLIENT_PEER_ERROR: &str =
    "Este dispositivo es un cliente emparejado: sincroniza desde ese dispositivo hacia esta PC.";
const QR_MAX_BASE_DIM: u32 = 2400;
const QR_RESIZE_PASSES: &[u32] = &[1800, 1400, 1000, 720];
const QR_CENTER_CROP_DIMS: &[u32] = &[1400, 1000, 720];

pub const PAIRING_V2_PREFIX: &str = "ZVP2:";
const PAIRING_V2_VERSION: u8 = 0x02;
const PAIRING_V2_MAX_NAME_BYTES: usize = 20;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode_no_pad(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

fn base32_decode_no_pad(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    for b in input.bytes() {
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a'),
            b'2'..=b'7' => u32::from(b - b'2' + 26),
            b'=' | b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_fixed<const N: usize>(raw: &str) -> Option<[u8; N]> {
    let cleaned: Vec<u8> = raw.bytes().filter(|&b| b != b':' && b != b' ').collect();
    if cleaned.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (i, chunk) in cleaned.chunks_exact(2).enumerate() {
        out[i] = (hex_nibble(chunk[0])? << 4) | hex_nibble(chunk[1])?;
    }
    Some(out)
}

fn encode_blake3_fingerprint(bytes: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(7 + 32 * 3 - 1);
    out.push_str("BLAKE3:");
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Encodes pairing metadata into a compact QR Alphanumeric-mode `ZVP2:<BASE32>` string
/// (~175 chars -> QR Version 7, ~45×45 modules instead of Version 18+ ~90×90).
/// Returns `None` if fields cannot fit cleanly into the compact v2 layout (caller falls back to v1).
pub fn encode_pairing_v2(
    addresses: &[String],
    fingerprint: &str,
    token: &str,
    vault_id: &str,
    device_name: &str,
    expires_at: i64,
) -> Option<String> {
    if addresses.is_empty() || expires_at < 0 || expires_at > i64::from(u32::MAX) {
        return None;
    }
    let fp_hex = fingerprint.trim().strip_prefix("BLAKE3:")?;
    let fp_bytes: [u8; 32] = decode_hex_fixed(fp_hex)?;
    let token_bytes: [u8; 32] = decode_hex_fixed(token.trim())?;
    let uuid = Uuid::parse_str(vault_id.trim()).ok()?;

    let mut ipv4s: Vec<std::net::Ipv4Addr> = Vec::new();
    let mut extras: Vec<String> = Vec::new();
    let mut primary_port: Option<u16> = None;

    for raw_addr in addresses.iter().take(4) {
        let (_, authority) = split_host_and_port(raw_addr).ok()?;
        let url = Url::parse(&format!("https://{authority}")).ok()?;
        let port = url.port().unwrap_or(crate::config::DEFAULT_SYNC_PORT);
        let host = url.host_str()?.trim_matches(['[', ']']);
        if primary_port.is_none() {
            primary_port = Some(port);
        }
        if Some(port) == primary_port {
            if let Ok(ip4) = host.parse::<std::net::Ipv4Addr>() {
                if !ipv4s.contains(&ip4) {
                    ipv4s.push(ip4);
                    continue;
                }
                continue;
            }
        }
        if !extras.iter().any(|e| e == &authority) && authority.len() <= u8::MAX as usize {
            extras.push(authority);
        }
    }

    let port = primary_port?;
    if ipv4s.is_empty() && extras.is_empty() {
        return None;
    }

    let short_name = truncate_utf8(device_name.trim(), PAIRING_V2_MAX_NAME_BYTES);

    let mut buf = Vec::with_capacity(112);
    buf.push(PAIRING_V2_VERSION);
    buf.extend_from_slice(&fp_bytes);
    buf.extend_from_slice(&token_bytes);
    buf.extend_from_slice(uuid.as_bytes());
    buf.extend_from_slice(&(expires_at as u32).to_be_bytes());
    buf.extend_from_slice(&port.to_be_bytes());
    buf.push(ipv4s.len() as u8);
    for ip in &ipv4s {
        buf.extend_from_slice(&ip.octets());
    }
    buf.push(extras.len() as u8);
    for ex in &extras {
        buf.push(ex.len() as u8);
        buf.extend_from_slice(ex.as_bytes());
    }
    buf.push(short_name.len() as u8);
    buf.extend_from_slice(short_name.as_bytes());

    Some(format!("{PAIRING_V2_PREFIX}{}", base32_encode_no_pad(&buf)))
}

fn decode_pairing_v2(encoded: &str) -> AppResult<ParsedPairing> {
    let bytes = base32_decode_no_pad(encoded).ok_or(AppError::PairingInvalid)?;
    let mut pos = 0usize;
    let take = |n: usize, pos: &mut usize| -> AppResult<&[u8]> {
        let end = pos.checked_add(n).ok_or(AppError::PairingInvalid)?;
        let slice = bytes.get(*pos..end).ok_or(AppError::PairingInvalid)?;
        *pos = end;
        Ok(slice)
    };

    let version = take(1, &mut pos)?[0];
    if version != PAIRING_V2_VERSION {
        return Err(AppError::PairingInvalid);
    }
    let fp_slice: [u8; 32] = take(32, &mut pos)?
        .try_into()
        .map_err(|_| AppError::PairingInvalid)?;
    let token_slice = take(32, &mut pos)?;
    let uuid_slice: [u8; 16] = take(16, &mut pos)?
        .try_into()
        .map_err(|_| AppError::PairingInvalid)?;
    let exp_bytes: [u8; 4] = take(4, &mut pos)?
        .try_into()
        .map_err(|_| AppError::PairingInvalid)?;
    let port_bytes: [u8; 2] = take(2, &mut pos)?
        .try_into()
        .map_err(|_| AppError::PairingInvalid)?;

    let expires_at = i64::from(u32::from_be_bytes(exp_bytes));
    let port = u16::from_be_bytes(port_bytes);

    let ipv4_count = usize::from(take(1, &mut pos)?[0]);
    if ipv4_count > 8 {
        return Err(AppError::PairingInvalid);
    }
    let mut addresses = Vec::with_capacity(ipv4_count);
    for _ in 0..ipv4_count {
        let oct = take(4, &mut pos)?;
        let ip = std::net::Ipv4Addr::new(oct[0], oct[1], oct[2], oct[3]);
        addresses.push(format!("{ip}:{port}"));
    }

    let extra_count = usize::from(take(1, &mut pos)?[0]);
    if extra_count > 8 {
        return Err(AppError::PairingInvalid);
    }
    for _ in 0..extra_count {
        let len = usize::from(take(1, &mut pos)?[0]);
        let s = std::str::from_utf8(take(len, &mut pos)?).map_err(|_| AppError::PairingInvalid)?;
        addresses.push(s.to_string());
    }

    let name_len = usize::from(take(1, &mut pos)?[0]);
    let device_name =
        std::str::from_utf8(take(name_len, &mut pos)?).map_err(|_| AppError::PairingInvalid)?;

    if addresses.is_empty() {
        return Err(AppError::PairingInvalid);
    }

    Ok(ParsedPairing {
        address: addresses[0].clone(),
        addresses,
        fingerprint: encode_blake3_fingerprint(&fp_slice),
        token: encode_hex_lower(token_slice),
        vault_id: Uuid::from_bytes(uuid_slice).to_string(),
        device_name: device_name.to_string(),
        expires_at,
    })
}

/// Parsed representation of a `zerovault-pair://v1?data=...` URI or raw pairing JSON.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParsedPairing {
    pub address: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    pub fingerprint: String,
    pub token: String,
    pub vault_id: String,
    pub device_name: String,
    pub expires_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PairRequestPayload<'a> {
    token: &'a str,
    peer_id: &'a str,
    peer_name: &'a str,
    vault_id: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairResponsePayload {
    peer_id: String,
    #[serde(default)]
    peer_token: Option<String>,
    server_fingerprint: String,
    vault_id: String,
    #[serde(default)]
    server_device_id: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapRequestPayload<'a> {
    token: &'a str,
    peer_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_name: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapVaultMetaPayload {
    format_version: u32,
    vault_id: String,
    kdf_algorithm: String,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    kdf_salt_b64: String,
    wrapped_vault_key_b64: String,
    wrapped_key_nonce_b64: String,
    created_at: i64,
    updated_at: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapResponsePayload {
    peer_id: String,
    peer_token: String,
    #[serde(default)]
    server_device_id: String,
    server_fingerprint: String,
    server_rev: i64,
    vault_meta: BootstrapVaultMetaPayload,
    #[serde(default)]
    records: Vec<SyncRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ServerErrorPayload {
    error: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncRequestPayload<'a> {
    vault_id: &'a str,
    since_rev: i64,
    records: &'a [SyncRecord],
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncResponsePayload {
    vault_id: String,
    server_rev: i64,
    #[serde(default)]
    records: Vec<SyncRecord>,
    #[serde(default)]
    conflicts_detected: usize,
}

/// Parses a compact `ZVP2:<BASE32>` pairing string, a `zerovault-pair://v1?data=<base64url>` URI,
/// or a raw pairing JSON object.
pub fn parse_pairing_input(raw: &str) -> AppResult<ParsedPairing> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::PairingInvalid);
    }

    let mut parsed: ParsedPairing = if let Some(rest) = trimmed
        .strip_prefix(PAIRING_V2_PREFIX)
        .or_else(|| trimmed.strip_prefix("zvp2:"))
    {
        decode_pairing_v2(rest)?
    } else if trimmed.starts_with("zerovault-pair://") {
        let url = Url::parse(trimmed).map_err(|_| AppError::PairingInvalid)?;
        if url.host_str() != Some("v1") {
            return Err(AppError::PairingInvalid);
        }
        let encoded = url
            .query_pairs()
            .find(|(k, _)| k == "data")
            .map(|(_, v)| v.into_owned())
            .ok_or(AppError::PairingInvalid)?;
        let decoded = sync_engine::b64url_decode(&encoded).map_err(|_| AppError::PairingInvalid)?;
        serde_json::from_slice(&decoded).map_err(|_| AppError::PairingInvalid)?
    } else {
        serde_json::from_str(trimmed).map_err(|_| AppError::PairingInvalid)?
    };

    let primary_address = parsed.address.trim().to_string();
    if primary_address.is_empty()
        || parsed.fingerprint.trim().is_empty()
        || parsed.token.trim().is_empty()
    {
        return Err(AppError::PairingInvalid);
    }

    let mut normalized_addresses = vec![primary_address.clone()];
    for candidate in &parsed.addresses {
        let cleaned = candidate.trim();
        if !cleaned.is_empty()
            && !normalized_addresses
                .iter()
                .any(|existing| existing == cleaned)
        {
            normalized_addresses.push(cleaned.to_string());
        }
    }
    parsed.address = primary_address;
    parsed.addresses = normalized_addresses;

    Ok(parsed)
}

fn split_host_and_port(address: &str) -> AppResult<(String, String)> {
    let trimmed = address
        .trim()
        .strip_prefix("https://")
        .unwrap_or_else(|| address.trim());
    let host_port = trimmed.split('/').next().unwrap_or(trimmed);
    let url = Url::parse(&format!("https://{host_port}")).map_err(|_| AppError::InvalidInput {
        message: "Invalid sync peer address".to_string(),
    })?;
    let host = url
        .host_str()
        .ok_or_else(|| AppError::InvalidInput {
            message: "Sync peer address is missing a host".to_string(),
        })?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port().unwrap_or(crate::config::DEFAULT_SYNC_PORT);
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((host, authority))
}

fn build_server_name(host: &str) -> AppResult<ServerName<'static>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_string()).map_err(|_| AppError::InvalidInput {
        message: "Invalid TLS server host".to_string(),
    })
}

fn map_tls_error(err: &std::io::Error) -> AppError {
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("pin mismatch") || msg.contains("tls pin") {
        AppError::TlsPinMismatch
    } else {
        AppError::SyncError {
            message: "TLS connection to sync peer failed".to_string(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChunkPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chunk_hash: Option<String>,
    encrypted_chunk_b64: String,
    nonce_b64: String,
    size_bytes: usize,
}

fn validate_chunk_hash(raw: &str) -> AppResult<String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::InvalidInput {
            message: "Invalid attachment chunk hash".to_string(),
        });
    }
    Ok(raw.to_ascii_lowercase())
}

/// Returns `true` when the stored `auth_token_hash` holds an outbound client bearer token
/// (`"bearer:<token>"`), meaning this device can initiate HTTPS sync connections to the peer.
/// Server-side paired client rows store `BLAKE3(token)` hex without the prefix and are inbound-only.
pub fn peer_can_initiate_sync(auth_token_hash: &str) -> bool {
    auth_token_hash
        .strip_prefix(CLIENT_TOKEN_PREFIX)
        .is_some_and(|t| !t.is_empty())
}

fn load_peer_and_token(db_path: &Path, peer_id: &str) -> AppResult<(SyncPeerRow, String)> {
    let conn = db::open_connection(db_path)?;
    let peer = db::get_sync_peer(&conn, peer_id)?.ok_or_else(|| AppError::SyncError {
        message: "Sync peer not found".to_string(),
    })?;
    let token = peer
        .auth_token_hash
        .strip_prefix(CLIENT_TOKEN_PREFIX)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| AppError::SyncError {
            message: INBOUND_CLIENT_PEER_ERROR.to_string(),
        })?
        .to_string();
    Ok((peer, token))
}

enum RequestFailure {
    /// Failed at TCP/network reachability layer (timeout, refused, host unreachable);
    /// safe to fall back to another candidate address.
    Network(String),
    /// Reached the peer or failed validation/TLS pin/HTTP parsing; must stop immediately.
    Terminal(AppError),
}

async fn pinned_https_request_inner(
    method: Method,
    address: &str,
    path: &str,
    expected_fingerprint: &str,
    bearer_token: Option<&str>,
    body: Option<Vec<u8>>,
) -> Result<(StatusCode, Vec<u8>), RequestFailure> {
    let (host, authority) = split_host_and_port(address).map_err(RequestFailure::Terminal)?;
    let server_name = build_server_name(&host).map_err(RequestFailure::Terminal)?;
    let tls_config: Arc<rustls::ClientConfig> =
        sync_tls::build_pinned_client_config(expected_fingerprint)
            .map_err(RequestFailure::Terminal)?;

    let tcp_stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&authority))
        .await
        .map_err(|_| RequestFailure::Network("connection timed out".to_string()))?
        .map_err(|err| RequestFailure::Network(err.to_string()))?;

    let connector = TlsConnector::from(tls_config);
    let tls_stream =
        tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp_stream))
            .await
            .map_err(|_| RequestFailure::Network("TLS handshake timed out".to_string()))?
            .map_err(|err| RequestFailure::Terminal(map_tls_error(&err)))?;

    let io = TokioIo::new(tls_stream);
    let (mut sender, conn) = http1::handshake(io).await.map_err(|_| {
        RequestFailure::Terminal(AppError::SyncError {
            message: "HTTP/1 handshake with sync peer failed".to_string(),
        })
    })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut req_builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, &authority)
        .header(header::CONNECTION, "close");
    if body.is_some() {
        req_builder = req_builder.header(header::CONTENT_TYPE, "application/json");
    }
    if let Some(token) = bearer_token {
        req_builder = req_builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }

    let payload = body.unwrap_or_default();
    let req = req_builder
        .body(Full::new(Bytes::from(payload)))
        .map_err(|_| {
            RequestFailure::Terminal(AppError::SyncError {
                message: "Failed to construct sync HTTP request".to_string(),
            })
        })?;

    let resp = tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| {
            RequestFailure::Terminal(AppError::SyncError {
                message: "Sync request timed out".to_string(),
            })
        })?
        .map_err(|_| {
            RequestFailure::Terminal(AppError::SyncError {
                message: "Sync request failed".to_string(),
            })
        })?;

    let status = resp.status();
    let collected = Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
        .collect()
        .await
        .map_err(|_| {
            RequestFailure::Terminal(AppError::SyncError {
                message: "Sync response exceeded size limit or was interrupted".to_string(),
            })
        })?;

    Ok((status, collected.to_bytes().to_vec()))
}

async fn pinned_https_request(
    method: Method,
    address: &str,
    path: &str,
    expected_fingerprint: &str,
    bearer_token: Option<&str>,
    body: Option<Vec<u8>>,
) -> AppResult<(StatusCode, Vec<u8>)> {
    pinned_https_request_inner(
        method,
        address,
        path,
        expected_fingerprint,
        bearer_token,
        body,
    )
    .await
    .map_err(|err| match err {
        RequestFailure::Terminal(app_err) => app_err,
        RequestFailure::Network(reason) => AppError::SyncError {
            message: format!("Could not connect to peer ({address}): {reason}"),
        },
    })
}

async fn pinned_https_post(
    address: &str,
    path: &str,
    expected_fingerprint: &str,
    bearer_token: Option<&str>,
    body: Vec<u8>,
) -> AppResult<(StatusCode, Vec<u8>)> {
    pinned_https_request(
        Method::POST,
        address,
        path,
        expected_fingerprint,
        bearer_token,
        Some(body),
    )
    .await
}

async fn pinned_https_post_with_fallback(
    addresses: &[String],
    path: &str,
    expected_fingerprint: &str,
    bearer_token: Option<&str>,
    body: &[u8],
) -> AppResult<(String, StatusCode, Vec<u8>)> {
    if addresses.is_empty() {
        return Err(AppError::PairingInvalid);
    }

    let mut last_network_error = String::new();
    for address in addresses {
        match pinned_https_request_inner(
            Method::POST,
            address,
            path,
            expected_fingerprint,
            bearer_token,
            Some(body.to_vec()),
        )
        .await
        {
            Ok((status, resp_bytes)) => return Ok((address.clone(), status, resp_bytes)),
            Err(RequestFailure::Terminal(err)) => return Err(err),
            Err(RequestFailure::Network(reason)) => {
                last_network_error = reason;
            }
        }
    }

    let detail = if last_network_error.is_empty() {
        "network unreachable"
    } else {
        &last_network_error
    };
    Err(AppError::SyncError {
        message: format!(
            "Could not connect to peer (tried {}): {detail}",
            addresses.join(", ")
        ),
    })
}

pub fn row_to_peer_info(row: &SyncPeerRow) -> SyncPeerInfo {
    SyncPeerInfo {
        peer_id: row.peer_id.clone(),
        name: row.name.clone(),
        address: row.address.clone(),
        tls_fingerprint: row.tls_fingerprint.clone(),
        last_pulled_rev: row.last_pulled_rev,
        last_pushed_rev: row.last_pushed_rev,
        last_synced_at: row.last_synced_at,
        can_initiate_sync: peer_can_initiate_sync(&row.auth_token_hash),
    }
}

/// Pairs this local vault with a remote ZeroVault HTTPS sync server using a one-time pairing
/// URI or JSON payload, verifying the TLS certificate fingerprint before sending the token.
pub async fn pair_with_server(
    db_path: &Path,
    vault_id: &str,
    raw_pairing: &str,
    custom_name: Option<&str>,
) -> AppResult<SyncPeerInfo> {
    let mut parsed = parse_pairing_input(raw_pairing)?;

    if parsed.expires_at > 0 && parsed.expires_at < Utc::now().timestamp() {
        return Err(AppError::PairingInvalid);
    }
    if !parsed.vault_id.trim().is_empty()
        && !vault_id.trim().is_empty()
        && parsed.vault_id != vault_id
    {
        return Err(AppError::VaultIdMismatch);
    }

    let local_state = {
        let conn = db::open_connection(db_path)?;
        db::get_or_init_sync_state(&conn)?
    };

    let req_payload = PairRequestPayload {
        token: &parsed.token,
        peer_id: &local_state.device_id,
        peer_name: &local_state.device_name,
        vault_id,
    };
    let mut req_body =
        serde_json::to_vec(&req_payload).map_err(|_| AppError::SerializationError)?;

    let post_res = pinned_https_post_with_fallback(
        &parsed.addresses,
        "/api/v1/pair",
        &parsed.fingerprint,
        None,
        &req_body,
    )
    .await;
    req_body.zeroize();
    let (connected_address, status, resp_bytes) = post_res?;

    match status {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => return Err(AppError::PairingInvalid),
        StatusCode::CONFLICT => return Err(AppError::VaultIdMismatch),
        _ => {
            return Err(AppError::SyncError {
                message: format!("Pairing rejected by server (HTTP {})", status.as_u16()),
            })
        }
    }

    let resp: PairResponsePayload =
        serde_json::from_slice(&resp_bytes).map_err(|_| AppError::SyncError {
            message: "Invalid pairing response from server".to_string(),
        })?;

    if !resp.vault_id.trim().is_empty() && !vault_id.trim().is_empty() && resp.vault_id != vault_id
    {
        return Err(AppError::VaultIdMismatch);
    }

    if !constant_time_eq(
        resp.server_fingerprint.as_bytes(),
        parsed.fingerprint.as_bytes(),
    ) {
        return Err(AppError::TlsPinMismatch);
    }

    let stored_peer_id = if !resp.server_device_id.trim().is_empty() {
        resp.server_device_id
    } else {
        resp.peer_id
    };

    let display_name = custom_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let trimmed = parsed.device_name.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        })
        .unwrap_or(&connected_address)
        .to_string();

    // Prefer the fresh 256-bit `peer_token` issued by the server so the one-time
    // QR pairing token is never reused as the permanent Bearer credential.
    // Falls back to `parsed.token` only for backwards compatibility with older peers.
    let mut bearer_token = resp
        .peer_token
        .filter(|t| !t.trim().is_empty())
        .unwrap_or_else(|| parsed.token.clone());
    parsed.token.zeroize();

    let now = Utc::now().timestamp();
    // Client-side storage convention: `sync_peers.auth_token_hash` holds `"bearer:<token>"`
    // in the local 0o600 SQLite vault DB (while the server stores only `BLAKE3(token)` hex).
    // The token is sent exclusively in `Authorization: Bearer <token>` over pinned TLS.
    let peer_row = SyncPeerRow {
        peer_id: stored_peer_id,
        name: display_name,
        address: connected_address,
        tls_fingerprint: parsed.fingerprint,
        auth_token_hash: format!("{CLIENT_TOKEN_PREFIX}{bearer_token}"),
        last_pulled_rev: 0,
        last_pushed_rev: 0,
        last_synced_at: Some(now),
    };
    bearer_token.zeroize();

    let conn = db::open_connection(db_path)?;
    db::upsert_sync_peer(&conn, &peer_row)?;
    Ok(row_to_peer_info(&peer_row))
}

fn cleanup_sqlite_files(path: &Path) {
    let _ = fs::remove_file(path);
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let _ = fs::remove_file(parent.join(format!("{name}-wal")));
        let _ = fs::remove_file(parent.join(format!("{name}-shm")));
    }
}

/// Clones an encrypted vault directly from a running desktop ZeroVault peer over certificate-pinned
/// HTTPS (`POST /api/v1/bootstrap`), verifies `master_password` strictly locally before committing
/// the file to `dest_path`, and registers the remote server as a paired peer for delta sync.
pub async fn clone_vault_from_pairing(
    dest_path: &Path,
    raw_pairing: &str,
    master_password: &str,
    custom_name: Option<&str>,
) -> AppResult<(VaultMetaRow, SecretBox<VaultKeyBytes>, SyncPeerInfo)> {
    if dest_path.exists() {
        return Err(AppError::VaultAlreadyExists);
    }

    let mut parsed = parse_pairing_input(raw_pairing)?;
    if parsed.expires_at > 0 && parsed.expires_at < Utc::now().timestamp() {
        parsed.token.zeroize();
        return Err(AppError::PairingInvalid);
    }

    let local_device_id = Uuid::new_v4().to_string();
    let local_device_name = custom_name.map(str::trim).filter(|s| !s.is_empty());

    let req_payload = BootstrapRequestPayload {
        token: &parsed.token,
        peer_id: &local_device_id,
        peer_name: local_device_name,
    };
    let mut req_body =
        serde_json::to_vec(&req_payload).map_err(|_| AppError::SerializationError)?;
    let post_res = pinned_https_post_with_fallback(
        &parsed.addresses,
        "/api/v1/bootstrap",
        &parsed.fingerprint,
        None,
        &req_body,
    )
    .await;
    req_body.zeroize();
    parsed.token.zeroize();

    let (connected_address, status, resp_bytes) = post_res?;
    match status {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => return Err(AppError::PairingInvalid),
        StatusCode::CONFLICT => return Err(AppError::VaultIdMismatch),
        StatusCode::BAD_REQUEST => {
            let message = serde_json::from_slice::<ServerErrorPayload>(&resp_bytes)
                .ok()
                .map(|e| e.error)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "Bootstrap rejected by server (HTTP 400)".to_string());
            return Err(AppError::SyncError { message });
        }
        _ => {
            return Err(AppError::SyncError {
                message: format!("Bootstrap rejected by server (HTTP {})", status.as_u16()),
            })
        }
    }

    let mut resp: BootstrapResponsePayload =
        serde_json::from_slice(&resp_bytes).map_err(|_| AppError::SyncError {
            message: "Invalid bootstrap response from server".to_string(),
        })?;

    if !constant_time_eq(
        resp.server_fingerprint.as_bytes(),
        parsed.fingerprint.as_bytes(),
    ) {
        resp.peer_token.zeroize();
        return Err(AppError::TlsPinMismatch);
    }

    if !parsed.vault_id.trim().is_empty() && resp.vault_meta.vault_id != parsed.vault_id {
        resp.peer_token.zeroize();
        return Err(AppError::VaultIdMismatch);
    }

    if resp.peer_token.trim().is_empty() {
        resp.peer_token.zeroize();
        return Err(AppError::SyncError {
            message: "Server bootstrap response did not include a peer token".to_string(),
        });
    }

    let kdf_salt = sync_engine::b64_decode(&resp.vault_meta.kdf_salt_b64).map_err(|_| {
        resp.peer_token.zeroize();
        AppError::CorruptedVault
    })?;
    let wrapped_vault_key = sync_engine::b64_decode(&resp.vault_meta.wrapped_vault_key_b64)
        .map_err(|_| {
            resp.peer_token.zeroize();
            AppError::CorruptedVault
        })?;
    let wrapped_key_nonce = sync_engine::b64_decode(&resp.vault_meta.wrapped_key_nonce_b64)
        .map_err(|_| {
            resp.peer_token.zeroize();
            AppError::CorruptedVault
        })?;

    let vault_meta = VaultMetaRow {
        format_version: resp.vault_meta.format_version,
        vault_id: resp.vault_meta.vault_id,
        kdf_algorithm: resp.vault_meta.kdf_algorithm,
        kdf_memory_kib: resp.vault_meta.kdf_memory_kib,
        kdf_iterations: resp.vault_meta.kdf_iterations,
        kdf_parallelism: resp.vault_meta.kdf_parallelism,
        kdf_salt,
        wrapped_vault_key,
        wrapped_key_nonce,
        created_at: resp.vault_meta.created_at,
        updated_at: resp.vault_meta.updated_at,
    };

    let mut raw_records = Vec::with_capacity(resp.records.len());
    for rec in &resp.records {
        match sync_engine::sync_record_to_raw(rec) {
            Ok(raw) => raw_records.push(raw),
            Err(err) => {
                resp.peer_token.zeroize();
                return Err(err);
            }
        }
    }

    let parent = match dest_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if fs::create_dir_all(parent).is_err() {
        resp.peer_token.zeroize();
        return Err(AppError::IoError);
    }

    let base_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.vaultdb");
    let tmp_path = parent.join(format!("{base_name}.tmp.{}", Uuid::new_v4()));

    let commit_result =
        (|| -> AppResult<(VaultMetaRow, SecretBox<VaultKeyBytes>, SyncPeerInfo)> {
            db::create_vault_from_bootstrap(&tmp_path, &vault_meta, &raw_records)?;

            // Verify master password strictly locally before committing the database file.
            let (verified_meta, vault_key) = db::unlock_vault_db(&tmp_path, master_password)?;

            let peer_info = {
                let conn = db::open_connection(&tmp_path)?;
                if let Some(dev_name) = local_device_name {
                    conn.execute(
                        "UPDATE sync_state SET device_id = ?1, device_name = ?2 WHERE id = 1",
                        rusqlite::params![local_device_id, dev_name],
                    )
                    .map_err(|_| AppError::Database)?;
                } else {
                    conn.execute(
                        "UPDATE sync_state SET device_id = ?1 WHERE id = 1",
                        rusqlite::params![local_device_id],
                    )
                    .map_err(|_| AppError::Database)?;
                }

                let local_rev = db::get_or_init_sync_state(&conn)?.local_rev;
                let stored_peer_id = if !resp.server_device_id.trim().is_empty() {
                    resp.server_device_id.clone()
                } else {
                    resp.peer_id.clone()
                };
                let peer_display_name = {
                    let trimmed = parsed.device_name.trim();
                    if trimmed.is_empty() {
                        connected_address.clone()
                    } else {
                        trimmed.to_string()
                    }
                };
                let now = Utc::now().timestamp();
                let peer_row = SyncPeerRow {
                    peer_id: stored_peer_id,
                    name: peer_display_name,
                    address: connected_address.clone(),
                    tls_fingerprint: parsed.fingerprint.clone(),
                    auth_token_hash: format!("{CLIENT_TOKEN_PREFIX}{}", resp.peer_token),
                    last_pulled_rev: resp.server_rev,
                    last_pushed_rev: local_rev,
                    last_synced_at: Some(now),
                };
                db::upsert_sync_peer(&conn, &peer_row)?;

                // Flush WAL into the single temporary file before atomic rename.
                conn.execute_batch(
                    "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;",
                )
                .map_err(|_| AppError::Database)?;

                row_to_peer_info(&peer_row)
            };

            if dest_path.exists() {
                return Err(AppError::VaultAlreadyExists);
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(metadata) = fs::metadata(&tmp_path) {
                    let mut perms = metadata.permissions();
                    perms.set_mode(0o600);
                    let _ = fs::set_permissions(&tmp_path, perms);
                }
            }

            fs::rename(&tmp_path, dest_path).map_err(|_| AppError::IoError)?;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(metadata) = fs::metadata(dest_path) {
                    let mut perms = metadata.permissions();
                    perms.set_mode(0o600);
                    let _ = fs::set_permissions(dest_path, perms);
                }
            }

            Ok((verified_meta, vault_key, peer_info))
        })();

    resp.peer_token.zeroize();

    if commit_result.is_err() {
        cleanup_sqlite_files(&tmp_path);
    }

    commit_result
}

fn load_oriented_luma_image(image_bytes: &[u8]) -> AppResult<GrayImage> {
    if let Ok(reader) = ImageReader::new(std::io::Cursor::new(image_bytes)).with_guessed_format() {
        if let Ok(mut decoder) = reader.into_decoder() {
            let orientation = decoder
                .orientation()
                .unwrap_or(image::metadata::Orientation::NoTransforms);
            if let Ok(mut dyn_img) = DynamicImage::from_decoder(decoder) {
                dyn_img.apply_orientation(orientation);
                return Ok(dyn_img.to_luma8());
            }
        }
    }

    let dyn_img = image::load_from_memory(image_bytes).map_err(|_| AppError::InvalidInput {
        message: "Could not decode image bytes (supported formats: PNG, JPEG, WebP)".to_string(),
    })?;
    Ok(dyn_img.to_luma8())
}

fn resize_luma_max_dim(gray: &GrayImage, max_dim: u32) -> GrayImage {
    let w = gray.width();
    let h = gray.height();
    let longest = w.max(h);
    if longest <= max_dim || longest == 0 {
        return gray.clone();
    }
    let new_w = ((u64::from(w) * u64::from(max_dim)) / u64::from(longest)).max(1) as u32;
    let new_h = ((u64::from(h) * u64::from(max_dim)) / u64::from(longest)).max(1) as u32;
    imageops::resize(gray, new_w, new_h, FilterType::Triangle)
}

fn center_crop_luma(gray: &GrayImage, ratio_num: u32, ratio_den: u32) -> GrayImage {
    let w = gray.width();
    let h = gray.height();
    let crop_w = ((u64::from(w) * u64::from(ratio_num)) / u64::from(ratio_den)).max(1) as u32;
    let crop_h = ((u64::from(h) * u64::from(ratio_num)) / u64::from(ratio_den)).max(1) as u32;
    let x = w.saturating_sub(crop_w) / 2;
    let y = h.saturating_sub(crop_h) / 2;
    imageops::crop_imm(gray, x, y, crop_w, crop_h).to_image()
}

fn stretch_contrast_luma(gray: &GrayImage) -> GrayImage {
    let mut histogram = [0u64; 256];
    let raw = gray.as_raw();
    if raw.is_empty() {
        return gray.clone();
    }
    for &px in raw {
        histogram[usize::from(px)] += 1;
    }

    let total = raw.len() as u64;
    let low_threshold = (total * 5) / 100;
    let high_threshold = (total * 95) / 100;

    let mut cumulative = 0u64;
    let mut p5 = 0u8;
    let mut p95 = 255u8;
    let mut found_low = false;

    for (level, &count) in histogram.iter().enumerate() {
        cumulative += count;
        if !found_low && cumulative >= low_threshold {
            p5 = level as u8;
            found_low = true;
        }
        if cumulative >= high_threshold {
            p95 = level as u8;
            break;
        }
    }

    if p95 <= p5 {
        return gray.clone();
    }

    let span = u32::from(p95 - p5);
    let stretched_bytes: Vec<u8> = raw
        .iter()
        .map(|&v| {
            if v <= p5 {
                0
            } else if v >= p95 {
                255
            } else {
                ((u32::from(v - p5) * 255) / span) as u8
            }
        })
        .collect();

    GrayImage::from_raw(gray.width(), gray.height(), stretched_bytes)
        .unwrap_or_else(|| gray.clone())
}

/// Integral-image adaptive local-mean binarization to overcome uneven LCD glare & shadows.
fn adaptive_threshold_luma(gray: &GrayImage, radius: usize, bias: i32) -> GrayImage {
    let w = gray.width() as usize;
    let h = gray.height() as usize;
    if w == 0 || h == 0 {
        return gray.clone();
    }
    let raw = gray.as_raw();
    let stride = w + 1;
    let mut integral = vec![0u64; stride * (h + 1)];
    for y in 0..h {
        let mut row_sum = 0u64;
        for x in 0..w {
            row_sum += u64::from(raw[y * w + x]);
            integral[(y + 1) * stride + (x + 1)] = integral[y * stride + (x + 1)] + row_sum;
        }
    }

    let mut out = vec![0u8; w * h];
    for y in 0..h {
        let y0 = y.saturating_sub(radius);
        let y1 = (y + radius + 1).min(h);
        for x in 0..w {
            let x0 = x.saturating_sub(radius);
            let x1 = (x + radius + 1).min(w);
            let area = ((x1 - x0) * (y1 - y0)) as u64;
            let sum = integral[y1 * stride + x1] + integral[y0 * stride + x0]
                - integral[y0 * stride + x1]
                - integral[y1 * stride + x0];
            let mean = (sum / area) as i32;
            let px = i32::from(raw[y * w + x]);
            out[y * w + x] = if px < mean - bias { 0 } else { 255 };
        }
    }
    GrayImage::from_raw(gray.width(), gray.height(), out).unwrap_or_else(|| gray.clone())
}

fn try_decode_pairing_qr_luma(gray: GrayImage, saw_non_pairing_qr: &mut bool) -> Option<String> {
    let mut prepared = rqrr::PreparedImage::prepare(gray);
    let grids = prepared.detect_grids();

    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                if parse_pairing_input(trimmed).is_ok() {
                    return Some(trimmed.to_string());
                }
                *saw_non_pairing_qr = true;
            }
        }
    }
    None
}

/// Decodes a pairing QR code from raw PNG/JPEG/WebP image bytes offline using a multi-pass
/// strategy (EXIF orientation, progressive downscaling for monitor moire, center crops,
/// percentile contrast stretching, and adaptive local-mean thresholding) and validates that its
/// payload is a valid `ZVP2:...`, `zerovault-pair://v1?data=...`, or pairing JSON object.
pub fn decode_pairing_qr_image_bytes(image_bytes: &[u8]) -> AppResult<String> {
    if image_bytes.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Image data is empty".to_string(),
        });
    }

    let oriented = load_oriented_luma_image(image_bytes)?;
    let base = if oriented.width() > QR_MAX_BASE_DIM || oriented.height() > QR_MAX_BASE_DIM {
        resize_luma_max_dim(&oriented, QR_MAX_BASE_DIM)
    } else {
        oriented
    };
    let mut saw_non_pairing_qr = false;

    // Pass 1: original resolution (clamped to <= 2400px).
    if let Some(found) = try_decode_pairing_qr_luma(base.clone(), &mut saw_non_pairing_qr) {
        return Ok(found);
    }

    // Pass 2: multi-scale downsampling to eliminate screen pixel moire.
    for &dim in QR_RESIZE_PASSES {
        if base.width() > dim || base.height() > dim {
            if let Some(found) =
                try_decode_pairing_qr_luma(resize_luma_max_dim(&base, dim), &mut saw_non_pairing_qr)
            {
                return Ok(found);
            }
        }
    }

    // Pass 3: 70% and 55% center crops (normal-distance monitor photos).
    let cropped70 = center_crop_luma(&base, 7, 10);
    for &dim in QR_CENTER_CROP_DIMS {
        if let Some(found) = try_decode_pairing_qr_luma(
            resize_luma_max_dim(&cropped70, dim),
            &mut saw_non_pairing_qr,
        ) {
            return Ok(found);
        }
    }
    let cropped55 = center_crop_luma(&base, 55, 100);
    for &dim in &[1200u32, 800u32] {
        if let Some(found) = try_decode_pairing_qr_luma(
            resize_luma_max_dim(&cropped55, dim),
            &mut saw_non_pairing_qr,
        ) {
            return Ok(found);
        }
    }

    // Pass 4: 5%..95% linear contrast stretch for monitor glare / low-contrast captures.
    let stretched = stretch_contrast_luma(&base);
    if let Some(found) = try_decode_pairing_qr_luma(stretched.clone(), &mut saw_non_pairing_qr) {
        return Ok(found);
    }
    if stretched.width() > 1100 || stretched.height() > 1100 {
        if let Some(found) = try_decode_pairing_qr_luma(
            resize_luma_max_dim(&stretched, 1100),
            &mut saw_non_pairing_qr,
        ) {
            return Ok(found);
        }
    }
    let stretched_crop = stretch_contrast_luma(&resize_luma_max_dim(&cropped70, 1000));
    if let Some(found) = try_decode_pairing_qr_luma(stretched_crop, &mut saw_non_pairing_qr) {
        return Ok(found);
    }

    // Pass 5: adaptive local-mean binarization for severe monitor vignetting/glare.
    let adaptive_base = resize_luma_max_dim(&base, 1200);
    let adaptive_radius =
        ((adaptive_base.width().min(adaptive_base.height())) / 24).max(12) as usize;
    if let Some(found) = try_decode_pairing_qr_luma(
        adaptive_threshold_luma(&adaptive_base, adaptive_radius, 6),
        &mut saw_non_pairing_qr,
    ) {
        return Ok(found);
    }
    let adaptive_crop = resize_luma_max_dim(&cropped70, 1000);
    let crop_radius = ((adaptive_crop.width().min(adaptive_crop.height())) / 20).max(10) as usize;
    if let Some(found) = try_decode_pairing_qr_luma(
        adaptive_threshold_luma(&adaptive_crop, crop_radius, 6),
        &mut saw_non_pairing_qr,
    ) {
        return Ok(found);
    }

    if saw_non_pairing_qr {
        return Err(AppError::PairingInvalid);
    }

    Err(AppError::InvalidInput {
        message: "No se detectó el código QR en la imagen. Acércate un poco, toca «Agrandar QR» en tu PC o evita reflejos en la pantalla.".to_string(),
    })
}

/// Performs a bidirectional encrypted delta sync with a paired HTTPS peer.
pub async fn sync_with_peer(
    db_path: &Path,
    vault_id: &str,
    peer_id: &str,
) -> AppResult<SyncSummary> {
    let (peer, mut bearer_token, outgoing, snapshot_rev) = {
        let conn = db::open_connection(db_path)?;
        let peer = db::get_sync_peer(&conn, peer_id)?.ok_or_else(|| AppError::SyncError {
            message: "Sync peer not found".to_string(),
        })?;
        let token = peer
            .auth_token_hash
            .strip_prefix(CLIENT_TOKEN_PREFIX)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| AppError::SyncError {
                message: INBOUND_CLIENT_PEER_ERROR.to_string(),
            })?
            .to_string();
        let state = db::get_or_init_sync_state(&conn)?;
        let outgoing_raw = db::list_raw_records_since(&conn, peer.last_pushed_rev)?;
        let outgoing: Vec<SyncRecord> = outgoing_raw
            .iter()
            .map(sync_engine::raw_to_sync_record)
            .collect();
        (peer, token, outgoing, state.local_rev)
    };

    let pushed_count = outgoing.len();
    let req_payload = SyncRequestPayload {
        vault_id,
        since_rev: peer.last_pulled_rev,
        records: &outgoing,
    };
    let req_body = serde_json::to_vec(&req_payload).map_err(|_| AppError::SerializationError)?;

    let response = pinned_https_post(
        &peer.address,
        "/api/v1/sync",
        &peer.tls_fingerprint,
        Some(&bearer_token),
        req_body,
    )
    .await;
    bearer_token.zeroize();

    let (status, resp_bytes) = response?;
    match status {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => {
            return Err(AppError::SyncError {
                message: "Peer rejected authorization token".to_string(),
            })
        }
        StatusCode::CONFLICT => return Err(AppError::VaultIdMismatch),
        _ => {
            return Err(AppError::SyncError {
                message: format!("Peer sync failed (HTTP {})", status.as_u16()),
            })
        }
    }

    let resp: SyncResponsePayload =
        serde_json::from_slice(&resp_bytes).map_err(|_| AppError::SyncError {
            message: "Invalid sync response from peer".to_string(),
        })?;

    if resp.vault_id != vault_id {
        return Err(AppError::VaultIdMismatch);
    }

    let conn = db::open_connection(db_path)?;
    let merge = sync_engine::apply_incoming_records(&conn, peer_id, &resp.records)?;
    db::mark_all_synced_base_rev(&conn, snapshot_rev)?;

    let now = Utc::now().timestamp();
    let new_pulled_rev = resp.server_rev.max(peer.last_pulled_rev);
    let new_pushed_rev = snapshot_rev.max(peer.last_pushed_rev);
    db::update_peer_cursors(&conn, peer_id, new_pulled_rev, new_pushed_rev, now)?;

    let _ = resp.conflicts_detected;
    Ok(SyncSummary {
        pulled: merge.applied,
        pushed: pushed_count,
        conflicts_detected: merge.conflicts_detected,
        synced_at: now,
    })
}

/// Synchronizes with every paired peer that holds outbound client credentials
/// (`can_initiate_sync == true`), cleanly skipping inbound-only paired clients.
///
/// Returns `(aggregated_summary, succeeded_peer_count)`. When no outbound peers exist,
/// returns an empty `SyncSummary` and `0` without failing.
pub async fn sync_all_outbound_peers(
    db_path: &Path,
    vault_id: &str,
) -> AppResult<(SyncSummary, usize)> {
    let outbound_peer_ids: Vec<String> = {
        let conn = db::open_connection(db_path)?;
        db::list_sync_peers(&conn)?
            .into_iter()
            .filter(|peer| peer_can_initiate_sync(&peer.auth_token_hash))
            .map(|peer| peer.peer_id)
            .collect()
    };

    if outbound_peer_ids.is_empty() {
        return Ok((
            SyncSummary {
                pulled: 0,
                pushed: 0,
                conflicts_detected: 0,
                synced_at: Utc::now().timestamp(),
            },
            0,
        ));
    }

    let mut total_pulled = 0usize;
    let mut total_pushed = 0usize;
    let mut total_conflicts = 0usize;
    let mut latest_synced_at = 0i64;
    let mut succeeded = 0usize;
    let mut last_err: Option<AppError> = None;

    for peer_id in outbound_peer_ids {
        match sync_with_peer(db_path, vault_id, &peer_id).await {
            Ok(summary) => {
                succeeded += 1;
                total_pulled = total_pulled.saturating_add(summary.pulled);
                total_pushed = total_pushed.saturating_add(summary.pushed);
                total_conflicts = total_conflicts.saturating_add(summary.conflicts_detected);
                latest_synced_at = latest_synced_at.max(summary.synced_at);
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    if succeeded == 0 {
        return Err(last_err.unwrap_or_else(|| AppError::SyncError {
            message: "Failed to synchronize with paired peers".to_string(),
        }));
    }

    Ok((
        SyncSummary {
            pulled: total_pulled,
            pushed: total_pushed,
            conflicts_detected: total_conflicts,
            synced_at: latest_synced_at,
        },
        succeeded,
    ))
}

/// Uploads an already-encrypted attachment chunk from `db_path` to a paired HTTPS peer
/// over certificate-pinned TLS.
pub async fn push_chunk_to_peer(db_path: &Path, peer_id: &str, chunk_hash: &str) -> AppResult<()> {
    let normalized = validate_chunk_hash(chunk_hash)?;
    let (peer, mut bearer_token) = load_peer_and_token(db_path, peer_id)?;

    let row = {
        let conn = db::open_connection(db_path)?;
        db::get_attachment_chunk(&conn, &normalized)?.ok_or(AppError::AttachmentNotFound)?
    };

    let req_payload = ChunkPayload {
        chunk_hash: Some(normalized.clone()),
        encrypted_chunk_b64: sync_engine::b64_encode(&row.encrypted_chunk),
        nonce_b64: sync_engine::b64_encode(&row.nonce),
        size_bytes: row.size_bytes,
    };
    let req_body = serde_json::to_vec(&req_payload).map_err(|_| AppError::SerializationError)?;
    let path = format!("/api/v1/chunks/{normalized}");

    let response = pinned_https_request(
        Method::PUT,
        &peer.address,
        &path,
        &peer.tls_fingerprint,
        Some(&bearer_token),
        Some(req_body),
    )
    .await;
    bearer_token.zeroize();

    let (status, _) = response?;
    match status {
        StatusCode::OK | StatusCode::CREATED => Ok(()),
        StatusCode::UNAUTHORIZED => Err(AppError::SyncError {
            message: "Peer rejected authorization token".to_string(),
        }),
        StatusCode::BAD_REQUEST => Err(AppError::InvalidInput {
            message: "Peer rejected attachment chunk payload".to_string(),
        }),
        _ => Err(AppError::SyncError {
            message: format!("Chunk push failed (HTTP {})", status.as_u16()),
        }),
    }
}

/// Downloads an encrypted attachment chunk on demand from a paired HTTPS peer over
/// certificate-pinned TLS and stores it verbatim in `attachment_chunks`.
pub async fn fetch_chunk_from_peer(
    db_path: &Path,
    peer_id: &str,
    chunk_hash: &str,
) -> AppResult<()> {
    let normalized = validate_chunk_hash(chunk_hash)?;
    let (peer, mut bearer_token) = load_peer_and_token(db_path, peer_id)?;
    let path = format!("/api/v1/chunks/{normalized}");

    let response = pinned_https_request(
        Method::GET,
        &peer.address,
        &path,
        &peer.tls_fingerprint,
        Some(&bearer_token),
        None,
    )
    .await;
    bearer_token.zeroize();

    let (status, resp_bytes) = response?;
    match status {
        StatusCode::OK => {}
        StatusCode::NOT_FOUND => return Err(AppError::AttachmentNotFound),
        StatusCode::UNAUTHORIZED => {
            return Err(AppError::SyncError {
                message: "Peer rejected authorization token".to_string(),
            })
        }
        StatusCode::BAD_REQUEST => {
            return Err(AppError::InvalidInput {
                message: "Invalid attachment chunk hash".to_string(),
            })
        }
        _ => {
            return Err(AppError::SyncError {
                message: format!("Chunk fetch failed (HTTP {})", status.as_u16()),
            })
        }
    }

    let payload: ChunkPayload =
        serde_json::from_slice(&resp_bytes).map_err(|_| AppError::SyncError {
            message: "Invalid chunk response from peer".to_string(),
        })?;

    if let Some(body_hash) = &payload.chunk_hash {
        let returned_hash = validate_chunk_hash(body_hash).map_err(|_| AppError::CorruptedVault)?;
        if returned_hash != normalized {
            return Err(AppError::CorruptedVault);
        }
    }

    let encrypted_chunk = sync_engine::b64_decode(&payload.encrypted_chunk_b64)
        .map_err(|_| AppError::CorruptedVault)?;
    let nonce =
        sync_engine::b64_decode(&payload.nonce_b64).map_err(|_| AppError::CorruptedVault)?;
    if nonce.len() != NONCE_LEN {
        return Err(AppError::CorruptedVault);
    }

    let conn = db::open_connection(db_path)?;
    db::put_attachment_chunk(
        &conn,
        &AttachmentChunkRow {
            chunk_hash: normalized,
            encrypted_chunk,
            nonce,
            size_bytes: payload.size_bytes,
            created_at: Utc::now().timestamp(),
        },
    )
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::PathBuf;

    use uuid::Uuid;

    use super::*;
    use crate::models::{ItemKind, VaultItemPayload};
    use crate::services::sync_server;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_login(title: &str, username: &str, password: &str) -> VaultItemPayload {
        VaultItemPayload {
            kind: ItemKind::Login,
            title: title.to_string(),
            username: Some(username.to_string()),
            password: Some(password.to_string()),
            ..Default::default()
        }
    }

    fn run_async<F: std::future::Future>(fut: F) -> F::Output {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build tokio runtime")
            .block_on(fut)
    }

    #[test]
    fn pairing_and_bidirectional_delta_sync_converge_over_localhost_https() {
        run_async(async {
            let dir = TempDir::new("zv-sync-e2e");
            let db_a = dir.path.join("vault_a.vaultdb");
            let db_b = dir.path.join("vault_b.vaultdb");

            // Create Vault A and clone its database file to simulate Vault B (same vault_id & key).
            let (meta, vault_key) =
                db::create_vault_db(&db_a, "StrongSyncTest!2026").expect("create vault A");
            fs::copy(&db_a, &db_b).expect("clone vault A to B");

            // Assign distinct device_id to Vault B so sync treats them as separate peers.
            {
                let conn_b = db::open_connection(&db_b).expect("open B");
                conn_b
                    .execute(
                        "UPDATE sync_state SET device_id = ?1, device_name = 'PeerB' WHERE id = 1",
                        rusqlite::params![Uuid::new_v4().to_string()],
                    )
                    .expect("update B device_id");
            }

            // Write distinct items on A and B while offline.
            let item_a = {
                let conn_a = db::open_connection(&db_a).expect("open A");
                db::upsert_item(
                    &conn_a,
                    &meta.vault_id,
                    &vault_key,
                    None,
                    &make_login("ItemFromA", "alice", "pwd-a"),
                )
                .expect("insert A")
            };
            let item_b = {
                let conn_b = db::open_connection(&db_b).expect("open B");
                db::upsert_item(
                    &conn_b,
                    &meta.vault_id,
                    &vault_key,
                    None,
                    &make_login("ItemFromB", "bob", "pwd-b"),
                )
                .expect("insert B")
            };

            // Start real HTTPS server on Vault A with ephemeral port 0.
            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let mut server =
                sync_server::start_server(db_a.clone(), Some(meta.vault_id.clone()), bind_addr)
                    .expect("start server");
            let status = server.status();
            assert!(status.running);
            assert_ne!(status.port, 0);

            let pairing = sync_server::create_pairing_info(&server, &meta.vault_id, "VaultA")
                .expect("create pairing info");
            assert!(
                pairing.pairing_uri.starts_with("ZVP2:")
                    || pairing.pairing_uri.starts_with("zerovault-pair://v1?data=")
            );
            assert!(pairing.qr_svg.contains("<svg"));
            assert!(pairing.qr_svg.contains("#0b0d12"));
            assert!(pairing.qr_svg.contains("#ffffff"));

            // Pair Vault B using URI.
            let peer_info =
                pair_with_server(&db_b, &meta.vault_id, &pairing.pairing_uri, Some("HostA"))
                    .await
                    .expect("pair B with A");
            assert_eq!(peer_info.name, "HostA");

            // Bidirectional sync.
            let summary = sync_with_peer(&db_b, &meta.vault_id, &peer_info.peer_id)
                .await
                .expect("sync B with A");
            assert_eq!(summary.conflicts_detected, 0);
            assert!(summary.pushed >= 1);
            assert!(summary.pulled >= 1);

            // Verify both vaults converged to the exact same items.
            let items_a = {
                let conn_a = db::open_connection(&db_a).expect("reopen A");
                db::load_all_items(&conn_a, &meta.vault_id, &vault_key).expect("load A")
            };
            let items_b = {
                let conn_b = db::open_connection(&db_b).expect("reopen B");
                db::load_all_items(&conn_b, &meta.vault_id, &vault_key).expect("load B")
            };
            assert_eq!(items_a.len(), 2);
            assert_eq!(items_b.len(), 2);

            let ids_a: Vec<&str> = items_a.iter().map(|i| i.id.as_str()).collect();
            let ids_b: Vec<&str> = items_b.iter().map(|i| i.id.as_str()).collect();
            assert!(ids_a.contains(&item_a.id.as_str()) && ids_a.contains(&item_b.id.as_str()));
            assert!(ids_b.contains(&item_a.id.as_str()) && ids_b.contains(&item_b.id.as_str()));

            server.shutdown();
        });
    }

    #[test]
    fn spoofed_tls_fingerprint_is_rejected_with_pin_mismatch() {
        run_async(async {
            let dir = TempDir::new("zv-sync-pin");
            let db_a = dir.path.join("vault_a.vaultdb");
            let db_b = dir.path.join("vault_b.vaultdb");

            let (meta, _) = db::create_vault_db(&db_a, "PinTestPassword!1").expect("create A");
            fs::copy(&db_a, &db_b).expect("clone to B");

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let mut server =
                sync_server::start_server(db_a.clone(), Some(meta.vault_id.clone()), bind_addr)
                    .expect("start server");
            let pairing = sync_server::create_pairing_info(&server, &meta.vault_id, "VaultA")
                .expect("pair info");

            let mut spoofed = parse_pairing_input(&pairing.pairing_uri).expect("parse pairing");
            spoofed.fingerprint = format!(
                "BLAKE3:{}",
                std::iter::repeat("FF")
                    .take(32)
                    .collect::<Vec<_>>()
                    .join(":")
            );
            let spoofed_json = serde_json::to_string(&spoofed).expect("serialize spoofed");

            let err = pair_with_server(&db_b, &meta.vault_id, &spoofed_json, None)
                .await
                .expect_err("must reject wrong TLS pin");
            assert!(matches!(err, AppError::TlsPinMismatch), "got {err:?}");

            server.shutdown();
        });
    }

    #[test]
    fn reused_one_time_pairing_token_is_rejected() {
        run_async(async {
            let dir = TempDir::new("zv-sync-reuse");
            let db_a = dir.path.join("vault_a.vaultdb");
            let db_b = dir.path.join("vault_b.vaultdb");

            let (meta, _) = db::create_vault_db(&db_a, "ReuseTestPassword!1").expect("create A");
            fs::copy(&db_a, &db_b).expect("clone to B");

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let mut server =
                sync_server::start_server(db_a.clone(), Some(meta.vault_id.clone()), bind_addr)
                    .expect("start server");
            let pairing = sync_server::create_pairing_info(&server, &meta.vault_id, "VaultA")
                .expect("pair info");

            // First pairing succeeds.
            pair_with_server(&db_b, &meta.vault_id, &pairing.pairing_uri, None)
                .await
                .expect("first pairing must succeed");

            // Reusing the same token must fail with PairingInvalid.
            let err = pair_with_server(&db_b, &meta.vault_id, &pairing.pairing_uri, None)
                .await
                .expect_err("second pairing must fail");
            assert!(matches!(err, AppError::PairingInvalid), "got {err:?}");

            server.shutdown();
        });
    }

    #[test]
    fn encrypted_chunk_push_and_fetch_round_trip_over_pinned_https() {
        use crate::services::attachments;

        run_async(async {
            let dir = TempDir::new("zv-sync-chunks");
            let db_a = dir.path.join("vault_a.vaultdb");
            let db_b = dir.path.join("vault_b.vaultdb");

            let (meta, vault_key) =
                db::create_vault_db(&db_a, "ChunkSyncTest!2026").expect("create vault A");
            fs::copy(&db_a, &db_b).expect("clone vault A to B");

            {
                let conn_b = db::open_connection(&db_b).expect("open B");
                conn_b
                    .execute(
                        "UPDATE sync_state SET device_id = ?1, device_name = 'PeerB' WHERE id = 1",
                        rusqlite::params![Uuid::new_v4().to_string()],
                    )
                    .expect("update B device_id");
            }

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let mut server =
                sync_server::start_server(db_a.clone(), Some(meta.vault_id.clone()), bind_addr)
                    .expect("start server");
            let pairing = sync_server::create_pairing_info(&server, &meta.vault_id, "VaultA")
                .expect("pair info");
            let peer_info =
                pair_with_server(&db_b, &meta.vault_id, &pairing.pairing_uri, Some("HostA"))
                    .await
                    .expect("pair B with A");

            // 1. Attach file on B and push its encrypted chunk to A over pinned TLS.
            let push_src = dir.path.join("push.txt");
            let push_bytes = b"encrypted chunk pushed from B to A over pinned TLS";
            fs::write(&push_src, push_bytes).expect("write push src");
            let push_meta = {
                let conn_b = db::open_connection(&db_b).expect("open B");
                attachments::attach_file_to_vault(&conn_b, &meta.vault_id, &vault_key, &push_src, 5)
                    .expect("attach on B")
            };
            let push_hash = &push_meta.chunk_hashes[0];
            push_chunk_to_peer(&db_b, &peer_info.peer_id, push_hash)
                .await
                .expect("push chunk to A");

            {
                let conn_a = db::open_connection(&db_a).expect("open A");
                let decrypted = attachments::read_attachment_bytes(
                    &conn_a,
                    &meta.vault_id,
                    &vault_key,
                    &push_meta,
                )
                .expect("decrypt pushed chunk on A");
                assert_eq!(decrypted.as_slice(), push_bytes.as_slice());
            }

            // 2. Attach file on A and fetch its encrypted chunk from A to B over pinned TLS.
            let fetch_src = dir.path.join("fetch.txt");
            let fetch_bytes = b"encrypted chunk fetched by B from A over pinned TLS";
            fs::write(&fetch_src, fetch_bytes).expect("write fetch src");
            let fetch_meta = {
                let conn_a = db::open_connection(&db_a).expect("open A");
                attachments::attach_file_to_vault(
                    &conn_a,
                    &meta.vault_id,
                    &vault_key,
                    &fetch_src,
                    5,
                )
                .expect("attach on A")
            };
            let fetch_hash = &fetch_meta.chunk_hashes[0];
            fetch_chunk_from_peer(&db_b, &peer_info.peer_id, fetch_hash)
                .await
                .expect("fetch chunk from A");

            {
                let conn_b = db::open_connection(&db_b).expect("open B");
                let decrypted = attachments::read_attachment_bytes(
                    &conn_b,
                    &meta.vault_id,
                    &vault_key,
                    &fetch_meta,
                )
                .expect("decrypt fetched chunk on B");
                assert_eq!(decrypted.as_slice(), fetch_bytes.as_slice());
            }

            // 3. Reusing the one-time QR pairing token as a Bearer credential is rejected with 401.
            let (status, _) = pinned_https_request(
                Method::GET,
                &pairing.address,
                &format!("/api/v1/chunks/{fetch_hash}"),
                &pairing.fingerprint,
                Some(&pairing.token),
                None,
            )
            .await
            .expect("send reused pairing token request");
            assert_eq!(status, StatusCode::UNAUTHORIZED);

            // 3b. Invalid chunk hash (path traversal) with the issued peer token is rejected with 400.
            let (_, peer_token) =
                load_peer_and_token(&db_b, &peer_info.peer_id).expect("load token");
            let (status, _) = pinned_https_request(
                Method::GET,
                &pairing.address,
                "/api/v1/chunks/..%2F..%2Fetc%2Fpasswd",
                &pairing.fingerprint,
                Some(&peer_token),
                None,
            )
            .await
            .expect("send invalid hash request");
            assert_eq!(status, StatusCode::BAD_REQUEST);

            // 4. Unauthenticated request is rejected with 401.
            let (status, _) = pinned_https_request(
                Method::GET,
                &pairing.address,
                &format!("/api/v1/chunks/{fetch_hash}"),
                &pairing.fingerprint,
                None,
                None,
            )
            .await
            .expect("send unauth request");
            assert_eq!(status, StatusCode::UNAUTHORIZED);

            // 5. Missing valid chunk hash returns AttachmentNotFound (404).
            let missing_hash = "0".repeat(64);
            let err = fetch_chunk_from_peer(&db_b, &peer_info.peer_id, &missing_hash)
                .await
                .expect_err("missing chunk must fail");
            assert!(matches!(err, AppError::AttachmentNotFound), "got {err:?}");

            server.shutdown();
        });
    }

    #[test]
    fn bootstrap_clone_rejects_wrong_password_then_clones_and_syncs_over_localhost_https() {
        run_async(async {
            let dir = TempDir::new("zv-bootstrap-e2e");
            let server_db = dir.path.join("desktop.vaultdb");
            let client_dir = dir.path.join("mobile");
            fs::create_dir_all(&client_dir).expect("create mobile dir");
            let client_db = client_dir.join("vault.vaultdb");

            let master_pw = "BootstrapMaster!2026";
            let (meta, vault_key) =
                db::create_vault_db(&server_db, master_pw).expect("create desktop vault");

            let (folder, item_a, item_b) = {
                let conn = db::open_connection(&server_db).expect("open desktop");
                let folder = db::upsert_folder(&conn, &meta.vault_id, &vault_key, None, "Finance")
                    .expect("create folder");
                let mut login_a = make_login("Bank Portal", "alice@example.com", "bank-secret-1");
                login_a.folder_id = Some(folder.id.clone());
                let item_a = db::upsert_item(&conn, &meta.vault_id, &vault_key, None, &login_a)
                    .expect("insert item A");
                let item_b = db::upsert_item(
                    &conn,
                    &meta.vault_id,
                    &vault_key,
                    None,
                    &make_login("Email", "alice@mail.test", "mail-secret-2"),
                )
                .expect("insert item B");
                (folder, item_a, item_b)
            };

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let mut server = sync_server::start_server(
                server_db.clone(),
                Some(meta.vault_id.clone()),
                bind_addr,
            )
            .expect("start server");

            // 1. Wrong master password must fail locally and leave zero files in client_dir.
            let pairing_wrong =
                sync_server::create_pairing_info(&server, &meta.vault_id, "DesktopPC")
                    .expect("create pairing 1");
            let wrong_err = clone_vault_from_pairing(
                &client_db,
                &pairing_wrong.pairing_uri,
                "WrongMasterPassword!999",
                Some("MyPhone"),
            )
            .await
            .expect_err("wrong master password must fail");
            assert!(
                matches!(wrong_err, AppError::InvalidMasterPassword),
                "expected InvalidMasterPassword, got {wrong_err:?}"
            );
            assert!(!client_db.exists());
            let leftover: Vec<_> = fs::read_dir(&client_dir)
                .expect("read client dir")
                .collect();
            assert!(
                leftover.is_empty(),
                "no stray files should remain after failed bootstrap"
            );

            // Reusing the consumed one-time pairing token must fail with PairingInvalid.
            let reuse_err = clone_vault_from_pairing(
                &client_db,
                &pairing_wrong.pairing_uri,
                master_pw,
                Some("MyPhone"),
            )
            .await
            .expect_err("reused pairing token must fail");
            assert!(
                matches!(reuse_err, AppError::PairingInvalid),
                "expected PairingInvalid, got {reuse_err:?}"
            );

            // 2. Fresh pairing token + correct password clones all items & folders.
            let pairing_ok = sync_server::create_pairing_info(&server, &meta.vault_id, "DesktopPC")
                .expect("create pairing 2");
            let (cloned_meta, cloned_key, peer_info) = clone_vault_from_pairing(
                &client_db,
                &pairing_ok.pairing_uri,
                master_pw,
                Some("MyPhone"),
            )
            .await
            .expect("bootstrap clone must succeed");

            assert_eq!(cloned_meta.vault_id, meta.vault_id);
            assert_eq!(peer_info.name, "DesktopPC");
            assert!(client_db.exists());

            {
                let conn_mobile = db::open_connection(&client_db).expect("open cloned db");
                let folders = db::list_folders(&conn_mobile, &cloned_meta.vault_id, &cloned_key)
                    .expect("list cloned folders");
                assert_eq!(folders.len(), 1);
                assert_eq!(folders[0].id, folder.id);
                assert_eq!(folders[0].name, "Finance");

                let items = db::load_all_items(&conn_mobile, &cloned_meta.vault_id, &cloned_key)
                    .expect("load cloned items");
                assert_eq!(items.len(), 2);
                let found_a = items.iter().find(|i| i.id == item_a.id).expect("item A");
                assert_eq!(found_a.payload.title, "Bank Portal");
                assert_eq!(found_a.payload.password.as_deref(), Some("bank-secret-1"));
                assert_eq!(
                    found_a.payload.folder_id.as_deref(),
                    Some(folder.id.as_str())
                );
                let found_b = items.iter().find(|i| i.id == item_b.id).expect("item B");
                assert_eq!(found_b.payload.title, "Email");
            }

            // 3. Immediate subsequent delta sync converges without re-pairing.
            let item_c_server = {
                let conn_srv = db::open_connection(&server_db).expect("open server");
                db::upsert_item(
                    &conn_srv,
                    &meta.vault_id,
                    &vault_key,
                    None,
                    &make_login("AddedOnPC", "pc", "pc-pass"),
                )
                .expect("add item on PC")
            };
            let item_d_mobile = {
                let conn_mob = db::open_connection(&client_db).expect("open mobile");
                db::upsert_item(
                    &conn_mob,
                    &cloned_meta.vault_id,
                    &cloned_key,
                    None,
                    &make_login("AddedOnPhone", "phone", "phone-pass"),
                )
                .expect("add item on Phone")
            };

            let summary = sync_with_peer(&client_db, &cloned_meta.vault_id, &peer_info.peer_id)
                .await
                .expect("immediate delta sync after bootstrap must succeed");
            assert_eq!(summary.conflicts_detected, 0);
            assert_eq!(summary.pushed, 1);
            assert_eq!(summary.pulled, 1);

            let items_srv = {
                let conn_srv = db::open_connection(&server_db).expect("reopen server");
                db::load_all_items(&conn_srv, &meta.vault_id, &vault_key).expect("load server")
            };
            let items_mob = {
                let conn_mob = db::open_connection(&client_db).expect("reopen mobile");
                db::load_all_items(&conn_mob, &cloned_meta.vault_id, &cloned_key)
                    .expect("load mobile")
            };
            assert_eq!(items_srv.len(), 4);
            assert_eq!(items_mob.len(), 4);
            assert!(items_srv.iter().any(|i| i.id == item_d_mobile.id));
            assert!(items_mob.iter().any(|i| i.id == item_c_server.id));

            server.shutdown();
        });
    }

    #[test]
    fn bootstrap_on_headless_server_returns_clear_error() {
        run_async(async {
            let dir = TempDir::new("zv-bootstrap-headless");
            let headless_db = dir.path.join("headless.db");
            let client_db = dir.path.join("mobile.vaultdb");

            {
                let conn = db::open_connection(&headless_db).expect("open headless");
                db::ensure_sync_schema(&conn).expect("init sync schema");
            }

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let mut server = sync_server::start_server(
                headless_db,
                Some("vault-headless".to_string()),
                bind_addr,
            )
            .expect("start headless server");
            let pairing = sync_server::create_pairing_info(&server, "vault-headless", "Headless")
                .expect("create pairing");

            let err = clone_vault_from_pairing(
                &client_db,
                &pairing.pairing_uri,
                "AnyMasterPassword!1",
                None,
            )
            .await
            .expect_err("headless server must reject bootstrap");
            match err {
                AppError::SyncError { message } => {
                    assert!(
                        message.to_lowercase().contains("headless"),
                        "unexpected message: {message}"
                    );
                }
                other => panic!("expected SyncError, got {other:?}"),
            }
            assert!(!client_db.exists());

            server.shutdown();
        });
    }

    fn render_qr_to_png_bytes(data: &str) -> Vec<u8> {
        let code = qrcode::QrCode::new(data.as_bytes()).expect("encode qr");
        let width = code.width();
        let quiet = 4usize;
        let scale = 6usize;
        let img_dim = ((width + quiet * 2) * scale) as u32;
        let mut img = image::GrayImage::from_pixel(img_dim, img_dim, image::Luma([255u8]));
        let colors = code.to_colors();
        for y in 0..width {
            for x in 0..width {
                if matches!(colors[y * width + x], qrcode::Color::Dark) {
                    let px_x = ((x + quiet) * scale) as u32;
                    let px_y = ((y + quiet) * scale) as u32;
                    for dy in 0..scale as u32 {
                        for dx in 0..scale as u32 {
                            img.put_pixel(px_x + dx, px_y + dy, image::Luma([0u8]));
                        }
                    }
                }
            }
        }
        let mut png_bytes = Vec::new();
        let mut cursor = std::io::Cursor::new(&mut png_bytes);
        image::DynamicImage::ImageLuma8(img)
            .write_to(&mut cursor, image::ImageFormat::Png)
            .expect("encode png");
        png_bytes
    }

    #[test]
    fn decode_pairing_qr_image_bytes_round_trips_real_qr_png_and_rejects_invalid() {
        let payload = ParsedPairing {
            address: "192.168.1.42:8443".to_string(),
            addresses: vec![
                "192.168.1.42:8443".to_string(),
                "100.121.189.78:8443".to_string(),
            ],
            fingerprint: "BLAKE3:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF".to_string(),
            token: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            vault_id: "vault-qr-test".to_string(),
            device_name: "StudioPC".to_string(),
            expires_at: Utc::now().timestamp() + 300,
        };
        let encoded =
            sync_engine::b64url_encode(&serde_json::to_vec(&payload).expect("serialize payload"));
        let uri = format!("zerovault-pair://v1?data={encoded}");

        let png_bytes = render_qr_to_png_bytes(&uri);
        let decoded = decode_pairing_qr_image_bytes(&png_bytes).expect("decode valid pairing QR");
        assert_eq!(decoded, uri);

        // A valid QR with non-pairing content must be rejected with PairingInvalid.
        let unrelated_png = render_qr_to_png_bytes("https://example.com/not-a-pairing-code");
        let err = decode_pairing_qr_image_bytes(&unrelated_png)
            .expect_err("unrelated QR must be rejected");
        assert!(matches!(err, AppError::PairingInvalid), "got {err:?}");

        // Corrupt image bytes must be rejected cleanly.
        let err = decode_pairing_qr_image_bytes(b"not-a-valid-image")
            .expect_err("invalid image bytes must fail");
        assert!(matches!(err, AppError::InvalidInput { .. }), "got {err:?}");
    }

    #[test]
    fn decode_pairing_qr_image_bytes_handles_large_framed_low_contrast_monitor_photo() {
        let payload = ParsedPairing {
            address: "192.168.1.69:8443".to_string(),
            addresses: vec![
                "192.168.1.69:8443".to_string(),
                "100.121.189.78:8443".to_string(),
            ],
            fingerprint: "BLAKE3:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99".to_string(),
            token: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
            vault_id: "vault-photo-qr".to_string(),
            device_name: "LinuxDesktop".to_string(),
            expires_at: Utc::now().timestamp() + 300,
        };
        let encoded =
            sync_engine::b64url_encode(&serde_json::to_vec(&payload).expect("serialize payload"));
        let uri = format!("zerovault-pair://v1?data={encoded}");

        let code = qrcode::QrCode::with_error_correction_level(uri.as_bytes(), qrcode::EcLevel::L)
            .expect("encode qr");
        let qr_modules = code.width();
        let quiet = 4usize;
        let scale = 10usize;
        let qr_px = ((qr_modules + quiet * 2) * scale) as u32;

        // Embed the QR in the center of a larger dark-bezel photo (>1600px) with compressed
        // low-contrast tones (dark=75, light=175) simulating a phone photo of a laptop monitor.
        let canvas_w = qr_px.max(2000) + 400;
        let canvas_h = qr_px.max(1500) + 400;
        let mut img = GrayImage::from_pixel(canvas_w, canvas_h, image::Luma([35u8]));
        let offset_x = (canvas_w - qr_px) / 2;
        let offset_y = (canvas_h - qr_px) / 2;

        for y in 0..qr_px {
            for x in 0..qr_px {
                img.put_pixel(offset_x + x, offset_y + y, image::Luma([175u8]));
            }
        }
        let colors = code.to_colors();
        for my in 0..qr_modules {
            for mx in 0..qr_modules {
                if matches!(colors[my * qr_modules + mx], qrcode::Color::Dark) {
                    let px_x = offset_x + ((mx + quiet) * scale) as u32;
                    let px_y = offset_y + ((my + quiet) * scale) as u32;
                    for dy in 0..scale as u32 {
                        for dx in 0..scale as u32 {
                            img.put_pixel(px_x + dx, px_y + dy, image::Luma([75u8]));
                        }
                    }
                }
            }
        }

        let mut png_bytes = Vec::new();
        let mut cursor = std::io::Cursor::new(&mut png_bytes);
        DynamicImage::ImageLuma8(img)
            .write_to(&mut cursor, image::ImageFormat::Png)
            .expect("encode framed png");

        let decoded = decode_pairing_qr_image_bytes(&png_bytes)
            .expect("multi-pass decoder should decode framed low-contrast photo");
        assert_eq!(decoded, uri);
    }

    #[test]
    fn clone_vault_from_pairing_falls_back_to_second_address_and_persists_winner() {
        run_async(async {
            let dir = TempDir::new("zv-bootstrap-fallback");
            let server_db = dir.path.join("desktop.vaultdb");
            let client_db = dir.path.join("mobile.vaultdb");

            let master_pw = "FallbackMaster!2026";
            let (meta, vault_key) =
                db::create_vault_db(&server_db, master_pw).expect("create desktop vault");
            {
                let conn = db::open_connection(&server_db).expect("open desktop");
                db::upsert_item(
                    &conn,
                    &meta.vault_id,
                    &vault_key,
                    None,
                    &make_login("FallbackLogin", "user@example.com", "secret-fallback"),
                )
                .expect("insert item");
            }

            // Reserve and immediately release an ephemeral localhost port so the first candidate
            // address reliably refuses connections without stalling.
            let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
                .expect("bind ephemeral closed port")
                .local_addr()
                .expect("closed local_addr")
                .port();
            let dead_address = format!("127.0.0.1:{closed_port}");

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let mut server = sync_server::start_server(
                server_db.clone(),
                Some(meta.vault_id.clone()),
                bind_addr,
            )
            .expect("start real server");

            let pairing = sync_server::create_pairing_info(&server, &meta.vault_id, "DesktopPC")
                .expect("create pairing");
            let live_address = pairing.address.clone();

            let mut multi_payload =
                parse_pairing_input(&pairing.pairing_uri).expect("parse pairing");
            multi_payload.address = dead_address.clone();
            multi_payload.addresses = vec![dead_address.clone(), live_address.clone()];
            let multi_json =
                serde_json::to_string(&multi_payload).expect("serialize multi-address pairing");

            let (cloned_meta, _cloned_key, peer_info) =
                clone_vault_from_pairing(&client_db, &multi_json, master_pw, Some("AndroidPhone"))
                    .await
                    .expect("clone should fall back to live second address");

            assert_eq!(cloned_meta.vault_id, meta.vault_id);
            assert_eq!(peer_info.address, live_address);

            // Confirm the winning address was persisted in sync_peers.
            let conn_mobile = db::open_connection(&client_db).expect("open cloned db");
            let peers = db::list_sync_peers(&conn_mobile).expect("list peers");
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].address, live_address);

            // When all addresses are unreachable, error must list every attempted address.
            let all_dead_db = dir.path.join("unreachable.vaultdb");
            let mut all_dead = parse_pairing_input(&pairing.pairing_uri).expect("parse");
            all_dead.address = dead_address.clone();
            all_dead.addresses = vec![dead_address.clone(), "127.0.0.1:1".to_string()];
            let all_dead_json = serde_json::to_string(&all_dead).expect("serialize");
            let err = clone_vault_from_pairing(&all_dead_db, &all_dead_json, master_pw, None)
                .await
                .expect_err("all unreachable addresses must fail");
            match err {
                AppError::SyncError { message } => {
                    assert!(
                        message.contains(&dead_address) && message.contains("127.0.0.1:1"),
                        "expected attempted addresses in error, got: {message}"
                    );
                }
                other => panic!("expected SyncError, got {other:?}"),
            }

            server.shutdown();
        });
    }

    #[test]
    fn inbound_client_peers_report_can_initiate_sync_false_and_are_skipped_by_sync_all() {
        assert!(peer_can_initiate_sync("bearer:abc123"));
        assert!(!peer_can_initiate_sync("bearer:"));
        assert!(!peer_can_initiate_sync(""));
        assert!(!peer_can_initiate_sync(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));

        run_async(async {
            let dir = TempDir::new("zv-inbound-peer");
            let db_server = dir.path.join("pc.vaultdb");
            let db_client = dir.path.join("android.vaultdb");

            let (meta, vault_key) =
                db::create_vault_db(&db_server, "InboundPeerTest!2026").expect("create server db");
            fs::copy(&db_server, &db_client).expect("copy db to client");

            {
                let conn_c = db::open_connection(&db_client).expect("open client");
                conn_c
                    .execute(
                        "UPDATE sync_state SET device_id = ?1, device_name = 'AndroidPhone' WHERE id = 1",
                        rusqlite::params![Uuid::new_v4().to_string()],
                    )
                    .expect("set client device id");
                db::upsert_item(
                    &conn_c,
                    &meta.vault_id,
                    &vault_key,
                    None,
                    &make_login("FromAndroid", "user", "pass"),
                )
                .expect("insert item on client");
            }

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let mut server = sync_server::start_server(
                db_server.clone(),
                Some(meta.vault_id.clone()),
                bind_addr,
            )
            .expect("start server");
            let pairing = sync_server::create_pairing_info(&server, &meta.vault_id, "MyPC")
                .expect("create pairing");

            // Client pairs with server.
            let outbound_info = pair_with_server(
                &db_client,
                &meta.vault_id,
                &pairing.pairing_uri,
                Some("MyPC"),
            )
            .await
            .expect("pair client with server");
            assert!(outbound_info.can_initiate_sync);

            // Server now has an inbound client peer row (BLAKE3 hash without "bearer:" prefix).
            let server_peers = {
                let conn_s = db::open_connection(&db_server).expect("open server");
                db::list_sync_peers(&conn_s).expect("list server peers")
            };
            assert_eq!(server_peers.len(), 1);
            let inbound_info = row_to_peer_info(&server_peers[0]);
            assert!(!inbound_info.can_initiate_sync);

            // Direct sync_with_peer from PC to inbound client returns clear Spanish error.
            let err = sync_with_peer(&db_server, &meta.vault_id, &inbound_info.peer_id)
                .await
                .expect_err("syncing inbound peer must fail with clear message");
            match err {
                AppError::SyncError { message } => {
                    assert_eq!(message, INBOUND_CLIENT_PEER_ERROR);
                }
                other => panic!("expected SyncError, got {other:?}"),
            }

            // sync_all_outbound_peers on PC skips inbound peers without error.
            let (summary, synced_count) = sync_all_outbound_peers(&db_server, &meta.vault_id)
                .await
                .expect("sync_all_outbound_peers must skip inbound peers cleanly");
            assert_eq!(synced_count, 0);
            assert_eq!(summary.pulled, 0);
            assert_eq!(summary.pushed, 0);

            // If a vault has BOTH an inbound peer and an outbound peer, sync_all_outbound_peers
            // skips the inbound one and syncs the outbound one.
            {
                let conn_c = db::open_connection(&db_client).expect("open client");
                db::upsert_sync_peer(
                    &conn_c,
                    &SyncPeerRow {
                        peer_id: "inbound-dummy-peer".to_string(),
                        name: "AnotherClient".to_string(),
                        address: "192.168.1.99".to_string(),
                        tls_fingerprint: "BLAKE3:00".to_string(),
                        auth_token_hash:
                            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
                                .to_string(),
                        last_pulled_rev: 0,
                        last_pushed_rev: 0,
                        last_synced_at: None,
                    },
                )
                .expect("insert inbound peer on client db");
            }
            let (mixed_summary, mixed_count) = sync_all_outbound_peers(&db_client, &meta.vault_id)
                .await
                .expect("mixed sync_all_outbound_peers must succeed");
            assert_eq!(mixed_count, 1);
            assert!(mixed_summary.pushed >= 1);

            server.shutdown();
        });
    }

    #[test]
    fn pairing_v2_compact_base32_round_trips_and_shrinks_qr_grid() {
        let addresses = vec![
            "192.168.1.50:8443".to_string(),
            "100.80.90.100:8443".to_string(),
        ];
        let fp = encode_blake3_fingerprint(&[0xAB; 32]);
        let token = "0123456789abcdef".repeat(4);
        let vault_id = "11223344-5566-7788-99aa-bbccddeeff00";
        let expires_at = 1_800_000_000i64;

        let compact = encode_pairing_v2(
            &addresses,
            &fp,
            &token,
            vault_id,
            "Mi-PC-KDE-Escritorio",
            expires_at,
        )
        .expect("encode v2");
        assert!(compact.starts_with(PAIRING_V2_PREFIX));

        let parsed = parse_pairing_input(&compact).expect("parse v2");
        assert_eq!(parsed.address, addresses[0]);
        assert_eq!(parsed.addresses, addresses);
        assert_eq!(parsed.fingerprint, fp);
        assert_eq!(parsed.token, token);
        assert_eq!(parsed.vault_id, vault_id);
        assert_eq!(parsed.expires_at, expires_at);
        assert_eq!(parsed.device_name, "Mi-PC-KDE-Escritorio");

        // Compare QR grid width against legacy v1 JSON URI.
        let v1_json = serde_json::json!({
            "address": addresses[0],
            "addresses": addresses,
            "fingerprint": fp,
            "token": token,
            "vaultId": vault_id,
            "deviceName": "Mi-PC-KDE-Escritorio",
            "expiresAt": expires_at,
        });
        let v1_uri = format!(
            "zerovault-pair://v1?data={}",
            sync_engine::b64url_encode(&serde_json::to_vec(&v1_json).expect("json"))
        );

        let qr_v2 =
            qrcode::QrCode::with_error_correction_level(compact.as_bytes(), qrcode::EcLevel::L)
                .expect("qr v2");
        let qr_v1 =
            qrcode::QrCode::with_error_correction_level(v1_uri.as_bytes(), qrcode::EcLevel::L)
                .expect("qr v1");

        // v2 Alphanumeric QR must be dramatically smaller/chunkier than legacy v1.
        assert!(
            qr_v2.width() <= 53,
            "unexpectedly dense v2 QR: {}x{}",
            qr_v2.width(),
            qr_v2.width()
        );
        assert!(
            qr_v2.width() + 16 < qr_v1.width(),
            "expected v2 ({}) to be much smaller than v1 ({})",
            qr_v2.width(),
            qr_v1.width()
        );

        // Verify decode_pairing_qr_image_bytes decodes a compact v2 PNG even with severe glare/vignette.
        let module_px = 6u32;
        let quiet = 4u32;
        let side = (qr_v2.width() as u32 + quiet * 2) * module_px;
        let colors = qr_v2.to_colors();
        let qw = qr_v2.width();
        let img = GrayImage::from_fn(side, side, |x, y| {
            let mx = x / module_px;
            let my = y / module_px;
            let is_dark = mx >= quiet
                && my >= quiet
                && (mx - quiet) < qw as u32
                && (my - quiet) < qw as u32
                && matches!(
                    colors[((my - quiet) as usize) * qw + ((mx - quiet) as usize)],
                    qrcode::Color::Dark
                );
            // Strong horizontal brightness gradient (simulating uneven monitor glare).
            let bias = ((x * 130) / side) as u8;
            let base = if is_dark { 25u8 } else { 120u8 };
            image::Luma([base.saturating_add(bias)])
        });
        let mut png_bytes = Vec::new();
        DynamicImage::ImageLuma8(img)
            .write_to(
                &mut std::io::Cursor::new(&mut png_bytes),
                image::ImageFormat::Png,
            )
            .expect("encode png");

        let decoded = decode_pairing_qr_image_bytes(&png_bytes).expect("decode glare v2 qr");
        assert_eq!(decoded, compact);
    }
}
