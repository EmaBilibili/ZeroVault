//! Embedded HTTPS synchronization server using Hyper 1.x and `tokio-rustls`.
//!
//! Security invariants:
//! - Serves encrypted delta blobs only; never requires or sees plaintext secrets or master keys.
//! - Uses a persisted self-signed TLS certificate (`BLAKE3` fingerprint) generated via `rcgen`.
//! - Pairing tokens are 256-bit CSPRNG one-time values validated in constant time with a strict TTL.
//! - Authenticated sync requests require `Authorization: Bearer <token>` verified in constant time
//!   against the `BLAKE3` digest stored in `sync_peers.auth_token_hash`.
//! - Request bodies are strictly bounded to prevent memory-exhaustion DoS.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{header, Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};
use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::config::{NONCE_LEN, PAIRING_TOKEN_TTL_SECS, SYNC_PROTOCOL_VERSION};
use crate::error::{AppError, AppResult};
use crate::models::{AttachmentChunkRow, PairingInfo, SyncRecord, SyncServerStatus};
use crate::services::crypto::{constant_time_eq, generate_random_bytes, hash_blake3};
use crate::services::db::{self, SyncPeerRow};
use crate::services::{sync_engine, sync_tls};

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
const MAX_UNAUTH_BODY_BYTES: usize = 32 * 1024; // 32 KiB
const MAX_CONCURRENT_CONNECTIONS: usize = 32;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_SERVE_TIMEOUT: Duration = Duration::from_secs(15);
const PAIRING_TOKEN_BYTES: usize = 32;
const QR_DARK_HEX: &str = "#0b0d12";
const QR_LIGHT_HEX: &str = "#ffffff";
const QR_MIN_DIMENSION_PX: u32 = 480;
const MAX_PAIRING_CANDIDATE_ADDRESSES: usize = 4;
const HEADLESS_BOOTSTRAP_UNSUPPORTED_MSG: &str =
    "Este servidor headless no contiene metadatos de bóveda; usa la app ZeroVault de escritorio";

#[derive(Debug, Clone)]
struct PairingTokenEntry {
    token_hash_hex: String,
    expires_at: i64,
    vault_id: String,
}

/// Live handle controlling the embedded HTTPS sync server lifecycle and ephemeral pairing tokens.
pub struct SyncServerHandle {
    shutdown: Option<oneshot::Sender<()>>,
    status: SyncServerStatus,
    pairing_tokens: Arc<Mutex<HashMap<String, PairingTokenEntry>>>,
    db_path: PathBuf,
}

impl SyncServerHandle {
    /// Returns a snapshot of the server's current network status and TLS fingerprint.
    pub fn status(&self) -> SyncServerStatus {
        self.status.clone()
    }

    /// Returns the vault database path backing this server instance.
    pub fn db_path(&self) -> &PathBuf {
        &self.db_path
    }

    /// Signals the HTTPS accept loop to shut down gracefully.
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        self.status.running = false;
    }
}

impl Drop for SyncServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone)]
struct ServerContext {
    db_path: PathBuf,
    expected_vault_id: Option<String>,
    fingerprint: String,
    pairing_tokens: Arc<Mutex<HashMap<String, PairingTokenEntry>>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthResponse {
    status: &'static str,
    protocol_version: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorResponse<'a> {
    error: &'a str,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairRequest {
    token: String,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    peer_name: Option<String>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    vault_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PairResponse {
    peer_id: String,
    peer_token: String,
    server_fingerprint: String,
    vault_id: String,
    server_device_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapRequest {
    token: String,
    #[serde(default)]
    peer_id: Option<String>,
    #[serde(default)]
    peer_name: Option<String>,
    #[serde(default)]
    address: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapVaultMeta {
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

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct BootstrapResponse {
    peer_id: String,
    peer_token: String,
    server_device_id: String,
    server_fingerprint: String,
    server_rev: i64,
    vault_meta: BootstrapVaultMeta,
    records: Vec<SyncRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncRequest {
    vault_id: String,
    #[serde(default)]
    since_rev: i64,
    #[serde(default)]
    records: Vec<SyncRecord>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SyncResponse {
    vault_id: String,
    server_rev: i64,
    records: Vec<SyncRecord>,
    conflicts_detected: usize,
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

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ChunkPutResponse {
    chunk_hash: String,
    stored: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PairingPayload<'a> {
    address: &'a str,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
    fingerprint: &'a str,
    token: &'a str,
    vault_id: &'a str,
    device_name: &'a str,
    expires_at: i64,
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn hash_token_hex(token: &str) -> String {
    hex_encode(&hash_blake3(token.as_bytes()))
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

fn is_private_lan_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
}

fn is_ignored_virtual_interface(name: &str) -> bool {
    const IGNORED_PREFIXES: &[&str] = &[
        "docker", "br-", "veth", "virbr", "podman", "cni", "flannel", "kube", "lo",
    ];
    let lower = name.trim().to_ascii_lowercase();
    IGNORED_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

fn rank_local_ipv4_addresses(ifaces: Vec<(String, IpAddr)>) -> Vec<String> {
    let mut private_lan = Vec::new();
    let mut tailscale = Vec::new();
    let mut other = Vec::new();

    for (name, ip) in ifaces {
        if is_ignored_virtual_interface(&name) {
            continue;
        }
        if let IpAddr::V4(v4) = ip {
            if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() {
                continue;
            }
            if is_private_lan_ipv4(v4) {
                private_lan.push(v4.to_string());
            } else if is_tailscale_ipv4(v4) {
                tailscale.push(v4.to_string());
            } else {
                other.push(v4.to_string());
            }
        }
    }

    let mut ordered = Vec::new();
    for candidate in private_lan.into_iter().chain(tailscale).chain(other) {
        if !ordered.contains(&candidate) {
            ordered.push(candidate);
        }
    }

    if ordered.is_empty() {
        ordered.push("127.0.0.1".to_string());
    }
    ordered
}

/// Discovers usable local IPv4 addresses, filtering out virtual/container interfaces and
/// prioritizing private LAN ranges (`192.168.x.x`, `10.x.x.x`, `172.16-31.x.x`) over
/// Tailscale (`100.64.0.0/10`) and other interfaces, deduplicated, with `127.0.0.1` fallback.
pub fn discover_local_addresses() -> Vec<String> {
    let ifaces = local_ip_address::list_afinet_netifas().unwrap_or_default();
    rank_local_ipv4_addresses(ifaces)
}

fn resolve_server_addresses(actual_addr: SocketAddr) -> Vec<String> {
    if actual_addr.ip().is_loopback() {
        return vec![actual_addr.ip().to_string()];
    }
    let mut addrs = discover_local_addresses();
    if !actual_addr.ip().is_unspecified() {
        let bound_ip = actual_addr.ip().to_string();
        if !addrs.contains(&bound_ip) {
            addrs.insert(0, bound_ip);
        } else if let Some(pos) = addrs.iter().position(|a| a == &bound_ip) {
            addrs.swap(0, pos);
        }
    }
    addrs
}

fn resolve_db_vault_id(
    conn: &Connection,
    expected_vault_id: Option<&str>,
) -> AppResult<Option<String>> {
    if let Some(expected) = expected_vault_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(expected.to_string()));
    }

    let has_vault_meta: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| AppError::Database)?;

    if has_vault_meta.is_some() {
        let meta = db::load_vault_meta(conn)?;
        return Ok(Some(meta.vault_id));
    }

    let state = db::get_or_init_sync_state(conn)?;
    Ok(state.vault_id.filter(|v| !v.trim().is_empty()))
}

fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(payload)))
        .expect("build HTTP response")
}

fn error_response(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    json_response(status, &ErrorResponse { error: code })
}

async fn read_limited_body(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<Vec<u8>, Response<Full<Bytes>>> {
    let collected = Limited::new(req.into_body(), max_bytes)
        .collect()
        .await
        .map_err(|_| error_response(StatusCode::PAYLOAD_TOO_LARGE, "BODY_TOO_LARGE"))?;
    Ok(collected.to_bytes().to_vec())
}

fn extract_bearer_token(req: &Request<Incoming>) -> Option<String> {
    let value = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let mut parts = value.split_whitespace();
    let scheme = parts.next()?;
    let token = parts.next()?;
    if parts.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() {
        return None;
    }
    Some(token.to_string())
}

fn consume_pairing_token(
    map: &Arc<Mutex<HashMap<String, PairingTokenEntry>>>,
    candidate_token: &str,
) -> Option<PairingTokenEntry> {
    let mut guard = map.lock().ok()?;
    let now = Utc::now().timestamp();
    guard.retain(|_, entry| entry.expires_at >= now);

    let candidate_hash = hash_token_hex(candidate_token);
    let mut matched_key: Option<String> = None;

    for (key, entry) in guard.iter() {
        let is_match = constant_time_eq(entry.token_hash_hex.as_bytes(), candidate_hash.as_bytes());
        if is_match && matched_key.is_none() {
            matched_key = Some(key.clone());
        }
    }

    matched_key.and_then(|key| guard.remove(&key))
}

fn handle_pair(
    ctx: &ServerContext,
    remote_addr: SocketAddr,
    body_bytes: &[u8],
) -> Response<Full<Bytes>> {
    let mut req: PairRequest = match serde_json::from_slice(body_bytes) {
        Ok(parsed) => parsed,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "INVALID_JSON"),
    };

    let mut token = req.token.trim().to_string();
    req.token.zeroize();
    if token.is_empty() {
        return error_response(StatusCode::UNAUTHORIZED, "INVALID_PAIRING_TOKEN");
    }

    let consumed = consume_pairing_token(&ctx.pairing_tokens, &token);
    token.zeroize();
    let Some(entry) = consumed else {
        return error_response(StatusCode::UNAUTHORIZED, "INVALID_PAIRING_TOKEN");
    };

    let conn = match db::open_connection(&ctx.db_path) {
        Ok(c) => c,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    let state = match db::get_or_init_sync_state(&conn) {
        Ok(s) => s,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    let server_vault_id = match resolve_db_vault_id(&conn, ctx.expected_vault_id.as_deref()) {
        Ok(v) => v,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    let req_vault_id = req
        .vault_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let effective_vault_id = match (server_vault_id, req_vault_id) {
        (Some(srv), Some(client)) if srv != client => {
            return error_response(StatusCode::CONFLICT, "VAULT_ID_MISMATCH");
        }
        (Some(srv), _) => srv,
        (None, Some(client)) => {
            if db::set_sync_vault_id(&conn, client).is_err() {
                return error_response(StatusCode::CONFLICT, "VAULT_ID_MISMATCH");
            }
            client.to_string()
        }
        (None, None) => {
            if !entry.vault_id.trim().is_empty() {
                let _ = db::set_sync_vault_id(&conn, &entry.vault_id);
                entry.vault_id
            } else {
                String::new()
            }
        }
    };

    let peer_id = req
        .peer_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let peer_name = req
        .peer_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "Paired Device".to_string());

    let peer_address = req
        .address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| remote_addr.ip().to_string());

    let mut peer_token_bytes = generate_random_bytes::<PAIRING_TOKEN_BYTES>();
    let mut peer_token = hex_encode(&peer_token_bytes);
    peer_token_bytes.zeroize();
    let token_hash_hex = hash_token_hex(&peer_token);
    let now = Utc::now().timestamp();

    let peer = SyncPeerRow {
        peer_id: peer_id.clone(),
        name: peer_name,
        address: peer_address,
        tls_fingerprint: String::new(),
        auth_token_hash: token_hash_hex,
        last_pulled_rev: 0,
        last_pushed_rev: 0,
        last_synced_at: Some(now),
    };

    if db::upsert_sync_peer(&conn, &peer).is_err() {
        peer_token.zeroize();
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR");
    }

    let response = json_response(
        StatusCode::OK,
        &PairResponse {
            peer_id,
            peer_token: peer_token.clone(),
            server_fingerprint: ctx.fingerprint.clone(),
            vault_id: effective_vault_id,
            server_device_id: state.device_id,
        },
    );
    peer_token.zeroize();
    response
}

fn handle_bootstrap(
    ctx: &ServerContext,
    remote_addr: SocketAddr,
    body_bytes: &[u8],
) -> Response<Full<Bytes>> {
    let mut req: BootstrapRequest = match serde_json::from_slice(body_bytes) {
        Ok(parsed) => parsed,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "INVALID_JSON"),
    };

    let mut token = req.token.trim().to_string();
    req.token.zeroize();
    if token.is_empty() {
        return error_response(StatusCode::UNAUTHORIZED, "INVALID_PAIRING_TOKEN");
    }

    let consumed = consume_pairing_token(&ctx.pairing_tokens, &token);
    token.zeroize();
    if consumed.is_none() {
        return error_response(StatusCode::UNAUTHORIZED, "INVALID_PAIRING_TOKEN");
    }

    let conn = match db::open_connection(&ctx.db_path) {
        Ok(c) => c,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    let has_vault_meta: Option<i64> = match conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
    {
        Ok(found) => found,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    if has_vault_meta.is_none() {
        return error_response(StatusCode::BAD_REQUEST, HEADLESS_BOOTSTRAP_UNSUPPORTED_MSG);
    }

    let meta = match db::load_vault_meta(&conn) {
        Ok(m) => m,
        Err(_) => {
            return error_response(StatusCode::BAD_REQUEST, HEADLESS_BOOTSTRAP_UNSUPPORTED_MSG);
        }
    };

    if let Some(expected) = ctx
        .expected_vault_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if expected != meta.vault_id {
            return error_response(StatusCode::CONFLICT, "VAULT_ID_MISMATCH");
        }
    }

    let state = match db::get_or_init_sync_state(&conn) {
        Ok(s) => s,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    let raw_records = match db::list_raw_records_since(&conn, -1) {
        Ok(rows) => rows,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };
    let records: Vec<SyncRecord> = raw_records
        .iter()
        .map(sync_engine::raw_to_sync_record)
        .collect();

    let peer_id = req
        .peer_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let peer_name = req
        .peer_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "Paired Device".to_string());

    let peer_address = req
        .address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| remote_addr.ip().to_string());

    let mut peer_token_bytes = generate_random_bytes::<PAIRING_TOKEN_BYTES>();
    let mut peer_token = hex_encode(&peer_token_bytes);
    peer_token_bytes.zeroize();
    let token_hash_hex = hash_token_hex(&peer_token);
    let now = Utc::now().timestamp();

    let peer = SyncPeerRow {
        peer_id: peer_id.clone(),
        name: peer_name,
        address: peer_address,
        tls_fingerprint: String::new(),
        auth_token_hash: token_hash_hex,
        last_pulled_rev: 0,
        last_pushed_rev: state.local_rev,
        last_synced_at: Some(now),
    };

    if db::upsert_sync_peer(&conn, &peer).is_err() {
        peer_token.zeroize();
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR");
    }

    let response = json_response(
        StatusCode::OK,
        &BootstrapResponse {
            peer_id,
            peer_token: peer_token.clone(),
            server_device_id: state.device_id,
            server_fingerprint: ctx.fingerprint.clone(),
            server_rev: state.local_rev,
            vault_meta: BootstrapVaultMeta {
                format_version: meta.format_version,
                vault_id: meta.vault_id,
                kdf_algorithm: meta.kdf_algorithm,
                kdf_memory_kib: meta.kdf_memory_kib,
                kdf_iterations: meta.kdf_iterations,
                kdf_parallelism: meta.kdf_parallelism,
                kdf_salt_b64: sync_engine::b64_encode(&meta.kdf_salt),
                wrapped_vault_key_b64: sync_engine::b64_encode(&meta.wrapped_vault_key),
                wrapped_key_nonce_b64: sync_engine::b64_encode(&meta.wrapped_key_nonce),
                created_at: meta.created_at,
                updated_at: meta.updated_at,
            },
            records,
        },
    );
    peer_token.zeroize();
    response
}

fn validate_chunk_hash(raw: &str) -> Option<String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(raw.to_ascii_lowercase())
}

fn authenticate_peer(
    conn: &Connection,
    bearer_token: Option<String>,
) -> Result<SyncPeerRow, Response<Full<Bytes>>> {
    let Some(mut token) = bearer_token else {
        return Err(error_response(StatusCode::UNAUTHORIZED, "UNAUTHORIZED"));
    };
    let token_hash_hex = hash_token_hex(&token);
    token.zeroize();

    let peers = db::list_sync_peers(conn)
        .map_err(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"))?;

    // Constant-time scan across all stored peer hashes without short-circuiting.
    let mut matched_peer: Option<SyncPeerRow> = None;
    for peer in peers {
        let is_match = constant_time_eq(peer.auth_token_hash.as_bytes(), token_hash_hex.as_bytes());
        if is_match && matched_peer.is_none() {
            matched_peer = Some(peer);
        }
    }

    matched_peer.ok_or_else(|| error_response(StatusCode::UNAUTHORIZED, "UNAUTHORIZED"))
}

fn handle_sync(
    ctx: &ServerContext,
    conn: &Connection,
    peer: &SyncPeerRow,
    body_bytes: &[u8],
) -> Response<Full<Bytes>> {
    let req: SyncRequest = match serde_json::from_slice(body_bytes) {
        Ok(parsed) => parsed,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "INVALID_JSON"),
    };

    let req_vault_id = req.vault_id.trim();
    if req_vault_id.is_empty() {
        return error_response(StatusCode::BAD_REQUEST, "VAULT_ID_REQUIRED");
    }

    let server_vault_id = match resolve_db_vault_id(conn, ctx.expected_vault_id.as_deref()) {
        Ok(v) => v,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    let resolved_vault_id = match server_vault_id {
        Some(srv) if srv != req_vault_id => {
            return error_response(StatusCode::CONFLICT, "VAULT_ID_MISMATCH");
        }
        Some(srv) => srv,
        None => {
            if db::set_sync_vault_id(conn, req_vault_id).is_err() {
                return error_response(StatusCode::CONFLICT, "VAULT_ID_MISMATCH");
            }
            req_vault_id.to_string()
        }
    };

    let merge = match sync_engine::apply_incoming_records(conn, &peer.peer_id, &req.records) {
        Ok(m) => m,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "INVALID_SYNC_RECORD"),
    };

    let outgoing_raw = match db::list_raw_records_since(conn, req.since_rev) {
        Ok(rows) => rows,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };
    let outgoing: Vec<SyncRecord> = outgoing_raw
        .iter()
        .map(sync_engine::raw_to_sync_record)
        .collect();

    let server_rev = match db::get_or_init_sync_state(conn) {
        Ok(s) => s.local_rev,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    let incoming_max_rev = req
        .records
        .iter()
        .map(|r| r.rev)
        .max()
        .unwrap_or(peer.last_pulled_rev);
    let now = Utc::now().timestamp();
    let _ = db::update_peer_cursors(
        conn,
        &peer.peer_id,
        incoming_max_rev.max(peer.last_pulled_rev),
        server_rev.max(peer.last_pushed_rev),
        now,
    );

    json_response(
        StatusCode::OK,
        &SyncResponse {
            vault_id: resolved_vault_id,
            server_rev,
            records: outgoing,
            conflicts_detected: merge.conflicts_detected,
        },
    )
}

fn handle_get_chunk(
    ctx: &ServerContext,
    bearer_token: Option<String>,
    raw_hash: &str,
) -> Response<Full<Bytes>> {
    let conn = match db::open_connection(&ctx.db_path) {
        Ok(c) => c,
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    if let Err(resp) = authenticate_peer(&conn, bearer_token) {
        return resp;
    }

    let Some(chunk_hash) = validate_chunk_hash(raw_hash) else {
        return error_response(StatusCode::BAD_REQUEST, "INVALID_CHUNK_HASH");
    };

    let row = match db::get_attachment_chunk(&conn, &chunk_hash) {
        Ok(Some(r)) => r,
        Ok(None) => return error_response(StatusCode::NOT_FOUND, "CHUNK_NOT_FOUND"),
        Err(_) => return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"),
    };

    json_response(
        StatusCode::OK,
        &ChunkPayload {
            chunk_hash: Some(row.chunk_hash),
            encrypted_chunk_b64: sync_engine::b64_encode(&row.encrypted_chunk),
            nonce_b64: sync_engine::b64_encode(&row.nonce),
            size_bytes: row.size_bytes,
        },
    )
}

fn handle_put_chunk(
    conn: &Connection,
    chunk_hash: String,
    body_bytes: &[u8],
) -> Response<Full<Bytes>> {
    let req: ChunkPayload = match serde_json::from_slice(body_bytes) {
        Ok(parsed) => parsed,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "INVALID_JSON"),
    };

    if let Some(body_hash) = &req.chunk_hash {
        match validate_chunk_hash(body_hash) {
            Some(normalized) if normalized == chunk_hash => {}
            _ => return error_response(StatusCode::BAD_REQUEST, "CHUNK_HASH_MISMATCH"),
        }
    }

    let encrypted_chunk = match sync_engine::b64_decode(&req.encrypted_chunk_b64) {
        Ok(bytes) => bytes,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "INVALID_BASE64"),
    };
    let nonce = match sync_engine::b64_decode(&req.nonce_b64) {
        Ok(bytes) => bytes,
        Err(_) => return error_response(StatusCode::BAD_REQUEST, "INVALID_BASE64"),
    };

    if nonce.len() != NONCE_LEN || encrypted_chunk.len() > MAX_BODY_BYTES {
        return error_response(StatusCode::BAD_REQUEST, "INVALID_CHUNK_PAYLOAD");
    }

    let row = AttachmentChunkRow {
        chunk_hash: chunk_hash.clone(),
        encrypted_chunk,
        nonce,
        size_bytes: req.size_bytes,
        created_at: Utc::now().timestamp(),
    };

    if db::put_attachment_chunk(conn, &row).is_err() {
        return error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR");
    }

    json_response(
        StatusCode::OK,
        &ChunkPutResponse {
            chunk_hash,
            stored: true,
        },
    )
}

fn open_and_authenticate(
    ctx: &ServerContext,
    bearer_token: Option<String>,
) -> Result<(Connection, SyncPeerRow), Response<Full<Bytes>>> {
    let conn = db::open_connection(&ctx.db_path)
        .map_err(|_| error_response(StatusCode::INTERNAL_SERVER_ERROR, "DATABASE_ERROR"))?;
    let peer = authenticate_peer(&conn, bearer_token)?;
    Ok((conn, peer))
}

async fn route_request(
    ctx: ServerContext,
    remote_addr: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let response = if let Some(raw_hash) = path.strip_prefix("/api/v1/chunks/") {
        let bearer = extract_bearer_token(&req);
        match method {
            Method::GET => handle_get_chunk(&ctx, bearer, raw_hash),
            Method::PUT => match open_and_authenticate(&ctx, bearer) {
                Ok((conn, _peer)) => match validate_chunk_hash(raw_hash) {
                    Some(chunk_hash) => match read_limited_body(req, MAX_BODY_BYTES).await {
                        Ok(bytes) => handle_put_chunk(&conn, chunk_hash, &bytes),
                        Err(resp) => resp,
                    },
                    None => error_response(StatusCode::BAD_REQUEST, "INVALID_CHUNK_HASH"),
                },
                Err(resp) => resp,
            },
            _ => error_response(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED"),
        }
    } else {
        match (method, path.as_str()) {
            (Method::GET, "/api/v1/health") => json_response(
                StatusCode::OK,
                &HealthResponse {
                    status: "ok",
                    protocol_version: SYNC_PROTOCOL_VERSION,
                },
            ),
            (Method::POST, "/api/v1/pair") => {
                match read_limited_body(req, MAX_UNAUTH_BODY_BYTES).await {
                    Ok(bytes) => handle_pair(&ctx, remote_addr, &bytes),
                    Err(resp) => resp,
                }
            }
            (Method::POST, "/api/v1/bootstrap") => {
                match read_limited_body(req, MAX_UNAUTH_BODY_BYTES).await {
                    Ok(bytes) => handle_bootstrap(&ctx, remote_addr, &bytes),
                    Err(resp) => resp,
                }
            }
            (Method::POST, "/api/v1/sync") => {
                let bearer = extract_bearer_token(&req);
                match open_and_authenticate(&ctx, bearer) {
                    Ok((conn, peer)) => match read_limited_body(req, MAX_BODY_BYTES).await {
                        Ok(bytes) => handle_sync(&ctx, &conn, &peer, &bytes),
                        Err(resp) => resp,
                    },
                    Err(resp) => resp,
                }
            }
            (_, "/api/v1/health" | "/api/v1/pair" | "/api/v1/bootstrap" | "/api/v1/sync") => {
                error_response(StatusCode::METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED")
            }
            _ => error_response(StatusCode::NOT_FOUND, "NOT_FOUND"),
        }
    };

    Ok(response)
}

async fn accept_or_shutdown(
    listener: &TcpListener,
    shutdown_rx: &mut oneshot::Receiver<()>,
) -> Option<std::io::Result<(tokio::net::TcpStream, SocketAddr)>> {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::Poll;

    std::future::poll_fn(|cx| {
        if Pin::new(&mut *shutdown_rx).poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        match listener.poll_accept(cx) {
            Poll::Ready(res) => Poll::Ready(Some(res)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

async fn run_accept_loop(
    std_listener: StdTcpListener,
    acceptor: TlsAcceptor,
    ctx: ServerContext,
    mut shutdown_rx: oneshot::Receiver<()>,
) {
    let listener = match TcpListener::from_std(std_listener) {
        Ok(l) => l,
        Err(_) => return,
    };
    let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    while let Some(accepted) = accept_or_shutdown(&listener, &mut shutdown_rx).await {
        let (tcp_stream, remote_addr) = match accepted {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&conn_semaphore).try_acquire_owned() else {
            drop(tcp_stream);
            continue;
        };
        let conn_acceptor = acceptor.clone();
        let conn_ctx = ctx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let tls_stream =
                match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, conn_acceptor.accept(tcp_stream))
                    .await
                {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
            let io = TokioIo::new(tls_stream);
            let service = service_fn(move |req| route_request(conn_ctx.clone(), remote_addr, req));
            let _ = tokio::time::timeout(
                HTTP_SERVE_TIMEOUT,
                http1::Builder::new().serve_connection(io, service),
            )
            .await;
        });
    }
}

/// Starts the embedded HTTPS sync server bound to `bind_addr`.
///
/// Supports ephemeral port `0` and updates the returned [`SyncServerHandle`]'s status
/// with the actual OS-assigned `port` and `bind_address`. Works both inside an existing
/// Tokio runtime and from synchronous callers (spawning a lightweight runtime thread if needed).
pub fn start_server(
    db_path: PathBuf,
    expected_vault_id: Option<String>,
    bind_addr: SocketAddr,
) -> AppResult<SyncServerHandle> {
    let conn = db::open_connection(&db_path)?;
    db::get_or_init_sync_state(&conn)?;

    let normalized_expected_vault = expected_vault_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref vid) = normalized_expected_vault {
        // Only bind into sync_state when the DB is headless (no vault_meta table).
        let has_vault_meta: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault_meta' LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| AppError::Database)?;
        if has_vault_meta.is_some() {
            let meta = db::load_vault_meta(&conn)?;
            if meta.vault_id != *vid {
                return Err(AppError::VaultIdMismatch);
            }
        } else {
            db::set_sync_vault_id(&conn, vid)?;
        }
    }

    let std_listener = StdTcpListener::bind(bind_addr).map_err(|_| AppError::SyncError {
        message: "Failed to bind sync server address".to_string(),
    })?;
    let actual_addr = std_listener.local_addr().map_err(|_| AppError::SyncError {
        message: "Failed to determine bound sync server address".to_string(),
    })?;
    std_listener
        .set_nonblocking(true)
        .map_err(|_| AppError::SyncError {
            message: "Failed to configure non-blocking sync listener".to_string(),
        })?;

    let addresses = resolve_server_addresses(actual_addr);
    let (cert_pem, key_pem, fingerprint) =
        sync_tls::generate_or_load_tls_identity(&conn, &addresses)?;
    let server_config = sync_tls::build_server_config(&cert_pem, &key_pem)?;
    let acceptor = TlsAcceptor::from(server_config);
    drop(conn);

    let pairing_tokens = Arc::new(Mutex::new(HashMap::new()));
    let ctx = ServerContext {
        db_path: db_path.clone(),
        expected_vault_id: normalized_expected_vault,
        fingerprint: fingerprint.clone(),
        pairing_tokens: Arc::clone(&pairing_tokens),
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    if let Ok(rt_handle) = tokio::runtime::Handle::try_current() {
        rt_handle.spawn(run_accept_loop(std_listener, acceptor, ctx, shutdown_rx));
    } else {
        thread::Builder::new()
            .name("zerovault-sync-server".to_string())
            .spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    rt.block_on(run_accept_loop(std_listener, acceptor, ctx, shutdown_rx));
                }
            })
            .map_err(|_| AppError::SyncError {
                message: "Failed to spawn sync server runtime thread".to_string(),
            })?;
    }

    let status = SyncServerStatus {
        running: true,
        bind_address: actual_addr.to_string(),
        addresses,
        fingerprint: Some(fingerprint),
        port: actual_addr.port(),
    };

    Ok(SyncServerHandle {
        shutdown: Some(shutdown_tx),
        status,
        pairing_tokens,
        db_path,
    })
}

/// Generates a fresh one-time pairing token, stores its `BLAKE3` hash with TTL,
/// builds a `zerovault-pair://v1?data=...` URI, and renders a high-contrast QR SVG.
pub fn create_pairing_info(
    handle: &SyncServerHandle,
    vault_id: &str,
    device_name: &str,
) -> AppResult<PairingInfo> {
    if !handle.status.running {
        return Err(AppError::SyncError {
            message: "Sync server is not running".to_string(),
        });
    }

    let fingerprint = handle
        .status
        .fingerprint
        .clone()
        .ok_or_else(|| AppError::SyncError {
            message: "Sync server TLS fingerprint is unavailable".to_string(),
        })?;

    let mut candidate_addresses = Vec::new();
    for candidate_host in &handle.status.addresses {
        let formatted = format_host_port(candidate_host, handle.status.port);
        if !candidate_addresses.contains(&formatted) {
            candidate_addresses.push(formatted);
            if candidate_addresses.len() >= MAX_PAIRING_CANDIDATE_ADDRESSES {
                break;
            }
        }
    }
    if candidate_addresses.is_empty() {
        candidate_addresses.push(format_host_port("127.0.0.1", handle.status.port));
    }
    let address = candidate_addresses[0].clone();

    let token_bytes = generate_random_bytes::<PAIRING_TOKEN_BYTES>();
    let token = hex_encode(&token_bytes);
    let token_hash_hex = hash_token_hex(&token);
    let expires_at = Utc::now().timestamp() + PAIRING_TOKEN_TTL_SECS;

    {
        let mut guard = handle
            .pairing_tokens
            .lock()
            .map_err(|_| AppError::SyncError {
                message: "Pairing token store is unavailable".to_string(),
            })?;
        let now = Utc::now().timestamp();
        guard.retain(|_, entry| entry.expires_at >= now);
        guard.insert(
            token_hash_hex.clone(),
            PairingTokenEntry {
                token_hash_hex,
                expires_at,
                vault_id: vault_id.to_string(),
            },
        );
    }

    let pairing_uri = crate::services::sync_client::encode_pairing_v2(
        &candidate_addresses,
        &fingerprint,
        &token,
        vault_id,
        device_name,
        expires_at,
    )
    .unwrap_or_else(|| {
        let payload = PairingPayload {
            address: &address,
            addresses: candidate_addresses,
            fingerprint: &fingerprint,
            token: &token,
            vault_id,
            device_name,
            expires_at,
        };
        let payload_json = serde_json::to_vec(&payload).unwrap_or_default();
        let encoded = sync_engine::b64url_encode(&payload_json);
        format!("zerovault-pair://v1?data={encoded}")
    });

    let code =
        QrCode::with_error_correction_level(pairing_uri.as_bytes(), EcLevel::L).map_err(|_| {
            AppError::SyncError {
                message: "Pairing URI exceeds QR code capacity".to_string(),
            }
        })?;
    let raw_svg = code
        .render()
        .min_dimensions(QR_MIN_DIMENSION_PX, QR_MIN_DIMENSION_PX)
        .quiet_zone(true)
        .dark_color(svg::Color(QR_DARK_HEX))
        .light_color(svg::Color(QR_LIGHT_HEX))
        .build();
    let qr_svg = match raw_svg.find("<svg") {
        Some(idx) => raw_svg[idx..].to_string(),
        None => raw_svg,
    };

    Ok(PairingInfo {
        address,
        fingerprint,
        token,
        expires_at,
        qr_svg,
        pairing_uri,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_local_addresses_returns_deduplicated_non_empty_list() {
        let addrs = discover_local_addresses();
        assert!(!addrs.is_empty());
        let mut unique = addrs.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), addrs.len());
    }

    #[test]
    fn rank_local_ipv4_prioritizes_private_lan_over_tailscale_and_filters_virtual_ifaces() {
        let ranked = rank_local_ipv4_addresses(vec![
            ("lo".to_string(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            (
                "docker0".to_string(),
                IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1)),
            ),
            (
                "br-9c12ab34".to_string(),
                IpAddr::V4(Ipv4Addr::new(172, 18, 0, 1)),
            ),
            (
                "veth1a2b3c".to_string(),
                IpAddr::V4(Ipv4Addr::new(10, 244, 0, 1)),
            ),
            (
                "virbr0".to_string(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 122, 1)),
            ),
            (
                "podman0".to_string(),
                IpAddr::V4(Ipv4Addr::new(10, 88, 0, 1)),
            ),
            ("cni0".to_string(), IpAddr::V4(Ipv4Addr::new(10, 244, 1, 1))),
            (
                "flannel.1".to_string(),
                IpAddr::V4(Ipv4Addr::new(10, 244, 2, 1)),
            ),
            (
                "kube-ipvs0".to_string(),
                IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
            ),
            (
                "tailscale0".to_string(),
                IpAddr::V4(Ipv4Addr::new(100, 121, 189, 78)),
            ),
            (
                "eth2".to_string(),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            ),
            (
                "enp3s0".to_string(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 69)),
            ),
            (
                "wlan0".to_string(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 69)),
            ),
        ]);

        assert_eq!(
            ranked,
            vec![
                "192.168.1.69".to_string(),
                "100.121.189.78".to_string(),
                "203.0.113.10".to_string(),
            ]
        );
    }

    #[test]
    fn tailscale_and_private_ipv4_classifiers_match_rfc_ranges() {
        assert!(is_tailscale_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(is_tailscale_ipv4(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!is_tailscale_ipv4(Ipv4Addr::new(100, 63, 255, 255)));
        assert!(!is_tailscale_ipv4(Ipv4Addr::new(100, 128, 0, 1)));

        assert!(is_private_lan_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(172, 16, 0, 1)));
        assert!(is_private_lan_ipv4(Ipv4Addr::new(192, 168, 1, 10)));
        assert!(!is_private_lan_ipv4(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn expired_and_reused_pairing_tokens_are_rejected() {
        let tokens = Arc::new(Mutex::new(HashMap::new()));
        let expired_token = "expired-test-token";
        let expired_hash = hash_token_hex(expired_token);
        tokens.lock().expect("lock").insert(
            expired_hash.clone(),
            PairingTokenEntry {
                token_hash_hex: expired_hash,
                expires_at: Utc::now().timestamp() - 1,
                vault_id: "vault-1".to_string(),
            },
        );
        assert!(consume_pairing_token(&tokens, expired_token).is_none());

        let valid_token = "one-time-test-token";
        let valid_hash = hash_token_hex(valid_token);
        tokens.lock().expect("lock").insert(
            valid_hash.clone(),
            PairingTokenEntry {
                token_hash_hex: valid_hash,
                expires_at: Utc::now().timestamp() + 60,
                vault_id: "vault-1".to_string(),
            },
        );
        assert!(consume_pairing_token(&tokens, "wrong-token").is_none());
        assert!(consume_pairing_token(&tokens, valid_token).is_some());
        assert!(consume_pairing_token(&tokens, valid_token).is_none());
    }

    #[test]
    fn handle_pair_issues_fresh_peer_token_distinct_from_pairing_token() {
        let dir = std::env::temp_dir().join(format!("zv-pair-fresh-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("vault.vaultdb");
        let (meta, _) = db::create_vault_db(&db_path, "PairPass!1").expect("create vault");

        let pairing_token = "a".repeat(64);
        let pairing_hash = hash_token_hex(&pairing_token);
        let tokens = Arc::new(Mutex::new(HashMap::new()));
        tokens.lock().expect("lock").insert(
            pairing_hash.clone(),
            PairingTokenEntry {
                token_hash_hex: pairing_hash.clone(),
                expires_at: Utc::now().timestamp() + 60,
                vault_id: meta.vault_id.clone(),
            },
        );
        let ctx = ServerContext {
            db_path: db_path.clone(),
            expected_vault_id: Some(meta.vault_id.clone()),
            fingerprint: "fp-test".to_string(),
            pairing_tokens: tokens,
        };
        let body = serde_json::to_vec(&serde_json::json!({
            "token": pairing_token,
            "peerId": "peer-1",
            "peerName": "Phone",
            "vaultId": meta.vault_id,
        }))
        .expect("serialize");
        let resp = handle_pair(
            &ctx,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            &body,
        );
        assert_eq!(resp.status(), StatusCode::OK);
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt");
        let bytes = rt
            .block_on(resp.into_body().collect())
            .expect("collect")
            .to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("parse json");
        let issued = parsed
            .get("peerToken")
            .and_then(serde_json::Value::as_str)
            .expect("peerToken present");
        assert_eq!(issued.len(), 64);
        assert_ne!(issued, pairing_token);

        let conn = db::open_connection(&db_path).expect("open db");
        let peer = db::get_sync_peer(&conn, "peer-1")
            .expect("query peer")
            .expect("peer stored");
        assert_eq!(peer.auth_token_hash, hash_token_hex(issued));
        assert_ne!(peer.auth_token_hash, pairing_hash);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unauth_sync_and_oversized_pair_are_rejected_before_buffering() {
        let dir = std::env::temp_dir().join(format!("zv-preauth-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("vault.vaultdb");
        let (meta, _) = db::create_vault_db(&db_path, "PreAuth!1").expect("create vault");
        let handle = start_server(
            db_path.clone(),
            Some(meta.vault_id.clone()),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .expect("start server");
        let status = handle.status();
        let addr = format!("127.0.0.1:{}", status.port);
        let fp = status.fingerprint.clone().expect("fingerprint");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("rt");
        rt.block_on(async {
            use hyper::client::conn::http1 as client_http1;
            use tokio::net::TcpStream;
            use tokio_rustls::TlsConnector;

            let tls_cfg = sync_tls::build_pinned_client_config(&fp).expect("pinned cfg");
            let connector = TlsConnector::from(tls_cfg);

            // 1. Oversized /api/v1/pair (> 32 KiB) returns 413.
            let tcp = TcpStream::connect(&addr).await.expect("tcp");
            let tls = connector
                .connect(
                    rustls::pki_types::ServerName::IpAddress(
                        IpAddr::V4(Ipv4Addr::LOCALHOST).into(),
                    ),
                    tcp,
                )
                .await
                .expect("tls");
            let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls))
                .await
                .expect("handshake");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let big_pair = vec![b'x'; MAX_UNAUTH_BODY_BYTES + 1024];
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/pair")
                .header(header::HOST, &addr)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(big_pair)))
                .expect("req");
            let resp = sender.send_request(req).await.expect("send pair");
            assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

            // 2. Unauthenticated /api/v1/sync returns 401.
            let tcp = TcpStream::connect(&addr).await.expect("tcp");
            let tls = connector
                .connect(
                    rustls::pki_types::ServerName::IpAddress(
                        IpAddr::V4(Ipv4Addr::LOCALHOST).into(),
                    ),
                    tcp,
                )
                .await
                .expect("tls");
            let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls))
                .await
                .expect("handshake");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/sync")
                .header(header::HOST, &addr)
                .body(Full::new(Bytes::from_static(b"{}")))
                .expect("req");
            let resp = sender.send_request(req).await.expect("send sync");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

            // 3. Unauthenticated PUT /api/v1/chunks/<hash> returns 401.
            let tcp = TcpStream::connect(&addr).await.expect("tcp");
            let tls = connector
                .connect(
                    rustls::pki_types::ServerName::IpAddress(
                        IpAddr::V4(Ipv4Addr::LOCALHOST).into(),
                    ),
                    tcp,
                )
                .await
                .expect("tls");
            let (mut sender, conn) = client_http1::handshake(TokioIo::new(tls))
                .await
                .expect("handshake");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/chunks/{}", "a".repeat(64)))
                .header(header::HOST, &addr)
                .body(Full::new(Bytes::from_static(b"{}")))
                .expect("req");
            let resp = sender.send_request(req).await.expect("send chunk");
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        });

        drop(handle);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
