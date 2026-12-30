//! Shared-folder ("dumb dropbox") and optional WebDAV encrypted delta synchronization.
//!
//! Security invariants:
//! - Every `.zvsync` envelope contains encrypted records only, plus a `BLAKE3` checksum
//!   (and a `VaultKey`-derived `BLAKE3` keyed MAC when called via the `*_authenticated`
//!   entry points) verified in constant time before any record is merged.
//! - Per-`device_id` high-water revisions are persisted locally in SQLite (`sync_peer_revs`)
//!   so stale `.zvsync` envelopes can never roll back newer local edits.
//! - File writes are atomic (write temp file with `0o600` on Unix, `sync_all`, rename).
//! - WebDAV requires `https://` verified with Mozilla WebPKI roots; plain `http://` is permitted
//!   strictly for loopback addresses (`localhost`, `127.0.0.1`, `::1`).

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::{header, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rusqlite::{params, Connection, OptionalExtension};
use rustls::pki_types::ServerName;
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::SYNC_PROTOCOL_VERSION;
use crate::error::{AppError, AppResult};
use crate::models::{SyncRecord, SyncSummary};
use crate::services::crypto::{constant_time_eq, hash_blake3};
use crate::services::{db, sync_engine, sync_server, sync_tls};
use crate::state::VaultKeyBytes;

const SYNC_FILE_EXTENSION: &str = "zvsync";
const SYNC_MAC_CONTEXT: &str = "zerovault-sync-mac-v1";
const MAX_ENVELOPE_BYTES: usize = 32 * 1024 * 1024; // 32 MiB
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Derives a domain-separated 256-bit MAC key from `vault_key` for authenticating
/// `.zvsync` envelopes stored on untrusted shared folders or WebDAV servers.
pub fn derive_sync_mac_key(vault_key: &SecretBox<VaultKeyBytes>) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        SYNC_MAC_CONTEXT,
        &vault_key.expose_secret().0,
    ))
}

/// Portable encrypted delta envelope stored as `<device_id>.zvsync`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncEnvelope {
    pub format_version: u32,
    pub vault_id: String,
    pub device_id: String,
    pub exported_at: i64,
    pub checksum_blake3: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac_blake3: Option<String>,
    pub records: Vec<SyncRecord>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChecksumPayload<'a> {
    format_version: u32,
    vault_id: &'a str,
    device_id: &'a str,
    exported_at: i64,
    records: &'a [SyncRecord],
}

fn compute_envelope_integrity(
    format_version: u32,
    vault_id: &str,
    device_id: &str,
    exported_at: i64,
    records: &[SyncRecord],
    mac_key: Option<&[u8; 32]>,
) -> AppResult<(String, Option<String>)> {
    let payload = ChecksumPayload {
        format_version,
        vault_id,
        device_id,
        exported_at,
        records,
    };
    let bytes = serde_json::to_vec(&payload).map_err(|_| AppError::SerializationError)?;
    let checksum = sync_server::hex_encode(&hash_blake3(&bytes));
    let mac =
        mac_key.map(|key| sync_server::hex_encode(blake3::keyed_hash(key, &bytes).as_bytes()));
    Ok((checksum, mac))
}

fn ensure_peer_revs_table(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sync_peer_revs (
            device_id TEXT PRIMARY KEY NOT NULL,
            max_rev INTEGER NOT NULL
        );",
    )
    .map_err(|_| AppError::Database)
}

fn get_peer_last_rev(conn: &Connection, device_id: &str) -> AppResult<Option<i64>> {
    ensure_peer_revs_table(conn)?;
    conn.query_row(
        "SELECT max_rev FROM sync_peer_revs WHERE device_id = ?1",
        params![device_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|_| AppError::Database)
}

fn update_peer_last_rev(conn: &Connection, device_id: &str, max_rev: i64) -> AppResult<()> {
    ensure_peer_revs_table(conn)?;
    conn.execute(
        "INSERT INTO sync_peer_revs (device_id, max_rev)
         VALUES (?1, ?2)
         ON CONFLICT(device_id) DO UPDATE SET
             max_rev = CASE WHEN excluded.max_rev > max_rev THEN excluded.max_rev ELSE max_rev END",
        params![device_id, max_rev],
    )
    .map_err(|_| AppError::Database)?;
    Ok(())
}

/// Applies only records whose peer revision strictly exceeds the highest revision
/// previously applied from `envelope.device_id`, preventing stale `.zvsync` replay
/// from rolling back newer local edits.
fn apply_envelope_with_replay_protection(
    conn: &Connection,
    envelope: &SyncEnvelope,
) -> AppResult<sync_engine::MergeResult> {
    let last_rev = get_peer_last_rev(conn, &envelope.device_id)?;
    let fresh_records: Vec<SyncRecord> = envelope
        .records
        .iter()
        .filter(|rec| last_rev.map_or(true, |seen| rec.rev > seen))
        .cloned()
        .collect();

    let merge = sync_engine::apply_incoming_records(conn, &envelope.device_id, &fresh_records)?;
    if let Some(max_rev) = fresh_records.iter().map(|r| r.rev).max() {
        update_peer_last_rev(conn, &envelope.device_id, max_rev)?;
    }
    Ok(merge)
}

fn build_envelope(
    conn: &Connection,
    vault_id: &str,
    device_id: &str,
    mac_key: Option<&[u8; 32]>,
) -> AppResult<(SyncEnvelope, i64)> {
    let state = db::get_or_init_sync_state(conn)?;
    let raw_records = db::list_raw_records_since(conn, 0)?;
    let records: Vec<SyncRecord> = raw_records
        .iter()
        .map(sync_engine::raw_to_sync_record)
        .collect();
    let exported_at = Utc::now().timestamp();
    let (checksum_blake3, mac_blake3) = compute_envelope_integrity(
        SYNC_PROTOCOL_VERSION,
        vault_id,
        device_id,
        exported_at,
        &records,
        mac_key,
    )?;
    Ok((
        SyncEnvelope {
            format_version: SYNC_PROTOCOL_VERSION,
            vault_id: vault_id.to_string(),
            device_id: device_id.to_string(),
            exported_at,
            checksum_blake3,
            mac_blake3,
            records,
        },
        state.local_rev,
    ))
}

fn parse_and_verify_envelope(
    bytes: &[u8],
    expected_vault_id: &str,
    mac_key: Option<&[u8; 32]>,
) -> AppResult<SyncEnvelope> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(AppError::CorruptedVault);
    }
    let envelope: SyncEnvelope =
        serde_json::from_slice(bytes).map_err(|_| AppError::CorruptedVault)?;

    if envelope.format_version != SYNC_PROTOCOL_VERSION {
        return Err(AppError::CorruptedVault);
    }
    if envelope.vault_id != expected_vault_id {
        return Err(AppError::VaultIdMismatch);
    }

    let (expected_checksum, expected_mac) = compute_envelope_integrity(
        envelope.format_version,
        &envelope.vault_id,
        &envelope.device_id,
        envelope.exported_at,
        &envelope.records,
        mac_key,
    )?;
    let provided_checksum = envelope.checksum_blake3.trim().to_ascii_lowercase();
    if !constant_time_eq(expected_checksum.as_bytes(), provided_checksum.as_bytes()) {
        return Err(AppError::CorruptedVault);
    }

    if let Some(expected_mac) = expected_mac {
        let Some(provided_mac) = envelope
            .mac_blake3
            .as_deref()
            .map(|m| m.trim().to_ascii_lowercase())
        else {
            return Err(AppError::CorruptedVault);
        };
        if !constant_time_eq(expected_mac.as_bytes(), provided_mac.as_bytes()) {
            return Err(AppError::CorruptedVault);
        }
    }

    Ok(envelope)
}

fn sanitize_device_filename(device_id: &str) -> String {
    let cleaned: String = device_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let base = if cleaned.is_empty() {
        "device".to_string()
    } else {
        cleaned
    };
    format!("{base}.{SYNC_FILE_EXTENSION}")
}

fn atomic_write_file(target_path: &Path, bytes: &[u8]) -> AppResult<()> {
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    let temp_name = format!(
        ".{}.{}.tmp",
        target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sync"),
        Uuid::new_v4()
    );
    let temp_path: PathBuf = parent.join(temp_name);

    let write_res = (|| -> AppResult<()> {
        let mut file = File::create(&temp_path).map_err(|_| AppError::IoError)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = file
                .metadata()
                .map_err(|_| AppError::IoError)?
                .permissions();
            perms.set_mode(0o600);
            let _ = file.set_permissions(perms);
        }
        file.write_all(bytes).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        drop(file);
        fs::rename(&temp_path, target_path).map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}

/// Synchronizes encrypted delta envelopes through a shared local or cloud-synced directory,
/// authenticating every envelope with a `VaultKey`-derived `BLAKE3` keyed MAC and skipping
/// stale replayed peer revisions.
pub fn sync_with_folder_authenticated(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    folder_path: &Path,
) -> AppResult<SyncSummary> {
    let mac_key = derive_sync_mac_key(vault_key);
    sync_with_folder_inner(conn, vault_id, folder_path, Some(&mac_key))
}

/// Synchronizes encrypted delta envelopes through a shared local or cloud-synced directory.
///
/// Validates all peer `*.zvsync` envelopes (version, `vault_id`, constant-time `BLAKE3`
/// checksum), skips stale replayed revisions, merges incoming records, and atomically writes
/// this device's `<device_id>.zvsync` file with `0o600` permissions on Unix.
///
/// Prefer [`sync_with_folder_authenticated`] when `vault_key` is available so envelopes are
/// protected by a keyed MAC against untrusted storage hosts.
pub fn sync_with_folder(
    conn: &Connection,
    vault_id: &str,
    folder_path: &Path,
) -> AppResult<SyncSummary> {
    sync_with_folder_inner(conn, vault_id, folder_path, None)
}

fn sync_with_folder_inner(
    conn: &Connection,
    vault_id: &str,
    folder_path: &Path,
    mac_key: Option<&[u8; 32]>,
) -> AppResult<SyncSummary> {
    if folder_path.as_os_str().is_empty() {
        return Err(AppError::InvalidInput {
            message: "Sync folder path cannot be empty".to_string(),
        });
    }
    if folder_path.exists() && !folder_path.is_dir() {
        return Err(AppError::InvalidInput {
            message: "Sync folder path is not a directory".to_string(),
        });
    }
    fs::create_dir_all(folder_path).map_err(|_| AppError::IoError)?;

    let state = db::get_or_init_sync_state(conn)?;
    let own_filename = sanitize_device_filename(&state.device_id);
    let mut pulled = 0usize;
    let mut conflicts_detected = 0usize;

    let mut entries = Vec::new();
    for entry in fs::read_dir(folder_path).map_err(|_| AppError::IoError)? {
        let entry = entry.map_err(|_| AppError::IoError)?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name == own_filename {
            continue;
        }
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case(SYNC_FILE_EXTENSION))
        {
            entries.push(path);
        }
    }
    entries.sort();

    // Verify all peer envelopes before merging so a tampered file aborts cleanly.
    let mut verified_envelopes = Vec::with_capacity(entries.len());
    for path in entries {
        let metadata = fs::metadata(&path).map_err(|_| AppError::IoError)?;
        if metadata.len() > MAX_ENVELOPE_BYTES as u64 {
            return Err(AppError::CorruptedVault);
        }
        let bytes = fs::read(&path).map_err(|_| AppError::IoError)?;
        let envelope = parse_and_verify_envelope(&bytes, vault_id, mac_key)?;
        verified_envelopes.push(envelope);
    }

    for envelope in verified_envelopes {
        let merge = apply_envelope_with_replay_protection(conn, &envelope)?;
        pulled += merge.applied;
        conflicts_detected += merge.conflicts_detected;
    }

    let (own_envelope, export_rev) = build_envelope(conn, vault_id, &state.device_id, mac_key)?;
    let own_bytes = serde_json::to_vec(&own_envelope).map_err(|_| AppError::SerializationError)?;
    atomic_write_file(&folder_path.join(&own_filename), &own_bytes)?;
    db::mark_all_synced_base_rev(conn, export_rev)?;

    Ok(SyncSummary {
        pulled,
        pushed: own_envelope.records.len(),
        conflicts_detected,
        synced_at: Utc::now().timestamp(),
    })
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim_matches(['[', ']']).to_ascii_lowercase();
    trimmed == "localhost" || trimmed == "127.0.0.1" || trimmed == "::1"
}

fn validate_webdav_url(raw_url: &str) -> AppResult<Url> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidUrl);
    }
    let mut url = Url::parse(trimmed).map_err(|_| AppError::InvalidUrl)?;
    let host = url.host_str().ok_or(AppError::InvalidUrl)?;

    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(host) => {}
        _ => return Err(AppError::InvalidUrl),
    }

    if !url.path().ends_with('/') {
        let new_path = format!("{}/", url.path());
        url.set_path(&new_path);
    }
    Ok(url)
}

fn basic_auth_header(username: &str, password: &str) -> Option<String> {
    if username.is_empty() && password.is_empty() {
        return None;
    }
    let raw = format!("{username}:{password}");
    Some(format!("Basic {}", sync_engine::b64_encode(raw.as_bytes())))
}

async fn webdav_request(
    url: &Url,
    method: Method,
    auth_header: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> AppResult<(StatusCode, Vec<u8>)> {
    let host = url
        .host_str()
        .ok_or(AppError::InvalidUrl)?
        .trim_matches(['[', ']'])
        .to_string();
    let is_https = url.scheme() == "https";
    let port = url.port_or_known_default().ok_or(AppError::InvalidUrl)?;
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let host_header = if url.port().is_some() {
        addr.clone()
    } else if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let request_target = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };

    let tcp_stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| AppError::SyncError {
            message: "Timed out connecting to WebDAV server".to_string(),
        })?
        .map_err(|_| AppError::SyncError {
            message: "Failed to connect to WebDAV server".to_string(),
        })?;

    let mut builder = Request::builder()
        .method(method)
        .uri(&request_target)
        .header(header::HOST, &host_header)
        .header(header::CONNECTION, "close");
    if let Some(auth) = auth_header {
        builder = builder.header(header::AUTHORIZATION, auth);
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| AppError::SyncError {
            message: "Failed to build WebDAV request".to_string(),
        })?;

    if is_https {
        let server_name = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(host).map_err(|_| AppError::InvalidUrl)?
        };
        let tls_config = sync_tls::build_webpki_client_config()?;
        let connector = TlsConnector::from(tls_config);
        let tls_stream =
            tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp_stream))
                .await
                .map_err(|_| AppError::SyncError {
                    message: "WebDAV TLS handshake timed out".to_string(),
                })?
                .map_err(|_| AppError::SyncError {
                    message: "WebDAV TLS verification failed".to_string(),
                })?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = http1::handshake(io)
            .await
            .map_err(|_| AppError::SyncError {
                message: "WebDAV HTTP/1 handshake failed".to_string(),
            })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| AppError::SyncError {
                message: "WebDAV request timed out".to_string(),
            })?
            .map_err(|_| AppError::SyncError {
                message: "WebDAV request failed".to_string(),
            })?;
        let status = resp.status();
        let bytes = Limited::new(resp.into_body(), MAX_ENVELOPE_BYTES)
            .collect()
            .await
            .map_err(|_| AppError::SyncError {
                message: "WebDAV response exceeded size limit".to_string(),
            })?;
        Ok((status, bytes.to_bytes().to_vec()))
    } else {
        let io = TokioIo::new(tcp_stream);
        let (mut sender, conn) = http1::handshake(io)
            .await
            .map_err(|_| AppError::SyncError {
                message: "WebDAV HTTP/1 handshake failed".to_string(),
            })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| AppError::SyncError {
                message: "WebDAV request timed out".to_string(),
            })?
            .map_err(|_| AppError::SyncError {
                message: "WebDAV request failed".to_string(),
            })?;
        let status = resp.status();
        let bytes = Limited::new(resp.into_body(), MAX_ENVELOPE_BYTES)
            .collect()
            .await
            .map_err(|_| AppError::SyncError {
                message: "WebDAV response exceeded size limit".to_string(),
            })?;
        Ok((status, bytes.to_bytes().to_vec()))
    }
}

/// Extracts `*.zvsync` filenames from a WebDAV `PROPFIND` XML response, keeping only
/// clean basenames to prevent path traversal or cross-origin SSRF.
fn extract_zvsync_filenames_from_propfind(xml: &str, own_filename: &str) -> Vec<String> {
    let lower = xml.to_ascii_lowercase();
    let mut names = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_start) = lower[cursor..].find("href>") {
        let open_end = cursor + rel_start + 5;
        let Some(rel_close) = lower[open_end..].find("</") else {
            break;
        };
        let raw_href = xml[open_end..open_end + rel_close].trim();
        let lower_href = raw_href.to_ascii_lowercase();
        let has_traversal = raw_href.contains("..")
            || raw_href.contains('\\')
            || lower_href.contains("%2e%2e")
            || lower_href.contains("%2f")
            || lower_href.contains("%5c");
        if !has_traversal {
            let decoded = raw_href
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or("")
                .trim();
            if !decoded.is_empty()
                && !decoded.starts_with('.')
                && decoded != own_filename
                && decoded
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{SYNC_FILE_EXTENSION}"))
                && !names.contains(&decoded.to_string())
            {
                names.push(decoded.to_string());
            }
        }
        cursor = open_end + rel_close + 2;
    }

    names
}

/// Synchronizes encrypted `.zvsync` delta envelopes with a WebDAV collection,
/// authenticating every envelope with a `VaultKey`-derived `BLAKE3` keyed MAC and skipping
/// stale replayed peer revisions.
pub async fn sync_with_webdav_authenticated(
    db_path: &Path,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    webdav_url: &str,
    username: &str,
    password: &str,
) -> AppResult<SyncSummary> {
    let mac_key = derive_sync_mac_key(vault_key);
    sync_with_webdav_inner(
        db_path,
        vault_id,
        webdav_url,
        username,
        password,
        Some(&mac_key),
    )
    .await
}

/// Synchronizes encrypted `.zvsync` delta envelopes with a WebDAV collection.
///
/// Requires `https://` verified with WebPKI root CAs (`http://` allowed only for loopback).
/// Prefer [`sync_with_webdav_authenticated`] when `vault_key` is available.
pub async fn sync_with_webdav(
    db_path: &Path,
    vault_id: &str,
    webdav_url: &str,
    username: &str,
    password: &str,
) -> AppResult<SyncSummary> {
    sync_with_webdav_inner(db_path, vault_id, webdav_url, username, password, None).await
}

async fn sync_with_webdav_inner(
    db_path: &Path,
    vault_id: &str,
    webdav_url: &str,
    username: &str,
    password: &str,
    mac_key: Option<&[u8; 32]>,
) -> AppResult<SyncSummary> {
    let base_url = validate_webdav_url(webdav_url)?;
    let auth = basic_auth_header(username, password);
    let device_id = {
        let conn = db::open_connection(db_path)?;
        db::get_or_init_sync_state(&conn)?.device_id
    };
    let own_filename = sanitize_device_filename(&device_id);

    let propfind_method = Method::from_bytes(b"PROPFIND").map_err(|_| AppError::SyncError {
        message: "Invalid WebDAV method".to_string(),
    })?;
    let propfind_body = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><propfind xmlns=\"DAV:\"><prop><displayname/></prop></propfind>".to_vec();

    let (pf_status, pf_bytes) = webdav_request(
        &base_url,
        propfind_method,
        auth.as_deref(),
        &[
            ("Depth", "1"),
            ("Content-Type", "application/xml; charset=utf-8"),
        ],
        propfind_body,
    )
    .await?;

    if !pf_status.is_success() && pf_status != StatusCode::MULTI_STATUS {
        return Err(AppError::SyncError {
            message: format!("WebDAV PROPFIND failed (HTTP {})", pf_status.as_u16()),
        });
    }

    let pf_xml = String::from_utf8_lossy(&pf_bytes);
    let remote_files = extract_zvsync_filenames_from_propfind(&pf_xml, &own_filename);

    let mut verified_envelopes = Vec::with_capacity(remote_files.len());
    for filename in remote_files {
        let file_url = base_url.join(&filename).map_err(|_| AppError::InvalidUrl)?;
        if file_url.origin() != base_url.origin() {
            continue;
        }
        let (get_status, get_bytes) =
            webdav_request(&file_url, Method::GET, auth.as_deref(), &[], Vec::new()).await?;
        if !get_status.is_success() {
            return Err(AppError::SyncError {
                message: format!("WebDAV GET failed (HTTP {})", get_status.as_u16()),
            });
        }
        let envelope = parse_and_verify_envelope(&get_bytes, vault_id, mac_key)?;
        verified_envelopes.push(envelope);
    }

    let (own_bytes, pushed_count, export_rev, pulled, conflicts_detected) = {
        let conn = db::open_connection(db_path)?;
        let mut pulled = 0usize;
        let mut conflicts_detected = 0usize;
        for envelope in verified_envelopes {
            let merge = apply_envelope_with_replay_protection(&conn, &envelope)?;
            pulled += merge.applied;
            conflicts_detected += merge.conflicts_detected;
        }
        let (own_envelope, export_rev) = build_envelope(&conn, vault_id, &device_id, mac_key)?;
        let bytes = serde_json::to_vec(&own_envelope).map_err(|_| AppError::SerializationError)?;
        (
            bytes,
            own_envelope.records.len(),
            export_rev,
            pulled,
            conflicts_detected,
        )
    };

    let put_url = base_url
        .join(&own_filename)
        .map_err(|_| AppError::InvalidUrl)?;
    let (put_status, _) = webdav_request(
        &put_url,
        Method::PUT,
        auth.as_deref(),
        &[("Content-Type", "application/json")],
        own_bytes,
    )
    .await?;

    if !put_status.is_success()
        && put_status != StatusCode::CREATED
        && put_status != StatusCode::NO_CONTENT
    {
        return Err(AppError::SyncError {
            message: format!("WebDAV PUT failed (HTTP {})", put_status.as_u16()),
        });
    }

    let conn = db::open_connection(db_path)?;
    db::mark_all_synced_base_rev(&conn, export_rev)?;

    Ok(SyncSummary {
        pulled,
        pushed: pushed_count,
        conflicts_detected,
        synced_at: Utc::now().timestamp(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ItemKind, VaultItemPayload};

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

    fn login_item(title: &str, user: &str) -> VaultItemPayload {
        VaultItemPayload {
            kind: ItemKind::Login,
            title: title.to_string(),
            username: Some(user.to_string()),
            password: Some("S3cr3tFolderSync!".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn two_vaults_converge_via_shared_folder() {
        let dir = TempDir::new("zv-folder-sync");
        let db_a = dir.path.join("a.vaultdb");
        let db_b = dir.path.join("b.vaultdb");
        let dropbox = dir.path.join("shared");

        let (meta, vault_key) = db::create_vault_db(&db_a, "FolderPass!1").expect("create A");
        fs::copy(&db_a, &db_b).expect("clone to B");

        let conn_a = db::open_connection(&db_a).expect("open A");
        let conn_b = db::open_connection(&db_b).expect("open B");
        conn_b
            .execute(
                "UPDATE sync_state SET device_id = 'device-b', device_name = 'B' WHERE id = 1",
                [],
            )
            .expect("set device B");

        db::upsert_item(
            &conn_a,
            &meta.vault_id,
            &vault_key,
            None,
            &login_item("OnlyA", "a"),
        )
        .expect("insert A");
        db::upsert_item(
            &conn_b,
            &meta.vault_id,
            &vault_key,
            None,
            &login_item("OnlyB", "b"),
        )
        .expect("insert B");

        let sum_a1 = sync_with_folder(&conn_a, &meta.vault_id, &dropbox).expect("sync A1");
        assert_eq!(sum_a1.pushed, 1);
        assert_eq!(sum_a1.pulled, 0);

        let sum_b1 = sync_with_folder(&conn_b, &meta.vault_id, &dropbox).expect("sync B1");
        assert_eq!(sum_b1.pulled, 1);
        assert_eq!(sum_b1.pushed, 2);
        assert_eq!(sum_b1.conflicts_detected, 0);

        let sum_a2 = sync_with_folder(&conn_a, &meta.vault_id, &dropbox).expect("sync A2");
        assert_eq!(sum_a2.pulled, 1);
        assert_eq!(sum_a2.conflicts_detected, 0);

        let items_a = db::load_all_items(&conn_a, &meta.vault_id, &vault_key).expect("items A");
        let items_b = db::load_all_items(&conn_b, &meta.vault_id, &vault_key).expect("items B");
        assert_eq!(items_a.len(), 2);
        assert_eq!(items_b.len(), 2);
    }

    #[test]
    fn tampered_zvsync_checksum_is_rejected() {
        let dir = TempDir::new("zv-folder-tamper");
        let db_a = dir.path.join("a.vaultdb");
        let db_b = dir.path.join("b.vaultdb");
        let dropbox = dir.path.join("shared");

        let (meta, vault_key) = db::create_vault_db(&db_a, "TamperPass!1").expect("create A");
        fs::copy(&db_a, &db_b).expect("clone to B");

        let conn_a = db::open_connection(&db_a).expect("open A");
        let conn_b = db::open_connection(&db_b).expect("open B");
        conn_b
            .execute(
                "UPDATE sync_state SET device_id = 'device-b' WHERE id = 1",
                [],
            )
            .expect("set B id");
        db::upsert_item(
            &conn_a,
            &meta.vault_id,
            &vault_key,
            None,
            &login_item("Secret", "u"),
        )
        .expect("insert A");

        sync_with_folder(&conn_a, &meta.vault_id, &dropbox).expect("export A");

        // Tamper with exported envelope checksum.
        let file_a = fs::read_dir(&dropbox)
            .expect("read dropbox")
            .next()
            .expect("one file")
            .expect("entry")
            .path();
        let mut env: SyncEnvelope =
            serde_json::from_slice(&fs::read(&file_a).expect("read envelope")).expect("parse");
        env.checksum_blake3 = "0".repeat(64);
        fs::write(&file_a, serde_json::to_vec(&env).expect("serialize")).expect("write tampered");

        let err = sync_with_folder(&conn_b, &meta.vault_id, &dropbox)
            .expect_err("must reject tampered checksum");
        assert!(matches!(err, AppError::CorruptedVault), "got {err:?}");
    }

    #[test]
    fn vault_id_mismatch_is_rejected() {
        let dir = TempDir::new("zv-folder-mismatch");
        let db_a = dir.path.join("a.vaultdb");
        let db_other = dir.path.join("other.vaultdb");
        let dropbox = dir.path.join("shared");

        let (meta_a, key_a) = db::create_vault_db(&db_a, "VaultAPass!1").expect("create A");
        let (meta_other, _) = db::create_vault_db(&db_other, "VaultOPass!1").expect("create other");

        let conn_a = db::open_connection(&db_a).expect("open A");
        let conn_other = db::open_connection(&db_other).expect("open other");
        db::upsert_item(
            &conn_a,
            &meta_a.vault_id,
            &key_a,
            None,
            &login_item("OnlyA", "a"),
        )
        .expect("insert A");
        sync_with_folder(&conn_a, &meta_a.vault_id, &dropbox).expect("export A");

        let err = sync_with_folder(&conn_other, &meta_other.vault_id, &dropbox)
            .expect_err("must reject vault_id mismatch");
        assert!(matches!(err, AppError::VaultIdMismatch), "got {err:?}");
    }

    #[test]
    fn tampered_deleted_at_with_recomputed_checksum_is_rejected_with_vault_key() {
        let dir = TempDir::new("zv-folder-mac-tamper");
        let db_a = dir.path.join("a.vaultdb");
        let db_b = dir.path.join("b.vaultdb");
        let dropbox = dir.path.join("shared");

        let (meta, vault_key) = db::create_vault_db(&db_a, "MacTamper!1").expect("create A");
        fs::copy(&db_a, &db_b).expect("clone to B");

        let conn_a = db::open_connection(&db_a).expect("open A");
        let conn_b = db::open_connection(&db_b).expect("open B");
        conn_b
            .execute(
                "UPDATE sync_state SET device_id = 'device-b' WHERE id = 1",
                [],
            )
            .expect("set B id");
        db::upsert_item(
            &conn_a,
            &meta.vault_id,
            &vault_key,
            None,
            &login_item("Important", "u"),
        )
        .expect("insert A");

        sync_with_folder_authenticated(&conn_a, &meta.vault_id, &vault_key, &dropbox)
            .expect("export A authenticated");

        let file_a = fs::read_dir(&dropbox)
            .expect("read dropbox")
            .next()
            .expect("one file")
            .expect("entry")
            .path();
        let mut env: SyncEnvelope =
            serde_json::from_slice(&fs::read(&file_a).expect("read envelope")).expect("parse");
        assert!(env.mac_blake3.is_some());

        // Malicious host flips deleted_at and recomputes unkeyed checksum_blake3.
        env.records[0].deleted_at = Some(Utc::now().timestamp());
        let (recomputed_checksum, _) = compute_envelope_integrity(
            env.format_version,
            &env.vault_id,
            &env.device_id,
            env.exported_at,
            &env.records,
            None,
        )
        .expect("recompute checksum");
        env.checksum_blake3 = recomputed_checksum;
        fs::write(&file_a, serde_json::to_vec(&env).expect("serialize")).expect("write tampered");

        let err = sync_with_folder_authenticated(&conn_b, &meta.vault_id, &vault_key, &dropbox)
            .expect_err("must reject tampered deleted_at with invalid MAC");
        assert!(matches!(err, AppError::CorruptedVault), "got {err:?}");

        // Missing MAC must also be rejected when vault_key authentication is required.
        let mut env_no_mac = env;
        env_no_mac.records[0].deleted_at = None;
        let (recomputed_checksum, _) = compute_envelope_integrity(
            env_no_mac.format_version,
            &env_no_mac.vault_id,
            &env_no_mac.device_id,
            env_no_mac.exported_at,
            &env_no_mac.records,
            None,
        )
        .expect("recompute checksum");
        env_no_mac.checksum_blake3 = recomputed_checksum;
        env_no_mac.mac_blake3 = None;
        fs::write(&file_a, serde_json::to_vec(&env_no_mac).expect("serialize"))
            .expect("write stripped mac");

        let err = sync_with_folder_authenticated(&conn_b, &meta.vault_id, &vault_key, &dropbox)
            .expect_err("must reject missing MAC");
        assert!(matches!(err, AppError::CorruptedVault), "got {err:?}");
    }

    #[test]
    fn wrong_vault_key_mac_is_rejected() {
        let dir = TempDir::new("zv-folder-wrong-key");
        let db_a = dir.path.join("a.vaultdb");
        let db_b = dir.path.join("b.vaultdb");
        let dropbox = dir.path.join("shared");

        let (meta, vault_key) = db::create_vault_db(&db_a, "RightKey!1").expect("create A");
        fs::copy(&db_a, &db_b).expect("clone to B");
        let wrong_key = crate::services::crypto::generate_vault_key();

        let conn_a = db::open_connection(&db_a).expect("open A");
        let conn_b = db::open_connection(&db_b).expect("open B");
        conn_b
            .execute(
                "UPDATE sync_state SET device_id = 'device-b' WHERE id = 1",
                [],
            )
            .expect("set B id");
        db::upsert_item(
            &conn_a,
            &meta.vault_id,
            &vault_key,
            None,
            &login_item("Secret", "u"),
        )
        .expect("insert A");

        sync_with_folder_authenticated(&conn_a, &meta.vault_id, &vault_key, &dropbox)
            .expect("export A");
        let err = sync_with_folder_authenticated(&conn_b, &meta.vault_id, &wrong_key, &dropbox)
            .expect_err("must reject wrong MAC key");
        assert!(matches!(err, AppError::CorruptedVault), "got {err:?}");
    }

    #[test]
    fn stale_zvsync_replay_does_not_rollback_local_edit() {
        let dir = TempDir::new("zv-folder-replay");
        let db_a = dir.path.join("a.vaultdb");
        let db_b = dir.path.join("b.vaultdb");
        let dropbox = dir.path.join("shared");

        let (meta, vault_key) = db::create_vault_db(&db_a, "ReplayPass!1").expect("create A");
        fs::copy(&db_a, &db_b).expect("clone to B");

        let conn_a = db::open_connection(&db_a).expect("open A");
        let conn_b = db::open_connection(&db_b).expect("open B");
        conn_b
            .execute(
                "UPDATE sync_state SET device_id = 'device-b' WHERE id = 1",
                [],
            )
            .expect("set B id");

        let mut item = login_item("Bank", "alice");
        item.password = Some("old-password-v1".to_string());
        let saved = db::upsert_item(&conn_a, &meta.vault_id, &vault_key, None, &item)
            .expect("insert v1 on A");

        // A exports v1; B pulls v1 and records A's high-water rev.
        sync_with_folder_authenticated(&conn_a, &meta.vault_id, &vault_key, &dropbox)
            .expect("sync A1");
        let sum_b1 = sync_with_folder_authenticated(&conn_b, &meta.vault_id, &vault_key, &dropbox)
            .expect("sync B1");
        assert_eq!(sum_b1.pulled, 1);

        // B rotates the password to v2 locally.
        let mut updated = item.clone();
        updated.password = Some("rotated-password-v2".to_string());
        db::upsert_item(
            &conn_b,
            &meta.vault_id,
            &vault_key,
            Some(&saved.id),
            &updated,
        )
        .expect("update v2 on B");

        // B syncs twice while A's stale v1 envelope is still sitting in the folder.
        let sum_b2 = sync_with_folder_authenticated(&conn_b, &meta.vault_id, &vault_key, &dropbox)
            .expect("sync B2");
        assert_eq!(sum_b2.pulled, 0);
        assert_eq!(sum_b2.conflicts_detected, 0);

        let sum_b3 = sync_with_folder_authenticated(&conn_b, &meta.vault_id, &vault_key, &dropbox)
            .expect("sync B3");
        assert_eq!(sum_b3.pulled, 0);
        assert_eq!(sum_b3.conflicts_detected, 0);

        let detail_b =
            db::get_item_detail(&conn_b, &meta.vault_id, &vault_key, &saved.id).expect("detail B");
        assert_eq!(
            detail_b.payload.password.as_deref(),
            Some("rotated-password-v2")
        );
    }

    #[test]
    fn webdav_url_validation_and_propfind_parser_enforce_security() {
        assert!(validate_webdav_url("https://dav.example.com/zerovault").is_ok());
        assert!(validate_webdav_url("http://127.0.0.1:8080/dav").is_ok());
        assert!(validate_webdav_url("http://localhost:8080/dav").is_ok());
        assert!(validate_webdav_url("http://dav.example.com/zerovault").is_err());
        assert!(validate_webdav_url("ftp://dav.example.com/zerovault").is_err());

        let xml = r#"
            <D:multistatus xmlns:D="DAV:">
              <D:response><D:href>/dav/own.zvsync</D:href></D:response>
              <D:response><D:href>/dav/peer-1.zvsync</D:href></D:response>
              <D:response><D:href>/dav/../evil.zvsync</D:href></D:response>
              <D:response><D:href>/dav/notes.txt</D:href></D:response>
            </D:multistatus>"#;
        let files = extract_zvsync_filenames_from_propfind(xml, "own.zvsync");
        assert_eq!(files, vec!["peer-1.zvsync".to_string()]);
    }
}
