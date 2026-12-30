//! Local Native Messaging Unix domain socket server (zero TCP ports).
//!
//! Security invariants:
//! - Listens strictly on a local Unix domain socket (`0o700` parent dir, `0o600` socket)
//!   or Windows named pipe (`\\.\pipe\zerovault-nmh-v1`). Never binds any TCP/UDP port.
//! - Uses 4-byte little-endian length-prefixed JSON framing capped at `NMH_MAX_MESSAGE_BYTES`.
//! - Pairing uses a 6-digit CSPRNG verification code approved by the user inside ZeroVault;
//!   issued session tokens are 256-bit CSPRNG one-time deliveries stored strictly as BLAKE3
//!   hashes and verified in constant time via `subtle::ConstantTimeEq`.
//! - While the vault is locked, all data actions return `VAULT_LOCKED` without leaking metadata.
//! - `get_fill_credential` re-verifies `domain_match::item_matches_url` server-side as
//!   anti-phishing defense-in-depth.

use std::collections::HashMap;
use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;
use url::Url;
use uuid::Uuid;

use crate::commands::items::apply_password_history;
use crate::config::{DEFAULT_PASSWORD_LENGTH, NMH_MAX_MESSAGE_BYTES, PAIRING_TOKEN_TTL_SECS};
use crate::error::{AppError, AppResult};
use crate::models::{
    AuthorizedExtension, ItemKind, PasskeyAlgorithm, PasswordOptions, PendingPairingRequest,
    PendingPasskeyRequest, VaultItemPayload, VaultLockReason,
};
use crate::services::{
    clipboard, crypto, db, domain_match, generator, passkeys, settings as settings_service,
    sync_engine, totp,
};
use crate::state::{self, AppState, VaultSession};

/// Event emitted to the UI when a new browser extension requests pairing.
pub const NMH_PAIR_REQUEST_EVENT: &str = "nmh-pair-request";
/// Event emitted to the UI when Native Messaging state changes (pairing/auth/status).
pub const NMH_UPDATED_EVENT: &str = "nmh-updated";

const SESSION_TOKEN_BYTES: usize = 32;
const SEARCH_ITEMS_LIMIT: usize = 15;
#[cfg(unix)]
const SOCKET_DIR_NAME: &str = "zerovault";
#[cfg(unix)]
const SOCKET_FILE_NAME: &str = "nmh.sock";
#[cfg(windows)]
const WINDOWS_PIPE_NAME: &str = r"\\.\pipe\zerovault-nmh-v1";

/// Lowercase hexadecimal encoder (avoids adding an extra crate dependency).
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Generates a uniform 6-digit CSPRNG verification code using rejection sampling.
fn generate_verification_code() -> String {
    // Largest multiple of 1_000_000 fitting in u32.
    const LIMIT: u32 = 4_294_000_000;
    loop {
        let raw = u32::from_le_bytes(crypto::generate_random_bytes::<4>());
        if raw < LIMIT {
            return format!("{:06}", raw % 1_000_000);
        }
    }
}

/// Generates a 256-bit CSPRNG session token and its lowercase hex BLAKE3 digest.
fn generate_session_token() -> (String, String) {
    let raw_bytes = crypto::generate_random_bytes::<SESSION_TOKEN_BYTES>();
    let raw_token = hex_encode(&raw_bytes);
    let token_hash = hex_encode(&crypto::hash_blake3(raw_token.as_bytes()));
    (raw_token, token_hash)
}

/// Returns the current effective Unix user ID without requiring `libc`.
#[cfg(unix)]
fn current_euid() -> Option<u32> {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid_str) = rest.split_whitespace().nth(1) {
                    if let Ok(euid) = euid_str.parse::<u32>() {
                        return Some(euid);
                    }
                }
            }
        }
    }
    if let Ok(meta) = std::fs::metadata("/proc/self") {
        use std::os::unix::fs::MetadataExt;
        return Some(meta.uid());
    }
    if let Ok(uid) = std::env::var("UID") {
        if let Ok(parsed) = uid.trim().parse::<u32>() {
            return Some(parsed);
        }
    }
    None
}

/// Returns the current Unix user ID string on Unix systems without requiring `libc`.
#[cfg(unix)]
fn current_uid_string() -> String {
    current_euid().unwrap_or(0).to_string()
}

/// Verifies via `symlink_metadata` that a Unix socket parent directory is a real directory
/// (not a symlink) owned by the current effective UID, optionally enforcing strict mode `0o700`.
#[cfg(unix)]
fn validate_socket_parent_dir(parent: &Path, require_strict_mode: bool) -> AppResult<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = std::fs::symlink_metadata(parent).map_err(|_| AppError::NativeMessagingError {
        message: "Failed to inspect socket directory metadata".to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(AppError::NativeMessagingError {
            message: "Refusing to use symlinked socket directory".to_string(),
        });
    }
    if !meta.is_dir() {
        return Err(AppError::NativeMessagingError {
            message: "Socket parent path is not a directory".to_string(),
        });
    }
    let euid = current_euid().ok_or_else(|| AppError::NativeMessagingError {
        message: "Failed to determine current effective user ID".to_string(),
    })?;
    if meta.uid() != euid {
        return Err(AppError::NativeMessagingError {
            message: "Socket directory is not owned by the current user".to_string(),
        });
    }
    if require_strict_mode && (meta.permissions().mode() & 0o777) != 0o700 {
        return Err(AppError::NativeMessagingError {
            message: "Socket directory permissions must be 0700".to_string(),
        });
    }
    Ok(())
}

/// Returns the default platform IPC path for the Native Messaging bridge.
///
/// - Unix: `$XDG_RUNTIME_DIR/zerovault/nmh.sock`, fallback `/tmp/zerovault-<uid>/nmh.sock`.
/// - Windows: `\\.\pipe\zerovault-nmh-v1`.
pub fn default_socket_path() -> PathBuf {
    #[cfg(unix)]
    {
        if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
            let trimmed = runtime_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed)
                    .join(SOCKET_DIR_NAME)
                    .join(SOCKET_FILE_NAME);
            }
        }
        let uid = current_uid_string();
        PathBuf::from(format!("/tmp/zerovault-{uid}")).join(SOCKET_FILE_NAME)
    }
    #[cfg(windows)]
    {
        PathBuf::from(WINDOWS_PIPE_NAME)
    }
    #[cfg(not(any(unix, windows)))]
    {
        PathBuf::from("/tmp/zerovault-0/nmh.sock")
    }
}

/// Reads a single 4-byte LE length-prefixed frame from a synchronous reader,
/// enforcing `1..=NMH_MAX_MESSAGE_BYTES`.
pub fn read_framed_bytes<R: Read>(r: &mut R) -> AppResult<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).map_err(|_| AppError::IoError)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > NMH_MAX_MESSAGE_BYTES {
        return Err(AppError::NativeMessagingError {
            message: format!("Invalid NMH frame size: {len} bytes"),
        });
    }
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).map_err(|_| AppError::IoError)?;
    Ok(payload)
}

/// Writes a single 4-byte LE length-prefixed frame to a synchronous writer,
/// enforcing `payload.len() <= NMH_MAX_MESSAGE_BYTES`.
pub fn write_framed_bytes<W: Write>(w: &mut W, payload: &[u8]) -> AppResult<()> {
    if payload.is_empty() || payload.len() > NMH_MAX_MESSAGE_BYTES {
        return Err(AppError::NativeMessagingError {
            message: format!("Invalid NMH payload size: {} bytes", payload.len()),
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| AppError::NativeMessagingError {
        message: "NMH payload exceeds u32 length".to_string(),
    })?;
    w.write_all(&len.to_le_bytes())
        .map_err(|_| AppError::IoError)?;
    w.write_all(payload).map_err(|_| AppError::IoError)?;
    w.flush().map_err(|_| AppError::IoError)?;
    Ok(())
}

/// Reads a single 4-byte LE length-prefixed JSON frame asynchronously.
/// Returns `Ok(None)` on clean EOF before the header begins.
pub async fn read_framed_json_async<R: AsyncRead + Unpin>(r: &mut R) -> AppResult<Option<Value>> {
    let mut len_buf = [0u8; 4];
    let first = r
        .read(&mut len_buf[..1])
        .await
        .map_err(|_| AppError::IoError)?;
    if first == 0 {
        return Ok(None);
    }
    r.read_exact(&mut len_buf[1..])
        .await
        .map_err(|_| AppError::IoError)?;

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > NMH_MAX_MESSAGE_BYTES {
        return Err(AppError::NativeMessagingError {
            message: format!("Invalid NMH frame size: {len} bytes"),
        });
    }

    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload)
        .await
        .map_err(|_| AppError::IoError)?;
    let value =
        serde_json::from_slice::<Value>(&payload).map_err(|_| AppError::SerializationError)?;
    Ok(Some(value))
}

/// Serializes and writes a single 4-byte LE length-prefixed JSON frame asynchronously.
pub async fn write_framed_json_async<W: AsyncWrite + Unpin>(
    w: &mut W,
    value: &Value,
) -> AppResult<()> {
    let payload = serde_json::to_vec(value).map_err(|_| AppError::SerializationError)?;
    if payload.len() > NMH_MAX_MESSAGE_BYTES {
        return Err(AppError::NativeMessagingError {
            message: format!("NMH response exceeds {NMH_MAX_MESSAGE_BYTES} bytes"),
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| AppError::NativeMessagingError {
        message: "NMH response exceeds u32 length".to_string(),
    })?;
    w.write_all(&len.to_le_bytes())
        .await
        .map_err(|_| AppError::IoError)?;
    w.write_all(&payload).await.map_err(|_| AppError::IoError)?;
    w.flush().await.map_err(|_| AppError::IoError)?;
    Ok(())
}

/// Pending pairing request tracked in memory until approved, rejected, or expired.
#[derive(Debug, Clone)]
pub struct PendingEntry {
    pub request: PendingPairingRequest,
}

/// One-time pairing outcome waiting for `poll_handshake`.
#[derive(Debug, Clone)]
pub enum ApprovedDelivery {
    Authorized(String),
    Rejected,
}

/// Pending WebAuthn passkey ceremony tracked in memory until approved, rejected, or expired.
#[derive(Debug, Clone)]
pub struct PendingPasskeyEntry {
    pub request: PendingPasskeyRequest,
    pub rp_name: String,
    pub user_id_b64url: String,
    pub user_display_name: String,
    pub challenge_b64url: String,
    pub algorithm: PasskeyAlgorithm,
    pub allow_credential_ids: Vec<String>,
}

/// One-time WebAuthn passkey ceremony outcome waiting for `poll_passkey_request`.
#[derive(Debug, Clone)]
pub enum PasskeyDelivery {
    Created(Value),
    Assertion(Value),
    Rejected,
    Fallback,
}

/// Shared pairing and passkey ceremony state between `NmhServerHandle` and the IPC request loop.
#[derive(Clone, Default)]
pub struct NmhPairingStore {
    pub pending_requests: Arc<Mutex<HashMap<String, PendingEntry>>>,
    pub approved_tokens: Arc<Mutex<HashMap<String, ApprovedDelivery>>>,
    pub pending_passkeys: Arc<Mutex<HashMap<String, PendingPasskeyEntry>>>,
    pub passkey_deliveries: Arc<Mutex<HashMap<String, PasskeyDelivery>>>,
}

impl NmhPairingStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_expired_locked(map: &mut HashMap<String, PendingEntry>, now_unix: i64) {
        map.retain(|_, entry| {
            now_unix.saturating_sub(entry.request.requested_at) <= PAIRING_TOKEN_TTL_SECS
        });
    }

    fn prune_expired_passkeys_locked(
        map: &mut HashMap<String, PendingPasskeyEntry>,
        now_unix: i64,
    ) {
        map.retain(|_, entry| {
            now_unix.saturating_sub(entry.request.requested_at) <= PAIRING_TOKEN_TTL_SECS
        });
    }

    /// Registers a pending WebAuthn passkey request waiting for explicit user approval.
    pub fn create_pending_passkey(&self, entry: PendingPasskeyEntry) -> PendingPasskeyRequest {
        let now = Utc::now().timestamp();
        let req = entry.request.clone();
        let mut guard = self
            .pending_passkeys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_passkeys_locked(&mut guard, now);
        guard.insert(req.request_id.clone(), entry);
        req
    }

    /// Consumes a one-time passkey ceremony outcome for `request_id`.
    pub fn poll_passkey_status(&self, request_id: &str) -> Value {
        if let Some(delivery) = self
            .passkey_deliveries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(request_id)
        {
            return match delivery {
                PasskeyDelivery::Created(result) | PasskeyDelivery::Assertion(result) => json!({
                    "ok": true,
                    "status": "authorized",
                    "result": result,
                }),
                PasskeyDelivery::Rejected => json!({
                    "ok": false,
                    "status": "rejected",
                    "code": "PASSKEY_REJECTED",
                    "message": "Passkey request was rejected",
                }),
                PasskeyDelivery::Fallback => json!({
                    "ok": true,
                    "status": "fallback",
                    "fallback": true,
                }),
            };
        }

        let now = Utc::now().timestamp();
        let mut pending = self
            .pending_passkeys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_passkeys_locked(&mut pending, now);
        if pending.contains_key(request_id) {
            json!({
                "ok": true,
                "status": "pending",
            })
        } else {
            json!({
                "ok": true,
                "status": "fallback",
                "fallback": true,
            })
        }
    }

    /// Registers a new pending pairing request with a fresh 6-digit CSPRNG verification code.
    pub fn create_pending(
        &self,
        browser_name: String,
        extension_id: String,
    ) -> PendingPairingRequest {
        let now = Utc::now().timestamp();
        let req = PendingPairingRequest {
            request_id: Uuid::new_v4().to_string(),
            browser_name,
            extension_id,
            verification_code: generate_verification_code(),
            requested_at: now,
        };
        let mut guard = self
            .pending_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut guard, now);
        guard.insert(
            req.request_id.clone(),
            PendingEntry {
                request: req.clone(),
            },
        );
        req
    }

    /// Consumes a one-time authorized token or rejection status for `request_id`.
    pub fn poll_status(&self, request_id: &str) -> Value {
        if let Some(delivery) = self
            .approved_tokens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(request_id)
        {
            return match delivery {
                ApprovedDelivery::Authorized(token) => json!({
                    "ok": true,
                    "status": "authorized",
                    "sessionToken": token,
                }),
                ApprovedDelivery::Rejected => json!({
                    "ok": true,
                    "status": "rejected",
                }),
            };
        }

        let now = Utc::now().timestamp();
        let mut pending = self
            .pending_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::prune_expired_locked(&mut pending, now);
        if pending.contains_key(request_id) {
            json!({
                "ok": true,
                "status": "pending",
            })
        } else {
            json!({
                "ok": true,
                "status": "rejected",
            })
        }
    }
}

/// Live handle managing the Native Messaging socket server lifecycle and pairing queues.
pub struct NmhServerHandle {
    shutdown: Option<oneshot::Sender<()>>,
    socket_path: PathBuf,
    pending_requests: Arc<Mutex<HashMap<String, PendingEntry>>>,
    approved_tokens: Arc<Mutex<HashMap<String, ApprovedDelivery>>>,
    pending_passkeys: Arc<Mutex<HashMap<String, PendingPasskeyEntry>>>,
    passkey_deliveries: Arc<Mutex<HashMap<String, PasskeyDelivery>>>,
}

impl NmhServerHandle {
    /// Returns the filesystem path (or Windows named pipe) this server listens on.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Returns a cloneable view of the pairing and passkey queues backing this server.
    pub fn pairing_store(&self) -> NmhPairingStore {
        NmhPairingStore {
            pending_requests: Arc::clone(&self.pending_requests),
            approved_tokens: Arc::clone(&self.approved_tokens),
            pending_passkeys: Arc::clone(&self.pending_passkeys),
            passkey_deliveries: Arc::clone(&self.passkey_deliveries),
        }
    }

    /// Signals the accept loop to stop and removes the Unix socket file if present.
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

impl Drop for NmhServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Lists active (non-expired) pending pairing requests ordered newest first.
pub fn list_pending_requests(handle: &NmhServerHandle) -> Vec<PendingPairingRequest> {
    let now = Utc::now().timestamp();
    let mut guard = handle
        .pending_requests
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    NmhPairingStore::prune_expired_locked(&mut guard, now);
    let mut out: Vec<PendingPairingRequest> = guard.values().map(|e| e.request.clone()).collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.requested_at));
    out
}

/// Approves a pending pairing request, generates a 256-bit CSPRNG session token,
/// stores the raw token for one-time `poll_handshake` delivery, and returns
/// `(AuthorizedExtension { token_hash: blake3_hex }, raw_token)`.
pub fn approve_pending_request(
    handle: &NmhServerHandle,
    request_id: &str,
) -> AppResult<(AuthorizedExtension, String)> {
    let now = Utc::now().timestamp();
    let entry = {
        let mut guard = handle
            .pending_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        NmhPairingStore::prune_expired_locked(&mut guard, now);
        guard.remove(request_id).ok_or(AppError::PairingInvalid)?
    };

    let (raw_token, token_hash) = generate_session_token();
    let ext = AuthorizedExtension {
        id: Uuid::new_v4().to_string(),
        browser_name: entry.request.browser_name,
        extension_id: entry.request.extension_id,
        token_hash,
        approved_at: now,
        last_used_at: None,
    };

    handle
        .approved_tokens
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            request_id.to_string(),
            ApprovedDelivery::Authorized(raw_token.clone()),
        );

    Ok((ext, raw_token))
}

/// Rejects a pending pairing request and queues a one-time `"rejected"` reply for `poll_handshake`.
pub fn reject_pending_request(handle: &NmhServerHandle, request_id: &str) -> AppResult<()> {
    let now = Utc::now().timestamp();
    let removed = {
        let mut guard = handle
            .pending_requests
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        NmhPairingStore::prune_expired_locked(&mut guard, now);
        guard.remove(request_id)
    };
    if removed.is_none() {
        return Err(AppError::PairingInvalid);
    }

    handle
        .approved_tokens
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(request_id.to_string(), ApprovedDelivery::Rejected);

    Ok(())
}

fn normalize_rp_id(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

/// Approves a pending WebAuthn passkey creation or assertion request, updates the vault,
/// emits `vault-changed` + `passkey-updated`, and queues the one-time result for
/// `poll_passkey_request`.
pub fn approve_passkey_request(
    app: &AppHandle,
    state: &AppState,
    request_id: &str,
    selected_item_id: Option<&str>,
) -> AppResult<()> {
    let (pending_map, deliveries_map) = {
        let guard = state
            .nmh_server
            .lock()
            .map_err(|_| AppError::CryptoFailure)?;
        let handle = guard
            .as_ref()
            .ok_or_else(|| AppError::NativeMessagingError {
                message: "Native messaging bridge is not running".to_string(),
            })?;
        (
            Arc::clone(&handle.pending_passkeys),
            Arc::clone(&handle.passkey_deliveries),
        )
    };

    let now = Utc::now().timestamp();
    let entry = {
        let mut guard = pending_map.lock().unwrap_or_else(|e| e.into_inner());
        NmhPairingStore::prune_expired_passkeys_locked(&mut guard, now);
        guard
            .remove(request_id)
            .ok_or_else(|| AppError::PasskeyError {
                message: "Passkey request was not found or has expired".to_string(),
            })?
    };

    let outcome = (|| -> AppResult<PasskeyDelivery> {
        let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(state)?;
        let conn = db::open_connection(&vault_path)?;
        let requested_item_id = selected_item_id.map(str::trim).filter(|s| !s.is_empty());

        match entry.request.kind.as_str() {
            "create" => {
                let user_id_bytes = if entry.user_id_b64url.is_empty() {
                    crypto::generate_random_bytes::<16>().to_vec()
                } else {
                    sync_engine::b64url_decode(&entry.user_id_b64url).map_err(|_| {
                        AppError::PasskeyError {
                            message: "Invalid WebAuthn user handle encoding".to_string(),
                        }
                    })?
                };
                let user_name = entry.request.user_name.as_deref().unwrap_or("");
                let (credential, create_result) = passkeys::create_passkey(
                    &entry.request.rp_id,
                    &entry.rp_name,
                    &entry.request.origin,
                    &user_id_bytes,
                    user_name,
                    &entry.user_display_name,
                    &entry.challenge_b64url,
                    entry.algorithm,
                )?;

                let target_id = requested_item_id
                    .or_else(|| entry.request.matching_item_ids.first().map(String::as_str));

                let (save_id, payload) = if let Some(item_id) = target_id {
                    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, item_id)?;
                    if detail.deleted_at.is_some() {
                        return Err(AppError::ItemNotFound);
                    }
                    if detail.payload.kind != ItemKind::Login {
                        return Err(AppError::PasskeyError {
                            message: "Passkeys can only be attached to login items".to_string(),
                        });
                    }
                    let mut updated = detail.payload;
                    let mut list = updated.passkeys.unwrap_or_default();
                    list.push(credential);
                    updated.passkeys = Some(list);
                    (Some(item_id), updated)
                } else {
                    let title = if entry.rp_name.trim().is_empty() {
                        entry.request.rp_id.clone()
                    } else {
                        entry.rp_name.clone()
                    };
                    let username = if user_name.trim().is_empty() {
                        None
                    } else {
                        Some(user_name.trim().to_string())
                    };
                    let payload = VaultItemPayload {
                        kind: ItemKind::Login,
                        title,
                        username,
                        urls: Some(vec![entry.request.origin.clone()]),
                        passkeys: Some(vec![credential]),
                        ..Default::default()
                    };
                    (None, payload)
                };

                let saved = db::upsert_item(&conn, &vault_id, &vault_key, save_id, &payload)?;
                let summary = db::summarize_item(
                    &saved.id,
                    &saved.payload,
                    saved.updated_at,
                    saved.deleted_at,
                );
                if let Ok(mut guard) = state.session.lock() {
                    if let VaultSession::Unlocked(ref mut vault) = *guard {
                        vault.item_index.insert(saved.id.clone(), summary);
                    }
                }
                let value = serde_json::to_value(create_result)
                    .map_err(|_| AppError::SerializationError)?;
                Ok(PasskeyDelivery::Created(value))
            }
            "get" => {
                let target_id = match requested_item_id {
                    Some(id) if entry.request.matching_item_ids.iter().any(|m| m == id) => id,
                    Some(_) => {
                        return Err(AppError::PasskeyError {
                            message: "Selected item does not match this passkey request"
                                .to_string(),
                        });
                    }
                    None => entry
                        .request
                        .matching_item_ids
                        .first()
                        .map(String::as_str)
                        .ok_or_else(|| AppError::PasskeyError {
                            message: "No matching passkey item available".to_string(),
                        })?,
                };

                let detail = db::get_item_detail(&conn, &vault_id, &vault_key, target_id)?;
                if detail.deleted_at.is_some() {
                    return Err(AppError::ItemNotFound);
                }
                let norm_rp = normalize_rp_id(&entry.request.rp_id);
                let mut updated = detail.payload;
                let list = updated
                    .passkeys
                    .as_mut()
                    .ok_or_else(|| AppError::PasskeyError {
                        message: "No passkey credentials found on item".to_string(),
                    })?;
                let cred = list
                    .iter_mut()
                    .find(|pk| {
                        normalize_rp_id(&pk.rp_id) == norm_rp
                            && (entry.allow_credential_ids.is_empty()
                                || entry
                                    .allow_credential_ids
                                    .contains(&pk.credential_id_b64url))
                    })
                    .ok_or_else(|| AppError::PasskeyError {
                        message: "Matching passkey credential was not found".to_string(),
                    })?;

                let assertion = passkeys::sign_passkey_assertion(
                    cred,
                    &entry.request.origin,
                    &entry.challenge_b64url,
                )?;

                let saved =
                    db::upsert_item(&conn, &vault_id, &vault_key, Some(target_id), &updated)?;
                let summary = db::summarize_item(
                    &saved.id,
                    &saved.payload,
                    saved.updated_at,
                    saved.deleted_at,
                );
                if let Ok(mut guard) = state.session.lock() {
                    if let VaultSession::Unlocked(ref mut vault) = *guard {
                        vault.item_index.insert(saved.id.clone(), summary);
                    }
                }
                let value =
                    serde_json::to_value(assertion).map_err(|_| AppError::SerializationError)?;
                Ok(PasskeyDelivery::Assertion(value))
            }
            _ => Err(AppError::PasskeyError {
                message: "Unsupported passkey request type".to_string(),
            }),
        }
    })();

    match outcome {
        Ok(delivery) => {
            deliveries_map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(request_id.to_string(), delivery);
            state::reset_autolock_timer(app, state);
            state::emit_vault_changed(app);
            state::emit_passkey_updated(app);
            Ok(())
        }
        Err(err) => {
            deliveries_map
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(request_id.to_string(), PasskeyDelivery::Fallback);
            Err(err)
        }
    }
}

/// Rejects a pending WebAuthn passkey request and queues a one-time `PASSKEY_REJECTED` reply.
pub fn reject_passkey_request(handle: &NmhServerHandle, request_id: &str) -> AppResult<()> {
    let now = Utc::now().timestamp();
    let removed = {
        let mut guard = handle
            .pending_passkeys
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        NmhPairingStore::prune_expired_passkeys_locked(&mut guard, now);
        guard.remove(request_id)
    };
    if removed.is_none() {
        return Err(AppError::PasskeyError {
            message: "Passkey request was not found or has expired".to_string(),
        });
    }

    handle
        .passkey_deliveries
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(request_id.to_string(), PasskeyDelivery::Rejected);

    Ok(())
}

/// Verifies a raw session token against authorized extensions in constant time using BLAKE3.
/// Returns the matching `AuthorizedExtension::id` on success.
pub fn verify_session_token(authorized: &[AuthorizedExtension], raw_token: &str) -> Option<String> {
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return None;
    }
    let computed_hex = hex_encode(&crypto::hash_blake3(trimmed.as_bytes()));
    let computed_bytes = computed_hex.as_bytes();
    let mut matched_id: Option<String> = None;
    for ext in authorized {
        if crypto::constant_time_eq(computed_bytes, ext.token_hash.as_bytes()) {
            matched_id = Some(ext.id.clone());
        }
    }
    matched_id
}

fn error_response(code: &str, message: &str) -> Value {
    json!({
        "ok": false,
        "code": code,
        "message": message,
    })
}

fn app_error_response(err: &AppError) -> Value {
    error_response(err.code(), &err.to_string())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct NmhLoginMatch {
    id: String,
    title: String,
    username: Option<String>,
    primary_url: Option<String>,
    has_totp: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NmhRpField {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NmhUserField {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NmhCredParam {
    #[serde(default)]
    alg: Option<i32>,
}

#[derive(Debug, Deserialize)]
struct NmhCredDescriptor {
    #[serde(default)]
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NmhRequest {
    action: String,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    browser_name: Option<String>,
    #[serde(default)]
    extension_id: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    copy_totp: bool,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    options: Option<PasswordOptions>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    existing_item_id: Option<String>,
    // WebAuthn / Passkeys (v0.5)
    #[serde(default)]
    rp_id: Option<String>,
    #[serde(default)]
    rp_name: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    rp: Option<NmhRpField>,
    #[serde(default)]
    user: Option<NmhUserField>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    user_name: Option<String>,
    #[serde(default)]
    user_display_name: Option<String>,
    #[serde(default)]
    challenge: Option<String>,
    #[serde(default)]
    pub_key_cred_params: Option<Vec<NmhCredParam>>,
    #[serde(default)]
    allow_credentials: Option<Vec<NmhCredDescriptor>>,
    #[serde(default)]
    exclude_credentials: Option<Vec<NmhCredDescriptor>>,
}

fn select_passkey_algorithm(params: Option<&[NmhCredParam]>) -> Option<PasskeyAlgorithm> {
    let Some(list) = params.filter(|p| !p.is_empty()) else {
        return Some(PasskeyAlgorithm::Es256);
    };
    if list.iter().any(|p| p.alg == Some(-7)) {
        Some(PasskeyAlgorithm::Es256)
    } else if list.iter().any(|p| p.alg == Some(-8)) {
        Some(PasskeyAlgorithm::Ed25519)
    } else {
        None
    }
}

fn validate_http_url(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|_| AppError::InvalidUrl)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::InvalidUrl);
    }
    Ok(trimmed.to_string())
}

fn check_authorized(state: &AppState, token: Option<&str>) -> Option<String> {
    let raw = token?;
    let matched_id = {
        let guard = state.settings.lock().unwrap_or_else(|e| e.into_inner());
        verify_session_token(&guard.authorized_extensions, raw)
    }?;

    // Update last_used_at in memory.
    let now = Utc::now().timestamp();
    if let Ok(mut guard) = state.settings.lock() {
        if let Some(ext) = guard
            .authorized_extensions
            .iter_mut()
            .find(|e| e.id == matched_id)
        {
            ext.last_used_at = Some(now);
        }
    }
    Some(matched_id)
}

fn handle_nmh_request_sync(app: &AppHandle, pairing: &NmhPairingStore, raw: Value) -> Value {
    let req: NmhRequest = match serde_json::from_value(raw) {
        Ok(r) => r,
        Err(_) => {
            return error_response("INVALID_INPUT", "Malformed native messaging request");
        }
    };

    let state = app.state::<AppState>();

    match req.action.as_str() {
        "ping" => json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "unlocked": state::is_unlocked(&state),
        }),
        "handshake" => {
            if let Some(token) = req.session_token.as_deref() {
                if check_authorized(&state, Some(token)).is_some() {
                    let _ = settings_service::persist_state_settings(app, &state);
                    return json!({
                        "ok": true,
                        "status": "authorized",
                    });
                }
            }

            let extension_id = req
                .extension_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let Some(extension_id) = extension_id else {
                return error_response("INVALID_INPUT", "extensionId is required");
            };
            let browser_name = req
                .browser_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Browser")
                .to_string();

            let pending = pairing.create_pending(browser_name, extension_id);
            let _ = app.emit(NMH_PAIR_REQUEST_EVENT, pending.clone());
            let _ = app.emit(NMH_UPDATED_EVENT, ());
            json!({
                "ok": true,
                "status": "pending",
                "requestId": pending.request_id,
                "verificationCode": pending.verification_code,
            })
        }
        "poll_handshake" => {
            let Some(request_id) = req
                .request_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return error_response("INVALID_INPUT", "requestId is required");
            };
            pairing.poll_status(request_id)
        }
        action => {
            if check_authorized(&state, req.session_token.as_deref()).is_none() {
                return app_error_response(&AppError::ExtensionUnauthorized);
            }

            match action {
                "get_matches" => {
                    let Some(active_url) =
                        req.url.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    else {
                        return error_response("INVALID_INPUT", "url is required");
                    };
                    let (vault_id, vault_path, vault_key) = match state::snapshot_unlocked(&state) {
                        Ok(snap) => snap,
                        Err(err) => return app_error_response(&err),
                    };
                    let conn = match db::open_connection(&vault_path) {
                        Ok(c) => c,
                        Err(err) => return app_error_response(&err),
                    };
                    let items = match db::load_all_items(&conn, &vault_id, &vault_key) {
                        Ok(list) => list,
                        Err(err) => return app_error_response(&err),
                    };

                    let matches: Vec<NmhLoginMatch> = items
                        .into_iter()
                        .filter(|item| {
                            item.deleted_at.is_none()
                                && domain_match::item_matches_url(&item.payload, active_url)
                        })
                        .map(|item| {
                            let primary_url = item
                                .payload
                                .urls
                                .as_ref()
                                .and_then(|u| u.iter().map(|s| s.trim()).find(|s| !s.is_empty()))
                                .map(ToOwned::to_owned);
                            let has_totp = item
                                .payload
                                .totp
                                .as_ref()
                                .is_some_and(|t| !t.secret.trim().is_empty());
                            NmhLoginMatch {
                                id: item.id,
                                title: item.payload.title,
                                username: item.payload.username,
                                primary_url,
                                has_totp,
                            }
                        })
                        .collect();

                    json!({
                        "ok": true,
                        "matches": matches,
                    })
                }
                "get_fill_credential" => {
                    let Some(item_id) = req
                        .item_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return error_response("INVALID_INPUT", "itemId is required");
                    };
                    let Some(active_url) =
                        req.url.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    else {
                        return error_response("INVALID_INPUT", "url is required");
                    };

                    let (vault_id, vault_path, vault_key) = match state::snapshot_unlocked(&state) {
                        Ok(snap) => snap,
                        Err(err) => return app_error_response(&err),
                    };
                    let conn = match db::open_connection(&vault_path) {
                        Ok(c) => c,
                        Err(err) => return app_error_response(&err),
                    };
                    let detail = match db::get_item_detail(&conn, &vault_id, &vault_key, item_id) {
                        Ok(d) => d,
                        Err(err) => return app_error_response(&err),
                    };
                    if detail.deleted_at.is_some() {
                        return app_error_response(&AppError::ItemNotFound);
                    }
                    // Anti-phishing defense-in-depth: re-verify URL match before releasing secret.
                    if !domain_match::item_matches_url(&detail.payload, active_url) {
                        return error_response(
                            "INVALID_URL",
                            "URL does not match credential domain",
                        );
                    }

                    let totp_code = detail
                        .payload
                        .totp
                        .as_ref()
                        .filter(|t| !t.secret.trim().is_empty())
                        .and_then(|cfg| totp::generate_totp_code(cfg).ok())
                        .map(|c| c.code);

                    if req.copy_totp {
                        if let Some(ref code) = totp_code {
                            let clear_secs = state
                                .settings
                                .lock()
                                .map(|s| s.clipboard_clear_seconds)
                                .unwrap_or(crate::config::DEFAULT_CLIPBOARD_CLEAR_SECS);
                            let _ = clipboard::copy_secret_with_auto_clear(
                                app, &state, code, clear_secs,
                            );
                        }
                    }

                    json!({
                        "ok": true,
                        "username": detail.payload.username,
                        "password": detail.payload.password,
                        "totpCode": totp_code,
                    })
                }
                "search_items" => {
                    let query = req
                        .query
                        .as_deref()
                        .unwrap_or_default()
                        .trim()
                        .to_lowercase();
                    let guard = match state.session.lock() {
                        Ok(g) => g,
                        Err(_) => return app_error_response(&AppError::CryptoFailure),
                    };
                    let VaultSession::Unlocked(ref vault) = *guard else {
                        return app_error_response(&AppError::VaultLocked);
                    };

                    let mut hits: Vec<(bool, NmhLoginMatch)> = vault
                        .item_index
                        .values()
                        .filter(|s| s.deleted_at.is_none() && s.kind == ItemKind::Login)
                        .filter(|s| {
                            if query.is_empty() {
                                return true;
                            }
                            s.title.to_lowercase().contains(&query)
                                || s.subtitle
                                    .as_deref()
                                    .is_some_and(|u| u.to_lowercase().contains(&query))
                                || s.primary_url
                                    .as_deref()
                                    .is_some_and(|u| u.to_lowercase().contains(&query))
                        })
                        .map(|s| {
                            (
                                s.favorite,
                                NmhLoginMatch {
                                    id: s.id.clone(),
                                    title: s.title.clone(),
                                    username: s.subtitle.clone(),
                                    primary_url: s.primary_url.clone(),
                                    has_totp: s.has_totp,
                                },
                            )
                        })
                        .collect();
                    drop(guard);

                    hits.sort_by(|a, b| {
                        b.0.cmp(&a.0)
                            .then_with(|| a.1.title.to_lowercase().cmp(&b.1.title.to_lowercase()))
                    });
                    let items: Vec<NmhLoginMatch> = hits
                        .into_iter()
                        .take(SEARCH_ITEMS_LIMIT)
                        .map(|(_, item)| item)
                        .collect();

                    json!({
                        "ok": true,
                        "items": items,
                    })
                }
                "generate_password" => {
                    let options = req.options.unwrap_or(PasswordOptions {
                        length: DEFAULT_PASSWORD_LENGTH,
                        uppercase: true,
                        lowercase: true,
                        numbers: true,
                        symbols: true,
                        exclude_ambiguous: false,
                    });
                    match generator::generate_password(&options) {
                        Ok(secret) => json!({
                            "ok": true,
                            "value": secret.value,
                            "entropyBits": secret.entropy_bits,
                            "strength": secret.strength,
                        }),
                        Err(err) => app_error_response(&err),
                    }
                }
                "save_or_update_login" => {
                    let Some(raw_url) = req.url.as_deref() else {
                        return error_response("INVALID_INPUT", "url is required");
                    };
                    let url = match validate_http_url(raw_url) {
                        Ok(u) => u,
                        Err(err) => return app_error_response(&err),
                    };
                    let Some(password) = req.password.filter(|p| !p.is_empty()) else {
                        return error_response("INVALID_INPUT", "password is required");
                    };
                    let (vault_id, vault_path, vault_key) = match state::snapshot_unlocked(&state) {
                        Ok(snap) => snap,
                        Err(err) => return app_error_response(&err),
                    };
                    let history_limit = state
                        .settings
                        .lock()
                        .map(|s| s.password_history_limit)
                        .unwrap_or(crate::config::DEFAULT_PASSWORD_HISTORY_LIMIT);
                    let conn = match db::open_connection(&vault_path) {
                        Ok(c) => c,
                        Err(err) => return app_error_response(&err),
                    };
                    let now = Utc::now().timestamp();

                    let existing_id = req
                        .existing_item_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty());

                    let (target_id, payload) = if let Some(id) = existing_id {
                        let existing = match db::get_item_detail(&conn, &vault_id, &vault_key, id) {
                            Ok(d) => d,
                            Err(err) => return app_error_response(&err),
                        };
                        if existing.deleted_at.is_some() {
                            return app_error_response(&AppError::ItemNotFound);
                        }
                        if existing.payload.kind != ItemKind::Login {
                            return error_response("INVALID_INPUT", "Existing item is not a login");
                        }
                        // Anti-phishing defense-in-depth: ensure the caller's URL matches the
                        // existing login item before overwriting its password or appending URLs.
                        if !domain_match::item_matches_url(&existing.payload, &url) {
                            return error_response(
                                "INVALID_URL",
                                "URL does not match existing credential domain",
                            );
                        }
                        let mut updated = existing.payload.clone();
                        if let Some(u) = req
                            .username
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            updated.username = Some(u.to_string());
                        }
                        if let Some(t) = req
                            .title
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            updated.title = t.to_string();
                        }
                        updated.password = Some(password);
                        let mut urls = updated.urls.unwrap_or_default();
                        if !urls.iter().any(|u| u.trim() == url) {
                            urls.push(url);
                        }
                        updated.urls = Some(urls);
                        apply_password_history(
                            Some(&existing.payload),
                            &mut updated,
                            history_limit,
                            now,
                        );
                        (Some(id), updated)
                    } else {
                        let default_title = Url::parse(&url)
                            .ok()
                            .and_then(|u| u.host_str().map(ToOwned::to_owned))
                            .unwrap_or_else(|| "Login".to_string());
                        let title = req
                            .title
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or(&default_title)
                            .to_string();
                        let username = req
                            .username
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                        let mut payload = VaultItemPayload {
                            kind: ItemKind::Login,
                            title,
                            username,
                            password: Some(password),
                            password_updated_at: Some(now),
                            urls: Some(vec![url]),
                            ..Default::default()
                        };
                        apply_password_history(None, &mut payload, history_limit, now);
                        (None, payload)
                    };

                    let saved =
                        match db::upsert_item(&conn, &vault_id, &vault_key, target_id, &payload) {
                            Ok(d) => d,
                            Err(err) => return app_error_response(&err),
                        };
                    let summary = db::summarize_item(
                        &saved.id,
                        &saved.payload,
                        saved.updated_at,
                        saved.deleted_at,
                    );
                    if let Ok(mut guard) = state.session.lock() {
                        if let VaultSession::Unlocked(ref mut vault) = *guard {
                            vault.item_index.insert(saved.id.clone(), summary);
                        }
                    }
                    state::emit_vault_changed(app);

                    json!({
                        "ok": true,
                        "itemId": saved.id,
                    })
                }
                "lock_vault" => {
                    state::lock_session(app, &state, VaultLockReason::Manual);
                    json!({ "ok": true })
                }
                "focus_app" => {
                    #[cfg(desktop)]
                    {
                        crate::platform::shortcut::show_main_window(app);
                    }
                    json!({ "ok": true })
                }
                "webauthn_create" => {
                    let Some(origin) = req
                        .origin
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                    else {
                        return error_response("INVALID_INPUT", "origin is required");
                    };
                    let rp_id_raw = req
                        .rp
                        .as_ref()
                        .and_then(|r| r.id.as_deref())
                        .or(req.rp_id.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let Some(rp_id_raw) = rp_id_raw else {
                        return error_response("INVALID_INPUT", "rpId is required");
                    };
                    if let Err(err) = passkeys::validate_rp_id_for_origin(rp_id_raw, &origin) {
                        return app_error_response(&err);
                    }
                    let rp_id = normalize_rp_id(rp_id_raw);
                    let rp_name = req
                        .rp
                        .as_ref()
                        .and_then(|r| r.name.as_deref())
                        .or(req.rp_name.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&rp_id)
                        .to_string();
                    let Some(challenge_b64url) = req
                        .challenge
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                    else {
                        return error_response("INVALID_INPUT", "challenge is required");
                    };
                    let Some(algorithm) =
                        select_passkey_algorithm(req.pub_key_cred_params.as_deref())
                    else {
                        return json!({
                            "ok": true,
                            "status": "fallback",
                            "fallback": true,
                        });
                    };

                    let (vault_id, vault_path, vault_key) = match state::snapshot_unlocked(&state) {
                        Ok(snap) => snap,
                        Err(err) => return app_error_response(&err),
                    };
                    let conn = match db::open_connection(&vault_path) {
                        Ok(c) => c,
                        Err(err) => return app_error_response(&err),
                    };
                    let items = match db::load_all_items(&conn, &vault_id, &vault_key) {
                        Ok(list) => list,
                        Err(err) => return app_error_response(&err),
                    };

                    let exclude_ids: Vec<String> = req
                        .exclude_credentials
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|d| d.id)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !exclude_ids.is_empty()
                        && items.iter().any(|item| {
                            item.deleted_at.is_none()
                                && item.payload.passkeys.as_deref().is_some_and(|pks| {
                                    pks.iter().any(|pk| {
                                        normalize_rp_id(&pk.rp_id) == rp_id
                                            && exclude_ids.contains(&pk.credential_id_b64url)
                                    })
                                })
                        })
                    {
                        return json!({
                            "ok": true,
                            "status": "fallback",
                            "fallback": true,
                        });
                    }

                    let matching_item_ids: Vec<String> = items
                        .into_iter()
                        .filter(|item| {
                            item.deleted_at.is_none()
                                && item.payload.kind == ItemKind::Login
                                && (domain_match::item_matches_url(&item.payload, &origin)
                                    || item.payload.passkeys.as_deref().is_some_and(|pks| {
                                        pks.iter().any(|pk| normalize_rp_id(&pk.rp_id) == rp_id)
                                    }))
                        })
                        .map(|item| item.id)
                        .collect();

                    let user_id_b64url = req
                        .user
                        .as_ref()
                        .and_then(|u| u.id.as_deref())
                        .or(req.user_id.as_deref())
                        .map(str::trim)
                        .unwrap_or_default()
                        .to_string();
                    let user_name = req
                        .user
                        .as_ref()
                        .and_then(|u| u.name.as_deref())
                        .or(req.user_name.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    let user_display_name = req
                        .user
                        .as_ref()
                        .and_then(|u| u.display_name.as_deref())
                        .or(req.user_display_name.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .or(user_name.as_deref())
                        .unwrap_or_default()
                        .to_string();

                    let request = PendingPasskeyRequest {
                        request_id: Uuid::new_v4().to_string(),
                        kind: "create".to_string(),
                        rp_id,
                        origin,
                        user_name,
                        matching_item_ids,
                        requested_at: Utc::now().timestamp(),
                    };
                    let pending = pairing.create_pending_passkey(PendingPasskeyEntry {
                        request,
                        rp_name,
                        user_id_b64url,
                        user_display_name,
                        challenge_b64url,
                        algorithm,
                        allow_credential_ids: Vec::new(),
                    });
                    let _ = app.emit(state::PASSKEY_CONFIRM_REQUEST_EVENT, pending.clone());
                    json!({
                        "ok": true,
                        "status": "pending",
                        "requestId": pending.request_id,
                    })
                }
                "webauthn_get" => {
                    let Some(origin) = req
                        .origin
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                    else {
                        return error_response("INVALID_INPUT", "origin is required");
                    };
                    let rp_id_raw = req
                        .rp_id
                        .as_deref()
                        .or_else(|| req.rp.as_ref().and_then(|r| r.id.as_deref()))
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let Some(rp_id_raw) = rp_id_raw else {
                        return error_response("INVALID_INPUT", "rpId is required");
                    };
                    if let Err(err) = passkeys::validate_rp_id_for_origin(rp_id_raw, &origin) {
                        return app_error_response(&err);
                    }
                    let rp_id = normalize_rp_id(rp_id_raw);
                    let Some(challenge_b64url) = req
                        .challenge
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                    else {
                        return error_response("INVALID_INPUT", "challenge is required");
                    };
                    let allow_credential_ids: Vec<String> = req
                        .allow_credentials
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|d| d.id)
                        .filter(|s| !s.is_empty())
                        .collect();

                    let (vault_id, vault_path, vault_key) = match state::snapshot_unlocked(&state) {
                        Ok(snap) => snap,
                        Err(err) => return app_error_response(&err),
                    };
                    let conn = match db::open_connection(&vault_path) {
                        Ok(c) => c,
                        Err(err) => return app_error_response(&err),
                    };
                    let items = match db::load_all_items(&conn, &vault_id, &vault_key) {
                        Ok(list) => list,
                        Err(err) => return app_error_response(&err),
                    };

                    let mut matching_item_ids = Vec::new();
                    let mut single_user_name: Option<String> = None;
                    for item in items {
                        if item.deleted_at.is_some() || item.payload.kind != ItemKind::Login {
                            continue;
                        }
                        let Some(pks) = item.payload.passkeys.as_deref() else {
                            continue;
                        };
                        if let Some(matched) = pks.iter().find(|pk| {
                            normalize_rp_id(&pk.rp_id) == rp_id
                                && (allow_credential_ids.is_empty()
                                    || allow_credential_ids.contains(&pk.credential_id_b64url))
                        }) {
                            if matching_item_ids.is_empty() {
                                single_user_name = if matched.user_name.trim().is_empty() {
                                    None
                                } else {
                                    Some(matched.user_name.clone())
                                };
                            } else {
                                single_user_name = None;
                            }
                            matching_item_ids.push(item.id);
                        }
                    }

                    if matching_item_ids.is_empty() {
                        return json!({
                            "ok": true,
                            "status": "fallback",
                            "fallback": true,
                        });
                    }

                    let request = PendingPasskeyRequest {
                        request_id: Uuid::new_v4().to_string(),
                        kind: "get".to_string(),
                        rp_id,
                        origin,
                        user_name: single_user_name,
                        matching_item_ids,
                        requested_at: Utc::now().timestamp(),
                    };
                    let pending = pairing.create_pending_passkey(PendingPasskeyEntry {
                        request,
                        rp_name: String::new(),
                        user_id_b64url: String::new(),
                        user_display_name: String::new(),
                        challenge_b64url,
                        algorithm: PasskeyAlgorithm::Es256,
                        allow_credential_ids,
                    });
                    let _ = app.emit(state::PASSKEY_CONFIRM_REQUEST_EVENT, pending.clone());
                    json!({
                        "ok": true,
                        "status": "pending",
                        "requestId": pending.request_id,
                    })
                }
                "poll_passkey_request" => {
                    let Some(request_id) = req
                        .request_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return error_response("INVALID_INPUT", "requestId is required");
                    };
                    pairing.poll_passkey_status(request_id)
                }
                _ => error_response("INVALID_INPUT", "Unknown native messaging action"),
            }
        }
    }
}

#[cfg(unix)]
fn prepare_unix_listener(socket_path: &Path) -> AppResult<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            if !parent.exists() && std::fs::symlink_metadata(parent).is_err() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|_| AppError::IoError)?;
            }
            // Reject symlinks, non-directories, and foreign-owned dirs BEFORE chmod.
            validate_socket_parent_dir(parent, false)?;
            let mut dir_perms = std::fs::symlink_metadata(parent)
                .map_err(|_| AppError::IoError)?
                .permissions();
            dir_perms.set_mode(0o700);
            std::fs::set_permissions(parent, dir_perms).map_err(|_| AppError::IoError)?;
            validate_socket_parent_dir(parent, true)?;
        }
    }

    match std::fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(AppError::NativeMessagingError {
                    message: "Socket path is a directory".to_string(),
                });
            }
            if let Some(euid) = current_euid() {
                if meta.uid() != euid {
                    return Err(AppError::NativeMessagingError {
                        message: "Existing socket file is not owned by the current user"
                            .to_string(),
                    });
                }
            }
            std::fs::remove_file(socket_path).map_err(|_| AppError::NativeMessagingError {
                message: "Failed to remove stale socket file".to_string(),
            })?;
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(_) => {
            return Err(AppError::NativeMessagingError {
                message: "Failed to inspect existing socket path".to_string(),
            });
        }
    }

    let listener = std::os::unix::net::UnixListener::bind(socket_path).map_err(|_| {
        AppError::NativeMessagingError {
            message: "Failed to bind Unix domain socket".to_string(),
        }
    })?;

    let mut sock_perms = std::fs::symlink_metadata(socket_path)
        .map_err(|_| AppError::IoError)?
        .permissions();
    sock_perms.set_mode(0o600);
    std::fs::set_permissions(socket_path, sock_perms).map_err(|_| AppError::IoError)?;

    listener
        .set_nonblocking(true)
        .map_err(|_| AppError::IoError)?;
    Ok(listener)
}

#[cfg(unix)]
async fn serve_unix_listener<F, Fut>(
    listener: tokio::net::UnixListener,
    mut shutdown_rx: oneshot::Receiver<()>,
    handler: Arc<F>,
) where
    F: Fn(Value) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Value> + Send + 'static,
{
    use std::pin::Pin;
    use std::task::Poll;

    loop {
        let accepted = std::future::poll_fn(|cx| {
            if Pin::new(&mut shutdown_rx).poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            match listener.poll_accept(cx) {
                Poll::Ready(Ok(pair)) => Poll::Ready(Some(Ok(pair))),
                Poll::Ready(Err(err)) => Poll::Ready(Some(Err(err))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;

        let Some(accept_res) = accepted else {
            break;
        };
        let (mut stream, _) = match accept_res {
            Ok(pair) => pair,
            Err(_) => continue,
        };
        let handler_clone = Arc::clone(&handler);
        tokio::spawn(async move {
            loop {
                let req = match read_framed_json_async(&mut stream).await {
                    Ok(Some(v)) => v,
                    Ok(None) => break,
                    Err(err) => {
                        let _ =
                            write_framed_json_async(&mut stream, &app_error_response(&err)).await;
                        break;
                    }
                };
                let resp = handler_clone(req).await;
                if write_framed_json_async(&mut stream, &resp).await.is_err() {
                    break;
                }
            }
        });
    }
}

/// Starts a pure testable Unix domain socket server at `socket_path` with an async request handler.
#[cfg(unix)]
pub async fn start_unix_server_at<F, Fut>(
    socket_path: PathBuf,
    handler: F,
) -> AppResult<NmhServerHandle>
where
    F: Fn(Value) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Value> + Send + 'static,
{
    let std_listener = prepare_unix_listener(&socket_path)?;
    let listener = tokio::net::UnixListener::from_std(std_listener).map_err(|_| {
        AppError::NativeMessagingError {
            message: "Failed to register Unix socket with async runtime".to_string(),
        }
    })?;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let pairing = NmhPairingStore::new();
    let handler_arc = Arc::new(handler);

    tokio::spawn(serve_unix_listener(listener, shutdown_rx, handler_arc));

    Ok(NmhServerHandle {
        shutdown: Some(shutdown_tx),
        socket_path,
        pending_requests: pairing.pending_requests,
        approved_tokens: pairing.approved_tokens,
        pending_passkeys: pairing.pending_passkeys,
        passkey_deliveries: pairing.passkey_deliveries,
    })
}

/// Starts the production Native Messaging Unix domain socket server bound to
/// `default_socket_path()` (zero TCP ports).
pub fn start_server(app: AppHandle) -> AppResult<NmhServerHandle> {
    let socket_path = default_socket_path();

    #[cfg(unix)]
    {
        let std_listener = prepare_unix_listener(&socket_path)?;
        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let pairing = NmhPairingStore::new();
        let pairing_for_loop = pairing.clone();

        tauri::async_runtime::spawn(async move {
            let Ok(listener) = tokio::net::UnixListener::from_std(std_listener) else {
                return;
            };
            let handler = Arc::new(move |req: Value| {
                let app_clone = app.clone();
                let pairing_clone = pairing_for_loop.clone();
                async move {
                    tokio::task::spawn_blocking(move || {
                        handle_nmh_request_sync(&app_clone, &pairing_clone, req)
                    })
                    .await
                    .unwrap_or_else(|_| {
                        error_response("NATIVE_MESSAGING_ERROR", "Internal NMH handler error")
                    })
                }
            });
            serve_unix_listener(listener, shutdown_rx, handler).await;
        });

        Ok(NmhServerHandle {
            shutdown: Some(shutdown_tx),
            socket_path,
            pending_requests: pairing.pending_requests,
            approved_tokens: pairing.approved_tokens,
            pending_passkeys: pairing.pending_passkeys,
            passkey_deliveries: pairing.passkey_deliveries,
        })
    }

    #[cfg(not(unix))]
    {
        let _ = app;
        Err(AppError::NativeMessagingError {
            message: format!(
                "Native messaging server is not yet enabled on this platform ({})",
                socket_path.display()
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn framed_bytes_round_trip_and_rejects_oversized_or_zero() {
        let payload = br#"{"action":"ping"}"#;
        let mut buf = Vec::new();
        write_framed_bytes(&mut buf, payload).expect("write frame");
        assert_eq!(&buf[..4], &(payload.len() as u32).to_le_bytes());

        let mut cursor = Cursor::new(&buf);
        let read_back = read_framed_bytes(&mut cursor).expect("read frame");
        assert_eq!(read_back, payload);

        // Zero-length header rejected.
        let zero_buf = 0u32.to_le_bytes();
        assert!(read_framed_bytes(&mut Cursor::new(&zero_buf)).is_err());

        // Oversized header rejected without allocating huge buffer.
        let over_buf = ((NMH_MAX_MESSAGE_BYTES + 1) as u32).to_le_bytes();
        assert!(read_framed_bytes(&mut Cursor::new(&over_buf)).is_err());

        // Oversized write rejected.
        let too_big = vec![b'a'; NMH_MAX_MESSAGE_BYTES + 1];
        assert!(write_framed_bytes(&mut Vec::new(), &too_big).is_err());
    }

    #[test]
    fn verify_session_token_uses_blake3_hash() {
        let (raw, hash) = generate_session_token();
        let authorized = vec![AuthorizedExtension {
            id: "ext-1".to_string(),
            browser_name: "Firefox".to_string(),
            extension_id: "zerovault@zerovault.app".to_string(),
            token_hash: hash,
            approved_at: Utc::now().timestamp(),
            last_used_at: None,
        }];
        assert_eq!(
            verify_session_token(&authorized, &raw).as_deref(),
            Some("ext-1")
        );
        assert_eq!(verify_session_token(&authorized, "wrong-token"), None);
        assert_eq!(verify_session_token(&authorized, ""), None);
    }

    #[test]
    fn verification_code_is_six_ascii_digits() {
        for _ in 0..32 {
            let code = generate_verification_code();
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_e2e_pairing_auth_matching_and_locked_vault() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async {
        use std::os::unix::fs::PermissionsExt;
        use tokio::net::UnixStream;

        let temp_dir = std::env::temp_dir().join(format!("zv-nmh-test-{}", Uuid::new_v4()));
        let socket_path = temp_dir.join("nmh.sock");

        let authorized: Arc<Mutex<Vec<AuthorizedExtension>>> = Arc::new(Mutex::new(Vec::new()));
        let unlocked = Arc::new(Mutex::new(false));
        let pairing_holder: Arc<Mutex<Option<NmhPairingStore>>> = Arc::new(Mutex::new(None));

        let github_item = VaultItemPayload {
            kind: ItemKind::Login,
            title: "GitHub".to_string(),
            username: Some("octocat".to_string()),
            password: Some("super-secret-password".to_string()),
            urls: Some(vec!["https://github.com/login".to_string()]),
            ..Default::default()
        };

        let auth_clone = Arc::clone(&authorized);
        let unlocked_clone = Arc::clone(&unlocked);
        let pairing_clone = Arc::clone(&pairing_holder);

        let mut handle = start_unix_server_at(socket_path.clone(), move |req| {
            let auth = Arc::clone(&auth_clone);
            let unlocked = Arc::clone(&unlocked_clone);
            let pairing_ref = Arc::clone(&pairing_clone);
            let item = github_item.clone();
            async move {
                let action = req.get("action").and_then(Value::as_str).unwrap_or("");
                match action {
                    "handshake" => {
                        let store = pairing_ref
                            .lock()
                            .expect("lock pairing holder")
                            .clone()
                            .expect("pairing store initialized");
                        let browser = req
                            .get("browserName")
                            .and_then(Value::as_str)
                            .unwrap_or("Firefox")
                            .to_string();
                        let ext_id = req
                            .get("extensionId")
                            .and_then(Value::as_str)
                            .unwrap_or("ext")
                            .to_string();
                        let pending = store.create_pending(browser, ext_id);
                        json!({
                            "ok": true,
                            "status": "pending",
                            "requestId": pending.request_id,
                            "verificationCode": pending.verification_code,
                        })
                    }
                    "poll_handshake" => {
                        let store = pairing_ref
                            .lock()
                            .expect("lock pairing holder")
                            .clone()
                            .expect("pairing store initialized");
                        let request_id = req.get("requestId").and_then(Value::as_str).unwrap_or("");
                        store.poll_status(request_id)
                    }
                    "get_matches" => {
                        let token = req
                            .get("sessionToken")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let ok = verify_session_token(&auth.lock().expect("auth"), token).is_some();
                        if !ok {
                            return error_response(
                                "EXTENSION_UNAUTHORIZED",
                                "Browser extension is not authorized",
                            );
                        }
                        if !*unlocked.lock().expect("unlocked") {
                            return error_response("VAULT_LOCKED", "Vault is locked");
                        }
                        let active_url = req.get("url").and_then(Value::as_str).unwrap_or("");
                        let matches = if domain_match::item_matches_url(&item, active_url) {
                            vec![json!({
                                "id": "gh-1",
                                "title": item.title,
                                "username": item.username,
                                "primaryUrl": "https://github.com/login",
                                "hasTotp": false,
                            })]
                        } else {
                            Vec::new()
                        };
                        json!({ "ok": true, "matches": matches })
                    }
                    _ => error_response("INVALID_INPUT", "Unknown action"),
                }
            }
        })
        .await
        .expect("start unix server");

        *pairing_holder.lock().expect("set pairing store") = Some(handle.pairing_store());

        // Verify restrictive Unix permissions (0o700 dir, 0o600 socket).
        let dir_mode = std::fs::metadata(&temp_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        let sock_mode = std::fs::metadata(&socket_path)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        let mut stream = UnixStream::connect(&socket_path).await.expect("connect");

        // 1. Unauthorized request rejected.
        write_framed_json_async(
            &mut stream,
            &json!({ "action": "get_matches", "url": "https://app.github.com", "sessionToken": "invalid" }),
        )
        .await
        .expect("send unauth");
        let resp = read_framed_json_async(&mut stream)
            .await
            .expect("read")
            .expect("frame");
        assert_eq!(resp.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(
            resp.get("code").and_then(Value::as_str),
            Some("EXTENSION_UNAUTHORIZED")
        );

        // 2. Handshake -> approve -> one-time poll_handshake.
        write_framed_json_async(
            &mut stream,
            &json!({
                "action": "handshake",
                "browserName": "Firefox",
                "extensionId": "zerovault@zerovault.app"
            }),
        )
        .await
        .expect("send handshake");
        let hs = read_framed_json_async(&mut stream)
            .await
            .expect("read")
            .expect("frame");
        assert_eq!(hs.get("status").and_then(Value::as_str), Some("pending"));
        let request_id = hs
            .get("requestId")
            .and_then(Value::as_str)
            .expect("requestId")
            .to_string();
        assert_eq!(list_pending_requests(&handle).len(), 1);

        let (ext, raw_token) = approve_pending_request(&handle, &request_id).expect("approve");
        authorized.lock().expect("auth push").push(ext);
        assert!(list_pending_requests(&handle).is_empty());

        write_framed_json_async(
            &mut stream,
            &json!({ "action": "poll_handshake", "requestId": request_id }),
        )
        .await
        .expect("poll 1");
        let poll1 = read_framed_json_async(&mut stream)
            .await
            .expect("read")
            .expect("frame");
        assert_eq!(
            poll1.get("status").and_then(Value::as_str),
            Some("authorized")
        );
        assert_eq!(
            poll1.get("sessionToken").and_then(Value::as_str),
            Some(raw_token.as_str())
        );

        // Second poll cannot replay the one-time token.
        write_framed_json_async(
            &mut stream,
            &json!({ "action": "poll_handshake", "requestId": request_id }),
        )
        .await
        .expect("poll 2");
        let poll2 = read_framed_json_async(&mut stream)
            .await
            .expect("read")
            .expect("frame");
        assert_eq!(
            poll2.get("status").and_then(Value::as_str),
            Some("rejected")
        );
        assert!(poll2.get("sessionToken").is_none());

        // 3. Locked vault leaks zero data.
        write_framed_json_async(
            &mut stream,
            &json!({
                "action": "get_matches",
                "url": "https://app.github.com",
                "sessionToken": raw_token,
            }),
        )
        .await
        .expect("send locked");
        let locked_resp = read_framed_json_async(&mut stream)
            .await
            .expect("read")
            .expect("frame");
        assert_eq!(
            locked_resp.get("code").and_then(Value::as_str),
            Some("VAULT_LOCKED")
        );

        // 4. Unlocked: allows app.github.com (no password leaked) and rejects phishing lookalike.
        *unlocked.lock().expect("unlock") = true;
        write_framed_json_async(
            &mut stream,
            &json!({
                "action": "get_matches",
                "url": "https://app.github.com/settings",
                "sessionToken": raw_token,
            }),
        )
        .await
        .expect("send valid");
        let valid_resp = read_framed_json_async(&mut stream)
            .await
            .expect("read")
            .expect("frame");
        let arr = valid_resp
            .get("matches")
            .and_then(Value::as_array)
            .expect("matches array");
        assert_eq!(arr.len(), 1);
        assert!(arr[0].get("password").is_none());
        assert_eq!(
            arr[0].get("username").and_then(Value::as_str),
            Some("octocat")
        );

        write_framed_json_async(
            &mut stream,
            &json!({
                "action": "get_matches",
                "url": "https://github.com.estafa.xyz/login",
                "sessionToken": raw_token,
            }),
        )
        .await
        .expect("send phishing");
        let phish_resp = read_framed_json_async(&mut stream)
            .await
            .expect("read")
            .expect("frame");
        let phish_arr = phish_resp
            .get("matches")
            .and_then(Value::as_array)
            .expect("matches array");
        assert!(phish_arr.is_empty());

        handle.shutdown();
        let _ = std::fs::remove_dir_all(&temp_dir);
        });
    }

    #[test]
    fn select_passkey_algorithm_prefers_es256_then_ed25519() {
        assert_eq!(
            select_passkey_algorithm(None),
            Some(PasskeyAlgorithm::Es256)
        );
        assert_eq!(
            select_passkey_algorithm(Some(&[])),
            Some(PasskeyAlgorithm::Es256)
        );
        assert_eq!(
            select_passkey_algorithm(Some(&[
                NmhCredParam { alg: Some(-8) },
                NmhCredParam { alg: Some(-7) },
            ])),
            Some(PasskeyAlgorithm::Es256)
        );
        assert_eq!(
            select_passkey_algorithm(Some(&[NmhCredParam { alg: Some(-8) }])),
            Some(PasskeyAlgorithm::Ed25519)
        );
        assert_eq!(
            select_passkey_algorithm(Some(&[NmhCredParam { alg: Some(-257) }])),
            None
        );
    }

    #[test]
    fn passkey_poll_is_one_time_and_handles_reject_and_fallback() {
        let store = NmhPairingStore::new();
        let req_id = "pk-req-1".to_string();
        store.create_pending_passkey(PendingPasskeyEntry {
            request: PendingPasskeyRequest {
                request_id: req_id.clone(),
                kind: "get".to_string(),
                rp_id: "github.com".to_string(),
                origin: "https://github.com".to_string(),
                user_name: Some("octocat".to_string()),
                matching_item_ids: vec!["item-1".to_string()],
                requested_at: Utc::now().timestamp(),
            },
            rp_name: "GitHub".to_string(),
            user_id_b64url: String::new(),
            user_display_name: String::new(),
            challenge_b64url: "Y2hhbGxlbmdl".to_string(),
            algorithm: PasskeyAlgorithm::Es256,
            allow_credential_ids: Vec::new(),
        });

        let pending = store.poll_passkey_status(&req_id);
        assert_eq!(
            pending.get("status").and_then(Value::as_str),
            Some("pending")
        );

        store.pending_passkeys.lock().expect("lock").remove(&req_id);
        store.passkey_deliveries.lock().expect("lock").insert(
            req_id.clone(),
            PasskeyDelivery::Assertion(json!({ "id": "cred-1" })),
        );

        let first = store.poll_passkey_status(&req_id);
        assert_eq!(first.get("ok").and_then(Value::as_bool), Some(true));
        assert_eq!(
            first.get("status").and_then(Value::as_str),
            Some("authorized")
        );
        assert_eq!(
            first
                .get("result")
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str),
            Some("cred-1")
        );

        // Second poll cannot replay the one-time result.
        let second = store.poll_passkey_status(&req_id);
        assert_eq!(
            second.get("status").and_then(Value::as_str),
            Some("fallback")
        );

        // Rejection returns PASSKEY_REJECTED once.
        let handle = NmhServerHandle {
            shutdown: None,
            socket_path: PathBuf::from("/tmp/unused.sock"),
            pending_requests: Arc::clone(&store.pending_requests),
            approved_tokens: Arc::clone(&store.approved_tokens),
            pending_passkeys: Arc::clone(&store.pending_passkeys),
            passkey_deliveries: Arc::clone(&store.passkey_deliveries),
        };
        let rej_id = "pk-req-2".to_string();
        store.create_pending_passkey(PendingPasskeyEntry {
            request: PendingPasskeyRequest {
                request_id: rej_id.clone(),
                kind: "create".to_string(),
                rp_id: "example.com".to_string(),
                origin: "https://example.com".to_string(),
                user_name: None,
                matching_item_ids: Vec::new(),
                requested_at: Utc::now().timestamp(),
            },
            rp_name: "Example".to_string(),
            user_id_b64url: String::new(),
            user_display_name: String::new(),
            challenge_b64url: "Y2hhbGxlbmdl".to_string(),
            algorithm: PasskeyAlgorithm::Es256,
            allow_credential_ids: Vec::new(),
        });
        reject_passkey_request(&handle, &rej_id).expect("reject");
        let rejected = store.poll_passkey_status(&rej_id);
        assert_eq!(rejected.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(
            rejected.get("code").and_then(Value::as_str),
            Some("PASSKEY_REJECTED")
        );
    }

    #[cfg(unix)]
    #[test]
    fn prepare_unix_listener_rejects_symlink_parent_directory() {
        let base = std::env::temp_dir().join(format!("zv-nmh-symlink-{}", Uuid::new_v4()));
        let real_dir = base.join("real");
        let link_dir = base.join("link");
        std::fs::create_dir_all(&real_dir).expect("create real dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).expect("create symlink");

        let socket_path = link_dir.join("nmh.sock");
        let res = prepare_unix_listener(&socket_path);
        assert!(res.is_err(), "must refuse symlinked socket directory");

        let _ = std::fs::remove_dir_all(&base);
    }
}
