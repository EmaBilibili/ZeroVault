//! Delta synchronization engine, base64 codecs, conflict detection, and resolution logic (v0.3).
//!
//! Security & durability invariants:
//! - All entity payloads stay end-to-end encrypted in transit and on disk; conflicts store the
//!   raw remote encrypted blob without ever writing plaintext to SQLite.
//! - Zero data loss: simultaneous offline edits preserve the local row intact and persist the
//!   remote encrypted version in `sync_conflicts` for explicit user resolution.
//! - No `println!`, `eprintln!`, or `dbg!`; errors never contain secrets or raw payloads.

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use secrecy::SecretBox;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{FORMAT_VERSION, NONCE_LEN};
use crate::error::{AppError, AppResult};
use crate::models::{
    ConflictResolution, SyncConflictDetail, SyncEntityType, SyncRecord, VaultItemPayload,
};
use crate::services::crypto::{build_aad, decrypt_with_key};
use crate::services::db::{self, RawEncryptedRecord, SyncConflictRow};
use crate::state::VaultKeyBytes;

const B64_STD_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const CONFLICT_SUFFIX: &str = " (Conflicto)";

/// Outcome of applying an incoming batch of encrypted [`SyncRecord`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeResult {
    pub applied: usize,
    pub conflicts_detected: usize,
    pub new_local_rev: i64,
}

#[derive(Serialize, Deserialize)]
struct FolderPayload {
    name: String,
}

fn now_unix() -> i64 {
    Utc::now().timestamp()
}

/// Runs `f` inside a SQLite `SAVEPOINT` so merge and conflict-resolution operations
/// remain atomic whether called standalone or inside an outer transaction.
fn with_savepoint<T>(
    conn: &Connection,
    name: &str,
    f: impl FnOnce(&Connection) -> AppResult<T>,
) -> AppResult<T> {
    conn.execute_batch(&format!("SAVEPOINT {name};"))
        .map_err(|_| AppError::Database)?;
    match f(conn) {
        Ok(value) => {
            conn.execute_batch(&format!("RELEASE SAVEPOINT {name};"))
                .map_err(|_| AppError::Database)?;
            Ok(value)
        }
        Err(err) => {
            let _ = conn.execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT {name}; RELEASE SAVEPOINT {name};"
            ));
            Err(err)
        }
    }
}

fn encode_base64_with(input: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    if input.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);

    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(alphabet[((n >> 18) & 0x3F) as usize] as char);
        out.push(alphabet[((n >> 12) & 0x3F) as usize] as char);
        out.push(alphabet[((n >> 6) & 0x3F) as usize] as char);
        out.push(alphabet[(n & 0x3F) as usize] as char);
    }

    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(alphabet[((n >> 18) & 0x3F) as usize] as char);
            out.push(alphabet[((n >> 12) & 0x3F) as usize] as char);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(alphabet[((n >> 18) & 0x3F) as usize] as char);
            out.push(alphabet[((n >> 12) & 0x3F) as usize] as char);
            out.push(alphabet[((n >> 6) & 0x3F) as usize] as char);
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }

    out
}

fn decode_base64_char(byte: u8, url_safe: bool) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' if !url_safe => Some(62),
        b'/' if !url_safe => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

fn invalid_base64() -> AppError {
    AppError::InvalidInput {
        message: "Invalid base64 encoding".to_string(),
    }
}

fn decode_base64_with(input: &str, url_safe: bool, require_padding: bool) -> AppResult<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let data = if require_padding {
        if bytes.len() % 4 != 0 {
            return Err(invalid_base64());
        }
        let mut pad_count = 0usize;
        if bytes.ends_with(b"==") {
            pad_count = 2;
        } else if bytes.ends_with(b"=") {
            pad_count = 1;
        }
        let core = &bytes[..bytes.len() - pad_count];
        if core.contains(&b'=') {
            return Err(invalid_base64());
        }
        core
    } else {
        if bytes.contains(&b'=') || bytes.len() % 4 == 1 {
            return Err(invalid_base64());
        }
        bytes
    };

    let mut out = Vec::with_capacity((data.len() * 3) / 4);
    let mut chunks = data.chunks_exact(4);

    for chunk in &mut chunks {
        let a = decode_base64_char(chunk[0], url_safe).ok_or_else(invalid_base64)?;
        let b = decode_base64_char(chunk[1], url_safe).ok_or_else(invalid_base64)?;
        let c = decode_base64_char(chunk[2], url_safe).ok_or_else(invalid_base64)?;
        let d = decode_base64_char(chunk[3], url_safe).ok_or_else(invalid_base64)?;

        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }

    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        2 => {
            let a = decode_base64_char(rem[0], url_safe).ok_or_else(invalid_base64)?;
            let b = decode_base64_char(rem[1], url_safe).ok_or_else(invalid_base64)?;
            // Reject non-canonical trailing bits.
            if (b & 0x0F) != 0 {
                return Err(invalid_base64());
            }
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = decode_base64_char(rem[0], url_safe).ok_or_else(invalid_base64)?;
            let b = decode_base64_char(rem[1], url_safe).ok_or_else(invalid_base64)?;
            let c = decode_base64_char(rem[2], url_safe).ok_or_else(invalid_base64)?;
            // Reject non-canonical trailing bits.
            if (c & 0x03) != 0 {
                return Err(invalid_base64());
            }
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return Err(invalid_base64()),
    }

    Ok(out)
}

/// Encodes arbitrary bytes using standard RFC 4648 base64 with `=` padding.
pub fn b64_encode(input: &[u8]) -> String {
    encode_base64_with(input, B64_STD_ALPHABET, true)
}

/// Decodes standard RFC 4648 padded base64 strictly rejecting malformed input.
pub fn b64_decode(input: &str) -> AppResult<Vec<u8>> {
    decode_base64_with(input, false, true)
}

/// Encodes arbitrary bytes using URL-safe RFC 4648 base64 without padding.
pub fn b64url_encode(input: &[u8]) -> String {
    encode_base64_with(input, B64_URL_ALPHABET, false)
}

/// Decodes URL-safe unpadded RFC 4648 base64 strictly rejecting malformed input.
pub fn b64url_decode(input: &str) -> AppResult<Vec<u8>> {
    decode_base64_with(input, true, false)
}

/// Converts a database [`RawEncryptedRecord`] into a wire-ready [`SyncRecord`].
pub fn raw_to_sync_record(raw: &RawEncryptedRecord) -> SyncRecord {
    SyncRecord {
        entity_type: raw.entity_type,
        entity_id: raw.entity_id.clone(),
        encrypted_payload_b64: b64_encode(&raw.encrypted_payload),
        nonce_b64: b64_encode(&raw.nonce),
        created_at: raw.created_at,
        updated_at: raw.updated_at,
        deleted_at: raw.deleted_at,
        rev: raw.rev,
        last_modified_by: raw.last_modified_by.clone(),
    }
}

/// Converts a wire [`SyncRecord`] into a [`RawEncryptedRecord`] after validating base64 and nonce length.
pub fn sync_record_to_raw(rec: &SyncRecord) -> AppResult<RawEncryptedRecord> {
    if rec.entity_id.trim().is_empty() {
        return Err(AppError::InvalidInput {
            message: "Sync record entity ID cannot be empty".to_string(),
        });
    }

    let encrypted_payload = b64_decode(&rec.encrypted_payload_b64)?;
    let nonce = b64_decode(&rec.nonce_b64)?;
    if nonce.len() != NONCE_LEN {
        return Err(AppError::InvalidInput {
            message: "Sync record nonce has an invalid length".to_string(),
        });
    }

    Ok(RawEncryptedRecord {
        entity_type: rec.entity_type,
        entity_id: rec.entity_id.clone(),
        encrypted_payload,
        nonce,
        created_at: rec.created_at,
        updated_at: rec.updated_at,
        deleted_at: rec.deleted_at,
        rev: rec.rev,
        last_modified_by: rec.last_modified_by.clone(),
        base_rev: 0,
    })
}

fn entity_table(entity_type: SyncEntityType) -> &'static str {
    match entity_type {
        SyncEntityType::Item => "items",
        SyncEntityType::Folder => "folders",
    }
}

fn set_entity_base_rev(
    conn: &Connection,
    entity_type: SyncEntityType,
    entity_id: &str,
    base_rev: i64,
) -> AppResult<()> {
    let table = entity_table(entity_type);
    let sql = format!("UPDATE {table} SET base_rev = ?1 WHERE id = ?2");
    conn.execute(&sql, params![base_rev, entity_id])
        .map_err(|_| AppError::Database)?;
    Ok(())
}

/// Applies an incoming encrypted record and marks `base_rev = assigned_rev` so the row
/// is considered converged with the remote state until modified locally again.
fn apply_and_sync_base_rev(conn: &Connection, raw: &RawEncryptedRecord) -> AppResult<i64> {
    let expected_rev = db::get_or_init_sync_state(conn)?
        .local_rev
        .saturating_add(1);
    let assigned_rev = db::apply_raw_record(conn, raw, expected_rev)?;
    if assigned_rev != expected_rev {
        set_entity_base_rev(conn, raw.entity_type, &raw.entity_id, assigned_rev)?;
    }
    Ok(assigned_rev)
}

fn bump_entity_rev_for_local_win(
    conn: &Connection,
    entity_type: SyncEntityType,
    entity_id: &str,
) -> AppResult<()> {
    let (new_rev, device_id) = db::bump_local_rev(conn)?;
    let table = entity_table(entity_type);
    let sql = format!("UPDATE {table} SET rev = ?1, last_modified_by = ?2 WHERE id = ?3");
    conn.execute(&sql, params![new_rev, device_id, entity_id])
        .map_err(|_| AppError::Database)?;
    Ok(())
}

fn conflict_exists(
    conn: &Connection,
    entity_type: SyncEntityType,
    entity_id: &str,
    remote_rev: i64,
    remote_last_modified_by: &str,
) -> AppResult<bool> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sync_conflicts
             WHERE entity_type = ?1 AND entity_id = ?2
               AND remote_rev = ?3 AND remote_last_modified_by = ?4
             LIMIT 1",
            params![
                entity_type.as_str(),
                entity_id,
                remote_rev,
                remote_last_modified_by
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| AppError::Database)?;
    Ok(found.is_some())
}

/// Applies a batch of incoming encrypted [`SyncRecord`]s atomically using zero-data-loss
/// conflict detection.
///
/// Rules per record:
/// 1. New entity (absent locally) -> apply verbatim with a freshly bumped local `rev` and `base_rev = rev`.
/// 2. Identical ciphertext, nonce, and `deleted_at` -> already converged; skip (updating `base_rev = rev` if needed).
/// 3. Local row unchanged since last sync (`local.rev <= local.base_rev`) -> fast-forward apply remote record.
/// 4. Both modified offline (`local.rev > local.base_rev` and contents differ) -> preserve local row intact and
///    record remote encrypted blob in `sync_conflicts` (deduplicated on `entity_type`, `entity_id`, `remote_rev`,
///    `remote_last_modified_by`).
pub fn apply_incoming_records(
    conn: &Connection,
    remote_peer_id: &str,
    records: &[SyncRecord],
) -> AppResult<MergeResult> {
    let mut state = db::get_or_init_sync_state(conn)?;
    if records.is_empty() {
        return Ok(MergeResult {
            applied: 0,
            conflicts_detected: 0,
            new_local_rev: state.local_rev,
        });
    }

    with_savepoint(conn, "zv_apply_incoming", |tx| {
        let mut applied = 0usize;
        let mut conflicts_detected = 0usize;
        let mut new_local_rev = state.local_rev;
        let detected_at = now_unix();

        for rec in records {
            let raw = sync_record_to_raw(rec)?;
            let local_opt = db::get_raw_record(tx, raw.entity_type, &raw.entity_id)?;

            match local_opt {
                None => {
                    new_local_rev = apply_and_sync_base_rev(tx, &raw)?;
                    applied += 1;
                }
                Some(local) => {
                    let identical = local.encrypted_payload == raw.encrypted_payload
                        && local.nonce == raw.nonce
                        && local.deleted_at == raw.deleted_at;

                    if identical {
                        if local.base_rev < local.rev {
                            set_entity_base_rev(
                                tx,
                                local.entity_type,
                                &local.entity_id,
                                local.rev,
                            )?;
                        }
                    } else if local.rev <= local.base_rev {
                        new_local_rev = apply_and_sync_base_rev(tx, &raw)?;
                        applied += 1;
                    } else if !conflict_exists(
                        tx,
                        raw.entity_type,
                        &raw.entity_id,
                        raw.rev,
                        &raw.last_modified_by,
                    )? {
                        let conflict = SyncConflictRow {
                            id: Uuid::new_v4().to_string(),
                            entity_type: raw.entity_type,
                            entity_id: raw.entity_id,
                            remote_peer_id: remote_peer_id.to_string(),
                            remote_encrypted_payload: raw.encrypted_payload,
                            remote_nonce: raw.nonce,
                            remote_updated_at: raw.updated_at,
                            remote_deleted_at: raw.deleted_at,
                            remote_rev: raw.rev,
                            remote_last_modified_by: raw.last_modified_by,
                            detected_at,
                        };
                        db::insert_sync_conflict(tx, &conflict)?;
                        conflicts_detected += 1;
                    }
                }
            }
        }

        state = db::get_or_init_sync_state(tx)?;
        debug_assert!(state.local_rev >= new_local_rev);

        Ok(MergeResult {
            applied,
            conflicts_detected,
            new_local_rev: state.local_rev,
        })
    })
}

fn decrypt_item_blob(
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    entity_id: &str,
    ciphertext: &[u8],
    nonce: &[u8],
) -> AppResult<VaultItemPayload> {
    let aad = build_aad(FORMAT_VERSION, vault_id, entity_id);
    let plaintext: Zeroizing<Vec<u8>> = decrypt_with_key(vault_key, ciphertext, nonce, &aad)?;
    serde_json::from_slice(&plaintext).map_err(|_| AppError::CorruptedVault)
}

fn decrypt_folder_blob(
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    entity_id: &str,
    ciphertext: &[u8],
    nonce: &[u8],
) -> AppResult<String> {
    let aad = build_aad(FORMAT_VERSION, vault_id, entity_id);
    let plaintext: Zeroizing<Vec<u8>> = decrypt_with_key(vault_key, ciphertext, nonce, &aad)?;
    let parsed: FolderPayload =
        serde_json::from_slice(&plaintext).map_err(|_| AppError::CorruptedVault)?;
    Ok(parsed.name)
}

fn redact_item_passkeys(payload: &mut VaultItemPayload) {
    if let Some(ref mut pks) = payload.passkeys {
        for pk in pks {
            pk.redact_private_key();
        }
    }
}

/// Lists all unresolved sync conflicts with decrypted local and remote views for user review.
///
/// Passkey PKCS#8 private keys are redacted before returning to the WebView.
pub fn list_decrypted_conflicts(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
) -> AppResult<Vec<SyncConflictDetail>> {
    let conflicts = db::list_sync_conflicts(conn)?;
    let mut details = Vec::with_capacity(conflicts.len());

    for conflict in conflicts {
        let local_opt = db::get_raw_record(conn, conflict.entity_type, &conflict.entity_id)?;
        let local_updated_at = local_opt.as_ref().map(|r| r.updated_at);

        let (
            local_title,
            remote_title,
            local_payload,
            remote_payload,
            local_folder_name,
            remote_folder_name,
        ) = match conflict.entity_type {
            SyncEntityType::Item => {
                let mut remote_p = decrypt_item_blob(
                    vault_id,
                    vault_key,
                    &conflict.entity_id,
                    &conflict.remote_encrypted_payload,
                    &conflict.remote_nonce,
                )?;
                redact_item_passkeys(&mut remote_p);
                let local_p = match local_opt {
                    Some(local) => {
                        let mut p = decrypt_item_blob(
                            vault_id,
                            vault_key,
                            &local.entity_id,
                            &local.encrypted_payload,
                            &local.nonce,
                        )?;
                        redact_item_passkeys(&mut p);
                        Some(p)
                    }
                    None => None,
                };
                (
                    local_p.as_ref().map(|p| p.title.clone()),
                    Some(remote_p.title.clone()),
                    local_p,
                    Some(remote_p),
                    None,
                    None,
                )
            }
            SyncEntityType::Folder => {
                let remote_name = decrypt_folder_blob(
                    vault_id,
                    vault_key,
                    &conflict.entity_id,
                    &conflict.remote_encrypted_payload,
                    &conflict.remote_nonce,
                )?;
                let local_name = match local_opt {
                    Some(local) => Some(decrypt_folder_blob(
                        vault_id,
                        vault_key,
                        &local.entity_id,
                        &local.encrypted_payload,
                        &local.nonce,
                    )?),
                    None => None,
                };
                (None, None, None, None, local_name, Some(remote_name))
            }
        };

        details.push(SyncConflictDetail {
            id: conflict.id,
            entity_type: conflict.entity_type,
            entity_id: conflict.entity_id,
            remote_peer_id: conflict.remote_peer_id,
            local_title,
            remote_title,
            local_payload,
            remote_payload,
            local_folder_name,
            remote_folder_name,
            local_updated_at,
            remote_updated_at: conflict.remote_updated_at,
            remote_deleted_at: conflict.remote_deleted_at,
            detected_at: conflict.detected_at,
        });
    }

    Ok(details)
}

/// Resolves a stored sync conflict atomically using the chosen [`ConflictResolution`] strategy.
pub fn resolve_conflict(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    conflict_id: &str,
    resolution: ConflictResolution,
) -> AppResult<()> {
    with_savepoint(conn, "zv_resolve_conflict", |tx| {
        let conflict = db::get_sync_conflict(tx, conflict_id)?.ok_or(AppError::ConflictNotFound)?;

        match resolution {
            ConflictResolution::KeepLocal => {
                if db::get_raw_record(tx, conflict.entity_type, &conflict.entity_id)?.is_some() {
                    bump_entity_rev_for_local_win(tx, conflict.entity_type, &conflict.entity_id)?;
                }
                db::delete_sync_conflict(tx, conflict_id)?;
            }
            ConflictResolution::KeepRemote => {
                let raw = RawEncryptedRecord {
                    entity_type: conflict.entity_type,
                    entity_id: conflict.entity_id,
                    encrypted_payload: conflict.remote_encrypted_payload,
                    nonce: conflict.remote_nonce,
                    created_at: conflict.remote_updated_at,
                    updated_at: conflict.remote_updated_at,
                    deleted_at: conflict.remote_deleted_at,
                    rev: conflict.remote_rev,
                    last_modified_by: conflict.remote_last_modified_by,
                    base_rev: 0,
                };
                apply_and_sync_base_rev(tx, &raw)?;
                db::delete_sync_conflict(tx, conflict_id)?;
            }
            ConflictResolution::KeepBoth => {
                match conflict.entity_type {
                    SyncEntityType::Item => {
                        let mut remote_payload = decrypt_item_blob(
                            vault_id,
                            vault_key,
                            &conflict.entity_id,
                            &conflict.remote_encrypted_payload,
                            &conflict.remote_nonce,
                        )?;
                        remote_payload.title.push_str(CONFLICT_SUFFIX);
                        db::upsert_item(tx, vault_id, vault_key, None, &remote_payload)?;
                    }
                    SyncEntityType::Folder => {
                        let mut remote_name = decrypt_folder_blob(
                            vault_id,
                            vault_key,
                            &conflict.entity_id,
                            &conflict.remote_encrypted_payload,
                            &conflict.remote_nonce,
                        )?;
                        remote_name.push_str(CONFLICT_SUFFIX);
                        db::upsert_folder(tx, vault_id, vault_key, None, &remote_name)?;
                    }
                }
                if db::get_raw_record(tx, conflict.entity_type, &conflict.entity_id)?.is_some() {
                    bump_entity_rev_for_local_win(tx, conflict.entity_type, &conflict.entity_id)?;
                }
                db::delete_sync_conflict(tx, conflict_id)?;
            }
        }

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ItemKind;
    use crate::services::db::{
        create_vault_db, get_item_detail, list_folders, list_raw_records_since, load_all_items,
        open_connection, trash_item, upsert_folder, upsert_item,
    };
    use std::fs;
    use std::path::PathBuf;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{}-{}", prefix, Uuid::new_v4()));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self { path: dir }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_paired_vaults(
        dir: &TempDir,
    ) -> (Connection, Connection, String, SecretBox<VaultKeyBytes>) {
        let path_a = dir.path.join("a.vaultdb");
        let path_b = dir.path.join("b.vaultdb");

        let (meta_a, key_a) = create_vault_db(&path_a, "SyncPass!2026").expect("create vault A");
        let conn_a = open_connection(&path_a).expect("open A");
        let conn_b = open_connection(&path_b).expect("open B");
        db::ensure_sync_schema(&conn_b).expect("sync schema B");
        db::set_sync_vault_id(&conn_b, &meta_a.vault_id).expect("bind vault id B");

        (conn_a, conn_b, meta_a.vault_id, key_a)
    }

    fn sample_login(title: &str, password: &str) -> VaultItemPayload {
        VaultItemPayload {
            kind: ItemKind::Login,
            title: title.to_string(),
            username: Some("alice@example.org".to_string()),
            password: Some(password.to_string()),
            ..Default::default()
        }
    }

    fn sync_pair(src: &Connection, dst: &Connection, src_peer_id: &str) -> MergeResult {
        let records: Vec<SyncRecord> = list_raw_records_since(src, 0)
            .expect("list records")
            .iter()
            .map(raw_to_sync_record)
            .collect();
        apply_incoming_records(dst, src_peer_id, &records).expect("apply incoming")
    }

    #[test]
    fn base64_and_b64url_round_trip_and_reject_invalid() {
        for len in 0..=40 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 13) as u8).collect();
            let std_enc = b64_encode(&data);
            assert_eq!(b64_decode(&std_enc).expect("std decode"), data);

            let url_enc = b64url_encode(&data);
            assert!(!url_enc.contains('='));
            assert!(!url_enc.contains('+'));
            assert!(!url_enc.contains('/'));
            assert_eq!(b64url_decode(&url_enc).expect("url decode"), data);
        }

        // Known RFC 4648 vectors
        assert_eq!(b64_encode(b""), "");
        assert_eq!(b64_encode(b"f"), "Zg==");
        assert_eq!(b64_encode(b"fo"), "Zm8=");
        assert_eq!(b64_encode(b"foo"), "Zm9v");
        assert_eq!(b64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(b64url_encode(&[0xfb, 0xff, 0xfe]), "-__-");

        // Invalid inputs rejected
        assert!(b64_decode("Zg").is_err()); // missing padding
        assert!(b64_decode("Z===").is_err());
        assert!(b64_decode("Zh==").is_err()); // non-zero trailing bits
        assert!(b64_decode("-__-").is_err()); // url-safe chars in std decoder
        assert!(b64url_decode("Zg==").is_err()); // padding rejected
        assert!(b64url_decode("a").is_err()); // mod 4 == 1
        assert!(b64url_decode("Zh").is_err()); // non-zero trailing bits
        assert!(b64url_decode("+/==").is_err());
    }

    #[test]
    fn offline_edits_on_two_vaults_converge_identically() {
        let dir = TempDir::new("zv-sync-converge");
        let (conn_a, conn_b, vault_id, vault_key) = make_paired_vaults(&dir);

        let item_shared = upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            None,
            &sample_login("Shared", "v1"),
        )
        .expect("insert shared");
        let folder_shared =
            upsert_folder(&conn_a, &vault_id, &vault_key, None, "Work").expect("insert folder");

        // Initial A -> B sync and B -> A echo so A's base_rev marks clean.
        let r1 = sync_pair(&conn_a, &conn_b, "peer-a");
        assert_eq!(r1.applied, 2);
        assert_eq!(r1.conflicts_detected, 0);
        let r_echo = sync_pair(&conn_b, &conn_a, "peer-b");
        assert_eq!(r_echo.applied, 0);
        assert_eq!(r_echo.conflicts_detected, 0);

        // Disjoint offline edits on A and B.
        let item_a = upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            None,
            &sample_login("FromA", "a1"),
        )
        .expect("insert A");
        let item_b = upsert_item(
            &conn_b,
            &vault_id,
            &vault_key,
            None,
            &sample_login("FromB", "b1"),
        )
        .expect("insert B");

        // B updates the shared folder offline (A did not touch it).
        upsert_folder(
            &conn_b,
            &vault_id,
            &vault_key,
            Some(&folder_shared.id),
            "Work Updated",
        )
        .expect("update folder B");

        // Exchange deltas both ways.
        let merge_into_a = sync_pair(&conn_b, &conn_a, "peer-b");
        assert_eq!(merge_into_a.conflicts_detected, 0);
        let merge_into_b = sync_pair(&conn_a, &conn_b, "peer-a");
        assert_eq!(merge_into_b.conflicts_detected, 0);

        let mut items_a = load_all_items(&conn_a, &vault_id, &vault_key).expect("items A");
        let mut items_b = load_all_items(&conn_b, &vault_id, &vault_key).expect("items B");
        items_a.sort_by(|x, y| x.id.cmp(&y.id));
        items_b.sort_by(|x, y| x.id.cmp(&y.id));

        assert_eq!(items_a.len(), 3);
        assert_eq!(items_a, items_b);
        assert!(items_a.iter().any(|i| i.id == item_shared.id));
        assert!(items_a.iter().any(|i| i.id == item_a.id));
        assert!(items_a.iter().any(|i| i.id == item_b.id));

        let folders_a = list_folders(&conn_a, &vault_id, &vault_key).expect("folders A");
        let folders_b = list_folders(&conn_b, &vault_id, &vault_key).expect("folders B");
        assert_eq!(folders_a, folders_b);
        assert_eq!(folders_a[0].name, "Work Updated");
    }

    #[test]
    fn deletion_propagates_when_peer_untouched() {
        let dir = TempDir::new("zv-sync-delete");
        let (conn_a, conn_b, vault_id, vault_key) = make_paired_vaults(&dir);

        let item = upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            None,
            &sample_login("Doomed", "pw"),
        )
        .expect("insert");
        sync_pair(&conn_a, &conn_b, "peer-a");
        sync_pair(&conn_b, &conn_a, "peer-b");

        // A deletes the item while B leaves it untouched.
        trash_item(&conn_a, &item.id).expect("trash on A");
        let res = sync_pair(&conn_a, &conn_b, "peer-a");
        assert_eq!(res.applied, 1);
        assert_eq!(res.conflicts_detected, 0);

        let on_b = get_item_detail(&conn_b, &vault_id, &vault_key, &item.id).expect("get on B");
        assert!(on_b.deleted_at.is_some());
    }

    #[test]
    fn simultaneous_offline_edits_conflict_and_resolve_all_strategies() {
        let dir = TempDir::new("zv-sync-conflict");
        let (conn_a, conn_b, vault_id, vault_key) = make_paired_vaults(&dir);

        let item_keep_local = upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            None,
            &sample_login("Item1", "base"),
        )
        .expect("item 1");
        let item_keep_remote = upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            None,
            &sample_login("Item2", "base"),
        )
        .expect("item 2");
        let item_keep_both = upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            None,
            &sample_login("Item3", "base"),
        )
        .expect("item 3");
        let folder_keep_both =
            upsert_folder(&conn_a, &vault_id, &vault_key, None, "Notes").expect("folder");

        sync_pair(&conn_a, &conn_b, "peer-a");
        sync_pair(&conn_b, &conn_a, "peer-b");

        // Both vaults modify all 4 entities offline.
        upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            Some(&item_keep_local.id),
            &sample_login("Item1 Local", "local1"),
        )
        .expect("A edit 1");
        upsert_item(
            &conn_b,
            &vault_id,
            &vault_key,
            Some(&item_keep_local.id),
            &sample_login("Item1 Remote", "remote1"),
        )
        .expect("B edit 1");

        upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            Some(&item_keep_remote.id),
            &sample_login("Item2 Local", "local2"),
        )
        .expect("A edit 2");
        upsert_item(
            &conn_b,
            &vault_id,
            &vault_key,
            Some(&item_keep_remote.id),
            &sample_login("Item2 Remote", "remote2"),
        )
        .expect("B edit 2");

        upsert_item(
            &conn_a,
            &vault_id,
            &vault_key,
            Some(&item_keep_both.id),
            &sample_login("Item3 Local", "local3"),
        )
        .expect("A edit 3");
        upsert_item(
            &conn_b,
            &vault_id,
            &vault_key,
            Some(&item_keep_both.id),
            &sample_login("Item3 Remote", "remote3"),
        )
        .expect("B edit 3");

        upsert_folder(
            &conn_a,
            &vault_id,
            &vault_key,
            Some(&folder_keep_both.id),
            "Notes A",
        )
        .expect("A edit folder");
        upsert_folder(
            &conn_b,
            &vault_id,
            &vault_key,
            Some(&folder_keep_both.id),
            "Notes B",
        )
        .expect("B edit folder");

        // Pull B -> A records 4 conflicts with zero data loss.
        let merge = sync_pair(&conn_b, &conn_a, "peer-b");
        assert_eq!(merge.applied, 0);
        assert_eq!(merge.conflicts_detected, 4);

        // Re-pulling the exact same remote delta must NOT duplicate conflicts.
        let dup_merge = sync_pair(&conn_b, &conn_a, "peer-b");
        assert_eq!(dup_merge.conflicts_detected, 0);

        let conflicts =
            list_decrypted_conflicts(&conn_a, &vault_id, &vault_key).expect("list conflicts");
        assert_eq!(conflicts.len(), 4);

        let c1 = conflicts
            .iter()
            .find(|c| c.entity_id == item_keep_local.id)
            .expect("conflict 1");
        assert_eq!(c1.local_title.as_deref(), Some("Item1 Local"));
        assert_eq!(c1.remote_title.as_deref(), Some("Item1 Remote"));
        let c2 = conflicts
            .iter()
            .find(|c| c.entity_id == item_keep_remote.id)
            .expect("conflict 2");
        let c3 = conflicts
            .iter()
            .find(|c| c.entity_id == item_keep_both.id)
            .expect("conflict 3");
        let c4 = conflicts
            .iter()
            .find(|c| c.entity_id == folder_keep_both.id)
            .expect("conflict 4");
        assert_eq!(c4.local_folder_name.as_deref(), Some("Notes A"));
        assert_eq!(c4.remote_folder_name.as_deref(), Some("Notes B"));

        // 1. KeepLocal preserves local content and bumps local rev.
        let before_rev = db::get_or_init_sync_state(&conn_a)
            .expect("state")
            .local_rev;
        resolve_conflict(
            &conn_a,
            &vault_id,
            &vault_key,
            &c1.id,
            ConflictResolution::KeepLocal,
        )
        .expect("resolve keep local");
        let after_c1 =
            get_item_detail(&conn_a, &vault_id, &vault_key, &item_keep_local.id).expect("item 1");
        assert_eq!(after_c1.payload.title, "Item1 Local");
        assert!(
            db::get_raw_record(&conn_a, SyncEntityType::Item, &item_keep_local.id)
                .expect("raw 1")
                .expect("some")
                .rev
                > before_rev
        );

        // 2. KeepRemote overwrites local row with remote encrypted blob.
        resolve_conflict(
            &conn_a,
            &vault_id,
            &vault_key,
            &c2.id,
            ConflictResolution::KeepRemote,
        )
        .expect("resolve keep remote");
        let after_c2 =
            get_item_detail(&conn_a, &vault_id, &vault_key, &item_keep_remote.id).expect("item 2");
        assert_eq!(after_c2.payload.title, "Item2 Remote");
        assert_eq!(after_c2.payload.password.as_deref(), Some("remote2"));

        // 3. KeepBoth keeps local item AND creates a duplicate item with " (Conflicto)" suffix.
        resolve_conflict(
            &conn_a,
            &vault_id,
            &vault_key,
            &c3.id,
            ConflictResolution::KeepBoth,
        )
        .expect("resolve keep both item");
        let all_items = load_all_items(&conn_a, &vault_id, &vault_key).expect("all items");
        assert_eq!(all_items.len(), 4);
        assert!(all_items
            .iter()
            .any(|i| i.id == item_keep_both.id && i.payload.title == "Item3 Local"));
        assert!(all_items
            .iter()
            .any(|i| i.id != item_keep_both.id && i.payload.title == "Item3 Remote (Conflicto)"));

        // 4. KeepBoth on folder preserves both folders.
        resolve_conflict(
            &conn_a,
            &vault_id,
            &vault_key,
            &c4.id,
            ConflictResolution::KeepBoth,
        )
        .expect("resolve keep both folder");
        let folders = list_folders(&conn_a, &vault_id, &vault_key).expect("folders");
        assert_eq!(folders.len(), 2);
        assert!(folders.iter().any(|f| f.name == "Notes A"));
        assert!(folders.iter().any(|f| f.name == "Notes B (Conflicto)"));

        assert!(list_decrypted_conflicts(&conn_a, &vault_id, &vault_key)
            .expect("remaining")
            .is_empty());
    }

    #[test]
    fn list_decrypted_conflicts_redacts_passkey_private_keys() {
        use crate::models::{PasskeyAlgorithm, PasskeyCredential};

        let dir = TempDir::new("zv-sync-pk-redact");
        let (conn_a, conn_b, vault_id, vault_key) = make_paired_vaults(&dir);

        let make_pk = |id: &str, priv_key: &str| PasskeyCredential {
            id: id.to_string(),
            credential_id_b64url: format!("cred-{id}"),
            rp_id: "example.com".to_string(),
            rp_name: "Example".to_string(),
            user_id_b64url: "dXNlcg".to_string(),
            user_name: "alice".to_string(),
            user_display_name: "Alice".to_string(),
            algorithm: PasskeyAlgorithm::Es256,
            private_key_pkcs8_b64url: priv_key.to_string(),
            public_key_spki_b64url: "cHVi".to_string(),
            sign_count: 1,
            created_at: 1,
            last_used_at: None,
        };

        let mut base = sample_login("Passkey Login", "pw1");
        base.passkeys = Some(vec![make_pk("pk-1", "SECRET_LOCAL_KEY")]);
        let item = upsert_item(&conn_a, &vault_id, &vault_key, None, &base).expect("insert A");
        sync_pair(&conn_a, &conn_b, "peer-a");
        sync_pair(&conn_b, &conn_a, "peer-b");

        let mut local_edit = base.clone();
        local_edit.password = Some("pw-local".to_string());
        local_edit.passkeys = Some(vec![make_pk("pk-1", "SECRET_LOCAL_EDITED")]);
        upsert_item(&conn_a, &vault_id, &vault_key, Some(&item.id), &local_edit)
            .expect("edit local");

        let mut remote_edit = base;
        remote_edit.password = Some("pw-remote".to_string());
        remote_edit.passkeys = Some(vec![make_pk("pk-1", "SECRET_REMOTE_EDITED")]);
        upsert_item(&conn_b, &vault_id, &vault_key, Some(&item.id), &remote_edit)
            .expect("edit remote");

        let merged = sync_pair(&conn_b, &conn_a, "peer-b");
        assert_eq!(merged.conflicts_detected, 1);

        let conflicts =
            list_decrypted_conflicts(&conn_a, &vault_id, &vault_key).expect("list conflicts");
        assert_eq!(conflicts.len(), 1);
        let c = &conflicts[0];
        assert_eq!(
            c.local_payload.as_ref().unwrap().passkeys.as_ref().unwrap()[0]
                .private_key_pkcs8_b64url,
            ""
        );
        assert_eq!(
            c.remote_payload
                .as_ref()
                .unwrap()
                .passkeys
                .as_ref()
                .unwrap()[0]
                .private_key_pkcs8_b64url,
            ""
        );

        // KeepBoth still restores the real unredacted remote private key from SQLite.
        resolve_conflict(
            &conn_a,
            &vault_id,
            &vault_key,
            &c.id,
            ConflictResolution::KeepBoth,
        )
        .expect("keep both");
        let items = load_all_items(&conn_a, &vault_id, &vault_key).expect("load items");
        let remote_copy = items
            .iter()
            .find(|i| i.id != item.id)
            .expect("remote copy created");
        assert_eq!(
            remote_copy.payload.passkeys.as_ref().unwrap()[0].private_key_pkcs8_b64url,
            "SECRET_REMOTE_EDITED"
        );
    }

    #[test]
    fn sync_record_to_raw_validates_nonce_length() {
        let bad = SyncRecord {
            entity_type: SyncEntityType::Item,
            entity_id: "item-1".to_string(),
            encrypted_payload_b64: b64_encode(b"payload"),
            nonce_b64: b64_encode(b"short"),
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
            rev: 1,
            last_modified_by: "dev-1".to_string(),
        };
        assert!(matches!(
            sync_record_to_raw(&bad),
            Err(AppError::InvalidInput { .. })
        ));
    }
}
