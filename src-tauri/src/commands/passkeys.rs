use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use chrono::Utc;
use secrecy::ExposeSecret;
use tauri::{AppHandle, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::commands::transfer::reject_active_vault_destination;

const MAX_CXF_IMPORT_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

fn read_cxf_file_limited(path: &Path) -> AppResult<Zeroizing<String>> {
    let file = File::open(path).map_err(|_| AppError::IoError)?;
    let mut raw_bytes = Zeroizing::new(Vec::new());
    file.take(MAX_CXF_IMPORT_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|_| AppError::IoError)?;
    if raw_bytes.len() as u64 > MAX_CXF_IMPORT_BYTES {
        return Err(AppError::ImportError {
            message: "CXF passkey file exceeds maximum allowed size of 64 MiB".to_string(),
        });
    }
    let raw =
        String::from_utf8(std::mem::take(&mut *raw_bytes)).map_err(|_| AppError::ImportError {
            message: "CXF passkey file is not valid UTF-8".to_string(),
        })?;
    Ok(Zeroizing::new(raw))
}

use crate::error::{AppError, AppResult};
use crate::models::{
    CxfImportResult, ItemKind, PasskeyAlgorithm, PasskeyCredential, PasskeySummary,
    VaultItemPayload,
};
use crate::services::{attachments, crypto, db, nmh_server, passkeys, sync_engine};
use crate::state::{self, AppState, VaultSession};

fn normalize_rp_id(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

fn origin_for_rp_id(rp_id: &str) -> String {
    let norm = normalize_rp_id(rp_id);
    if norm.contains(':') && !norm.starts_with('[') {
        format!("https://[{norm}]")
    } else {
        format!("https://{norm}")
    }
}

fn write_private_file_atomic(dest_path: &Path, bytes: &[u8]) -> AppResult<()> {
    let parent = match dest_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;

    let tmp_path = parent.join(format!(".zerovault-cxf-{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> AppResult<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).map_err(|_| AppError::IoError)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = file.metadata() {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = file.set_permissions(perms);
            }
        }

        file.write_all(bytes).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        attachments::shred_temp_file(&tmp_path);
        return Err(err);
    }

    if fs::rename(&tmp_path, dest_path).is_err() {
        attachments::shred_temp_file(&tmp_path);
        return Err(AppError::IoError);
    }

    Ok(())
}

#[tauri::command]
pub fn list_passkeys(state: State<'_, AppState>) -> AppResult<Vec<PasskeySummary>> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let items = db::load_all_items(&conn, &vault_id, &vault_key)?;

    let mut summaries = Vec::new();
    for item in items {
        if item.deleted_at.is_some() {
            continue;
        }
        let Some(passkeys) = item.payload.passkeys else {
            continue;
        };
        for pk in passkeys {
            summaries.push(PasskeySummary {
                id: pk.id.clone(),
                item_id: item.id.clone(),
                item_title: item.payload.title.clone(),
                credential_id_b64url: pk.credential_id_b64url.clone(),
                rp_id: pk.rp_id.clone(),
                user_name: pk.user_name.clone(),
                algorithm: pk.algorithm,
                sign_count: pk.sign_count,
                created_at: pk.created_at,
                last_used_at: pk.last_used_at,
            });
        }
    }

    summaries.sort_by(|a, b| {
        a.rp_id
            .cmp(&b.rp_id)
            .then_with(|| a.user_name.cmp(&b.user_name))
            .then_with(|| b.created_at.cmp(&a.created_at))
    });
    Ok(summaries)
}

#[tauri::command]
pub fn create_passkey(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    rp_id: String,
    rp_name: String,
    user_name: String,
    algorithm: Option<PasskeyAlgorithm>,
) -> AppResult<PasskeyCredential> {
    let trimmed_item_id = item_id.trim();
    if trimmed_item_id.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Item ID cannot be empty".to_string(),
        });
    }
    let trimmed_rp_id = rp_id.trim();
    if trimmed_rp_id.is_empty() {
        return Err(AppError::PasskeyError {
            message: "RP ID cannot be empty".to_string(),
        });
    }
    let effective_rp_name = if rp_name.trim().is_empty() {
        trimmed_rp_id
    } else {
        rp_name.trim()
    };
    let trimmed_user_name = user_name.trim();
    let origin = origin_for_rp_id(trimmed_rp_id);

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, trimmed_item_id)?;
    if detail.deleted_at.is_some() {
        return Err(AppError::ItemNotFound);
    }
    if detail.payload.kind != ItemKind::Login {
        return Err(AppError::PasskeyError {
            message: "Passkeys can only be attached to login items".to_string(),
        });
    }

    let user_id_bytes = crypto::generate_random_bytes::<16>();
    let challenge_b64url = sync_engine::b64url_encode(&crypto::generate_random_bytes::<32>());
    let (credential, _create_result) = passkeys::create_passkey(
        trimmed_rp_id,
        effective_rp_name,
        &origin,
        &user_id_bytes,
        trimmed_user_name,
        trimmed_user_name,
        &challenge_b64url,
        algorithm.unwrap_or_default(),
    )?;

    let mut updated = detail.payload;
    let mut list = updated.passkeys.take().unwrap_or_default();
    list.push(credential.clone());
    updated.passkeys = Some(list);

    let saved = db::upsert_item(
        &conn,
        &vault_id,
        &vault_key,
        Some(trimmed_item_id),
        &updated,
    )?;
    let summary = db::summarize_item(
        &saved.id,
        &saved.payload,
        saved.updated_at,
        saved.deleted_at,
    );
    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            vault.item_index.insert(saved.id.clone(), summary);
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    state::emit_passkey_updated(&app);
    let mut ipc_credential = credential;
    ipc_credential.redact_private_key();
    Ok(ipc_credential)
}

#[tauri::command]
pub fn delete_passkey(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    passkey_id: String,
) -> AppResult<()> {
    let trimmed_item_id = item_id.trim();
    let trimmed_passkey_id = passkey_id.trim();
    if trimmed_item_id.is_empty() || trimmed_passkey_id.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Item ID and passkey ID cannot be empty".to_string(),
        });
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, trimmed_item_id)?;
    if detail.deleted_at.is_some() {
        return Err(AppError::ItemNotFound);
    }

    let mut updated = detail.payload;
    let mut list = updated.passkeys.take().unwrap_or_default();
    let before_len = list.len();
    list.retain(|pk| pk.id != trimmed_passkey_id);
    if list.len() == before_len {
        return Err(AppError::PasskeyError {
            message: "Passkey credential was not found".to_string(),
        });
    }
    updated.passkeys = if list.is_empty() { None } else { Some(list) };

    let saved = db::upsert_item(
        &conn,
        &vault_id,
        &vault_key,
        Some(trimmed_item_id),
        &updated,
    )?;
    let summary = db::summarize_item(
        &saved.id,
        &saved.payload,
        saved.updated_at,
        saved.deleted_at,
    );
    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            vault.item_index.insert(saved.id.clone(), summary);
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    state::emit_passkey_updated(&app);
    Ok(())
}

#[tauri::command]
pub fn export_passkeys_cxf(
    state: State<'_, AppState>,
    dest_path: String,
    master_password: String,
) -> AppResult<usize> {
    let trimmed_dest = dest_path.trim();
    if trimmed_dest.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Destination path cannot be empty".to_string(),
        });
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    reject_active_vault_destination(Path::new(trimmed_dest), &vault_path)?;

    let retry_after_secs = state::remaining_backoff_secs(&state, Utc::now().timestamp());
    if retry_after_secs > 0 {
        return Err(AppError::RateLimited { retry_after_secs });
    }

    // Mandatory master password re-verification before writing passkey private keys.
    let (_verified_meta, verified_key) = match db::unlock_vault_db(&vault_path, &master_password) {
        Ok(pair) => pair,
        Err(AppError::InvalidMasterPassword) => {
            let wait_secs = state::record_failed_unlock(&state, Utc::now().timestamp());
            if wait_secs > 0 {
                return Err(AppError::RateLimited {
                    retry_after_secs: wait_secs,
                });
            }
            return Err(AppError::InvalidMasterPassword);
        }
        Err(err) => return Err(err),
    };
    if !crypto::constant_time_eq(
        &verified_key.expose_secret().0,
        &vault_key.expose_secret().0,
    ) {
        return Err(AppError::CorruptedVault);
    }
    state::reset_unlock_backoff(&state);

    let conn = db::open_connection(&vault_path)?;
    let items = db::load_all_items(&conn, &vault_id, &vault_key)?;
    drop(conn);

    let count: usize = items
        .iter()
        .filter(|item| item.deleted_at.is_none())
        .filter_map(|item| item.payload.passkeys.as_deref())
        .map(|list| list.len())
        .sum();

    let json = passkeys::export_passkeys_cxf(&items)?;
    write_private_file_atomic(Path::new(trimmed_dest), json.as_bytes())?;
    Ok(count)
}

#[tauri::command]
pub fn import_passkeys_cxf(
    app: AppHandle,
    state: State<'_, AppState>,
    src_path: String,
) -> AppResult<CxfImportResult> {
    let trimmed_src = src_path.trim();
    if trimmed_src.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Source path cannot be empty".to_string(),
        });
    }

    let raw = read_cxf_file_limited(Path::new(trimmed_src))?;
    let entries = passkeys::import_passkeys_cxf(&raw)?;

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let mut active_items: Vec<_> = db::load_all_items(&conn, &vault_id, &vault_key)?
        .into_iter()
        .filter(|item| item.deleted_at.is_none())
        .collect();

    let mut seen_cred_ids: HashSet<String> = HashSet::new();
    for item in &active_items {
        if let Some(pks) = &item.payload.passkeys {
            for pk in pks {
                seen_cred_ids.insert(pk.credential_id_b64url.clone());
            }
        }
    }

    let mut imported_count = 0usize;
    let mut skipped_count = 0usize;

    for (raw_title, cred) in entries {
        if !seen_cred_ids.insert(cred.credential_id_b64url.clone()) {
            skipped_count += 1;
            continue;
        }

        let effective_title = if raw_title.trim().is_empty() {
            cred.rp_id.clone()
        } else {
            raw_title.trim().to_string()
        };
        let title_lower = effective_title.to_lowercase();

        if let Some(existing_idx) = active_items.iter().position(|item| {
            item.payload.kind == ItemKind::Login
                && item.payload.title.trim().to_lowercase() == title_lower
        }) {
            let existing_id = active_items[existing_idx].id.clone();
            let mut updated_payload = active_items[existing_idx].payload.clone();
            let mut list = updated_payload.passkeys.take().unwrap_or_default();
            list.push(cred);
            updated_payload.passkeys = Some(list);
            let saved = db::upsert_item(
                &conn,
                &vault_id,
                &vault_key,
                Some(&existing_id),
                &updated_payload,
            )?;
            active_items[existing_idx] = saved;
        } else {
            let username = if cred.user_name.trim().is_empty() {
                None
            } else {
                Some(cred.user_name.trim().to_string())
            };
            let origin = origin_for_rp_id(&cred.rp_id);
            let payload = VaultItemPayload {
                kind: ItemKind::Login,
                title: effective_title,
                username,
                urls: Some(vec![origin]),
                passkeys: Some(vec![cred]),
                ..Default::default()
            };
            let saved = db::upsert_item(&conn, &vault_id, &vault_key, None, &payload)?;
            active_items.push(saved);
        }

        imported_count += 1;
    }
    drop(conn);

    let (item_index, folders) = state::load_ram_indexes(&vault_path, &vault_id, &vault_key)?;
    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            vault.item_index = item_index;
            vault.folders = folders;
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    state::emit_passkey_updated(&app);
    Ok(CxfImportResult {
        imported_count,
        skipped_count,
    })
}

#[tauri::command]
pub fn approve_passkey_request(
    app: AppHandle,
    state: State<'_, AppState>,
    request_id: String,
    selected_item_id: Option<String>,
) -> AppResult<()> {
    let trimmed_id = request_id.trim();
    if trimmed_id.is_empty() {
        return Err(AppError::PasskeyError {
            message: "Request ID cannot be empty".to_string(),
        });
    }
    nmh_server::approve_passkey_request(&app, &state, trimmed_id, selected_item_id.as_deref())
}

#[tauri::command]
pub fn reject_passkey_request(state: State<'_, AppState>, request_id: String) -> AppResult<()> {
    let trimmed_id = request_id.trim();
    if trimmed_id.is_empty() {
        return Err(AppError::PasskeyError {
            message: "Request ID cannot be empty".to_string(),
        });
    }
    let guard = state
        .nmh_server
        .lock()
        .map_err(|_| AppError::CryptoFailure)?;
    let handle = guard
        .as_ref()
        .ok_or_else(|| AppError::NativeMessagingError {
            message: "Native messaging bridge is not running".to_string(),
        })?;
    nmh_server::reject_passkey_request(handle, trimmed_id)
}
