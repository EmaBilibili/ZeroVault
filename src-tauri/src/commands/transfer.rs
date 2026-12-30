use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use chrono::Utc;
use secrecy::ExposeSecret;
use tauri::{AppHandle, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{MIN_PASSWORD_LENGTH, VAULT_FILE_EXTENSION};
use crate::error::{AppError, AppResult};
use crate::models::{
    ExportFormat, ImportFormat, ImportPreview, ImportResult, VaultItemPayload, VaultItemSummary,
    VaultStatus,
};
use crate::services::{backup, crypto, db, importer, settings as settings_service, sync_engine};
use crate::state::{self, AppState, UnlockedVault, VaultSession};

const MAX_BACKUP_BASE64_BYTES: usize = 64 * 1024 * 1024; // 64 MiB

fn resolve_target_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let Some(name) = path.file_name() {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}

/// Rejects any export destination that resolves to the active `.vaultdb` or its SQLite sidecars.
pub(crate) fn reject_active_vault_destination(
    dest_path: &Path,
    active_vault_path: &Path,
) -> AppResult<()> {
    let dest_resolved = resolve_target_path(dest_path);
    let active_resolved = resolve_target_path(active_vault_path);

    let mut forbidden = vec![active_resolved.clone()];
    if let Some(name) = active_resolved.file_name().and_then(|n| n.to_str()) {
        let parent = active_resolved.parent().unwrap_or_else(|| Path::new("."));
        forbidden.push(parent.join(format!("{name}-wal")));
        forbidden.push(parent.join(format!("{name}-shm")));
    }

    if forbidden.contains(&dest_resolved) {
        return Err(AppError::InvalidInput {
            message: "Cannot export over the active vault database".to_string(),
        });
    }
    Ok(())
}

fn snapshot_summaries(state: &AppState) -> AppResult<Vec<VaultItemSummary>> {
    let guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
    let VaultSession::Unlocked(vault) = &*guard else {
        return Err(AppError::VaultLocked);
    };
    Ok(vault.item_index.values().cloned().collect())
}

#[tauri::command]
pub fn preview_import(
    state: State<'_, AppState>,
    format: ImportFormat,
    path: String,
) -> AppResult<ImportPreview> {
    let existing = snapshot_summaries(&state)?;
    importer::build_preview(format, Path::new(&path), &existing)
}

#[tauri::command]
pub fn execute_import(
    app: AppHandle,
    state: State<'_, AppState>,
    format: ImportFormat,
    path: String,
    skip_duplicates: bool,
) -> AppResult<ImportResult> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let existing = snapshot_summaries(&state)?;
    let candidates = importer::parse_import_file(format, Path::new(&path))?;

    let (to_insert, skipped_count): (Vec<VaultItemPayload>, usize) = if skip_duplicates {
        let dupes = importer::detect_duplicates(&candidates, &existing);
        let mut kept = Vec::with_capacity(candidates.len());
        let mut skipped = 0usize;
        for (item, is_dup) in candidates.into_iter().zip(dupes) {
            if is_dup {
                skipped += 1;
            } else {
                kept.push(item);
            }
        }
        (kept, skipped)
    } else {
        (candidates, 0)
    };

    let conn = db::open_connection(&vault_path)?;
    let imported_count = db::batch_insert_items(&conn, &vault_id, &vault_key, &to_insert)?;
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
    Ok(ImportResult {
        imported_count,
        skipped_count,
    })
}

#[tauri::command]
pub fn export_encrypted_backup(
    app: AppHandle,
    state: State<'_, AppState>,
    dest_path: String,
    backup_password: String,
) -> AppResult<()> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    reject_active_vault_destination(Path::new(&dest_path), &vault_path)?;
    let conn = db::open_connection(&vault_path)?;
    let folders = db::list_folders(&conn, &vault_id, &vault_key)?;
    let items = db::load_all_items(&conn, &vault_id, &vault_key)?;
    drop(conn);

    backup::export_encrypted_backup(Path::new(&dest_path), &backup_password, &folders, &items)?;
    state::reset_autolock_timer(&app, &state);
    Ok(())
}

#[tauri::command]
pub fn restore_encrypted_backup(
    src_path: String,
    backup_password: String,
    dest_path: String,
) -> AppResult<()> {
    backup::restore_encrypted_backup(
        Path::new(&src_path),
        &backup_password,
        Path::new(&dest_path),
    )
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn choose_non_colliding_vault_path(dir: &Path) -> PathBuf {
    let default_path = dir.join(format!("vault.{VAULT_FILE_EXTENSION}"));
    if !default_path.exists() {
        return default_path;
    }
    loop {
        let short = &Uuid::new_v4().simple().to_string()[..8];
        let candidate = dir.join(format!("vault-{short}.{VAULT_FILE_EXTENSION}"));
        if !candidate.exists() {
            return candidate;
        }
    }
}

fn decode_backup_base64(raw: &str) -> AppResult<Vec<u8>> {
    let trimmed = raw.trim();
    let payload = if let Some(rest) = trimmed.strip_prefix("data:") {
        let (header, body) = rest.split_once(',').ok_or_else(|| AppError::InvalidInput {
            message: "Invalid backup base64 data URI".to_string(),
        })?;
        if !header.to_ascii_lowercase().contains(";base64") {
            return Err(AppError::InvalidInput {
                message: "Backup data URI must be base64 encoded".to_string(),
            });
        }
        body
    } else {
        trimmed
    };

    let max_b64_len = MAX_BACKUP_BASE64_BYTES
        .div_ceil(3)
        .saturating_mul(4)
        .saturating_add(4);
    let mut cleaned = String::with_capacity(payload.len().min(max_b64_len));
    for byte in payload.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if cleaned.len() >= max_b64_len {
            return Err(AppError::BackupError {
                message: "Backup file exceeds maximum allowed size of 64 MiB".to_string(),
            });
        }
        cleaned.push(byte as char);
    }

    if cleaned.is_empty() {
        return Err(AppError::BackupError {
            message: "Backup file content is empty".to_string(),
        });
    }

    match cleaned.len() % 4 {
        0 => {}
        2 => cleaned.push_str("=="),
        3 => cleaned.push('='),
        _ => {
            return Err(AppError::BackupError {
                message: "Invalid backup base64 encoding".to_string(),
            })
        }
    }

    let decoded = sync_engine::b64_decode(&cleaned).map_err(|_| AppError::BackupError {
        message: "Invalid backup base64 encoding".to_string(),
    })?;
    if decoded.len() > MAX_BACKUP_BASE64_BYTES {
        return Err(AppError::BackupError {
            message: "Backup file exceeds maximum allowed size of 64 MiB".to_string(),
        });
    }
    Ok(decoded)
}

fn write_restricted_temp_backup(dir: &Path, bytes: &[u8]) -> AppResult<TempFileGuard> {
    fs::create_dir_all(dir).map_err(|_| AppError::IoError)?;
    let tmp_path = dir.join(format!(".restore-{}.zvbak.tmp", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|_| AppError::IoError)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = file.metadata() {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = file.set_permissions(perms);
        }
    }

    if file.write_all(bytes).is_err() || file.sync_all().is_err() {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::IoError);
    }
    Ok(TempFileGuard(tmp_path))
}

fn record_restored_vault_in_settings(
    app: &AppHandle,
    state: &AppState,
    vault_path: &str,
    mark_opened: bool,
) -> AppResult<()> {
    {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings.recent_vault_path = Some(vault_path.to_string());
        if settings.vault_profiles.is_empty() {
            let _ = settings_service::upsert_profile(
                &mut settings,
                None,
                settings_service::DEFAULT_PROFILE_NAME,
                vault_path,
                settings_service::DEFAULT_PROFILE_COLOR,
            );
        }
        if mark_opened {
            settings_service::touch_profile_opened(
                &mut settings,
                vault_path,
                Utc::now().timestamp(),
            );
        }
    }
    settings_service::persist_state_settings(app, state)
}

#[tauri::command]
pub fn restore_backup_and_open(
    app: AppHandle,
    state: State<'_, AppState>,
    src_path: Option<String>,
    backup_base64: Option<String>,
    backup_password: String,
    master_password: Option<String>,
) -> AppResult<VaultStatus> {
    let backup_pw = Zeroizing::new(backup_password);
    let custom_master_pw = master_password.and_then(|pw| {
        if pw.is_empty() {
            None
        } else {
            Some(Zeroizing::new(pw))
        }
    });

    if let Some(ref mp) = custom_master_pw {
        if mp.chars().count() < MIN_PASSWORD_LENGTH {
            return Err(AppError::InvalidInput {
                message: format!(
                    "Master password must be at least {MIN_PASSWORD_LENGTH} characters"
                ),
            });
        }
    }

    let data_dir = app.path().app_data_dir().map_err(|_| AppError::IoError)?;
    fs::create_dir_all(&data_dir).map_err(|_| AppError::IoError)?;

    let _temp_guard: Option<TempFileGuard>;
    let effective_src_path: PathBuf;

    if let Some(b64) = backup_base64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let bytes = decode_backup_base64(b64)?;
        let guard = write_restricted_temp_backup(&data_dir, &bytes)?;
        effective_src_path = guard.0.clone();
        _temp_guard = Some(guard);
    } else if let Some(path_str) = src_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        effective_src_path = PathBuf::from(path_str);
        _temp_guard = None;
    } else {
        return Err(AppError::InvalidInput {
            message: "A backup file path or base64 content is required".to_string(),
        });
    }

    let dest_path = choose_non_colliding_vault_path(&data_dir);
    backup::restore_encrypted_backup(&effective_src_path, backup_pw.as_str(), &dest_path)?;

    let vault_path_str = dest_path.to_string_lossy().into_owned();

    // `backup::restore_encrypted_backup` encrypts the restored vault with `backup_password`.
    // Unlock with `backup_password` first; if an explicit different `master_password` was provided,
    // rekey the restored vault to that master password immediately. As a defensive fallback, if
    // unlocking with `backup_password` returns `InvalidMasterPassword`, try `master_password` and
    // otherwise leave the vault selected and locked for `UnlockView`.
    let unlock_outcome = match db::unlock_vault_db(&dest_path, backup_pw.as_str()) {
        Ok((meta, vault_key)) => {
            if let Some(ref mp) = custom_master_pw {
                if mp.as_str() != backup_pw.as_str() {
                    db::rekey_vault_db(&dest_path, backup_pw.as_str(), mp.as_str(), &vault_key)?;
                }
            }
            Some((meta, vault_key))
        }
        Err(AppError::InvalidMasterPassword) => {
            if let Some(ref mp) = custom_master_pw {
                match db::unlock_vault_db(&dest_path, mp.as_str()) {
                    Ok(pair) => Some(pair),
                    Err(AppError::InvalidMasterPassword) => None,
                    Err(err) => return Err(err),
                }
            } else {
                None
            }
        }
        Err(err) => return Err(err),
    };

    let Some((meta, vault_key)) = unlock_outcome else {
        record_restored_vault_in_settings(&app, &state, &vault_path_str, false)?;
        return state::build_vault_status(&state);
    };

    let (item_index, folders) = state::load_ram_indexes(&dest_path, &meta.vault_id, &vault_key)?;

    let old_handle = state
        .sync_server
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .take();
    if let Some(mut handle) = old_handle {
        handle.shutdown();
    }

    state::reset_unlock_backoff(&state);
    {
        let mut session = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        *session = VaultSession::Unlocked(UnlockedVault {
            vault_id: meta.vault_id,
            path: dest_path,
            vault_key,
            item_index,
            folders,
        });
    }

    record_restored_vault_in_settings(&app, &state, &vault_path_str, true)?;
    state::reset_autolock_timer(&app, &state);
    state::emit_vault_unlocked(&app);
    state::build_vault_status(&state)
}

#[tauri::command]
pub fn export_plaintext(
    app: AppHandle,
    state: State<'_, AppState>,
    format: ExportFormat,
    dest_path: String,
    master_password: String,
) -> AppResult<()> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    reject_active_vault_destination(Path::new(&dest_path), &vault_path)?;

    let retry_after_secs = state::remaining_backoff_secs(&state, Utc::now().timestamp());
    if retry_after_secs > 0 {
        return Err(AppError::RateLimited { retry_after_secs });
    }

    // Mandatory master password re-verification before writing any plaintext export.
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
    let active_items: Vec<_> = db::load_all_items(&conn, &vault_id, &vault_key)?
        .into_iter()
        .filter(|item| item.deleted_at.is_none())
        .collect();
    drop(conn);

    importer::export_items_to_plaintext(format, Path::new(&dest_path), &active_items)?;
    state::reset_autolock_timer(&app, &state);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_active_vault_destination_blocks_vault_sidecars_and_symlinks() {
        let dir = std::env::temp_dir().join(format!("zv-export-guard-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let vault_path = dir.join("active.vaultdb");
        fs::write(&vault_path, b"db").expect("write vault");

        assert!(reject_active_vault_destination(&vault_path, &vault_path).is_err());
        assert!(
            reject_active_vault_destination(&dir.join("active.vaultdb-wal"), &vault_path).is_err()
        );
        assert!(
            reject_active_vault_destination(&dir.join("active.vaultdb-shm"), &vault_path).is_err()
        );

        #[cfg(unix)]
        {
            let link = dir.join("alias.zvbackup");
            std::os::unix::fs::symlink(&vault_path, &link).expect("symlink");
            assert!(reject_active_vault_destination(&link, &vault_path).is_err());
        }

        let safe_dest = dir.join("backup.zvbackup");
        assert!(reject_active_vault_destination(&safe_dest, &vault_path).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
