use tauri::{AppHandle, State};

use crate::error::{AppError, AppResult};
use crate::models::Folder;
use crate::services::db;
use crate::state::{self, AppState, VaultSession};

#[tauri::command]
pub fn list_folders(state: State<'_, AppState>) -> AppResult<Vec<Folder>> {
    let guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
    let VaultSession::Unlocked(vault) = &*guard else {
        return Err(AppError::VaultLocked);
    };

    let mut folders: Vec<Folder> = vault.folders.values().cloned().collect();
    folders.sort_by_key(|f| f.name.to_lowercase());
    Ok(folders)
}

#[tauri::command]
pub fn upsert_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Option<String>,
    name: String,
) -> AppResult<Folder> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Folder name cannot be empty".to_string(),
        });
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let folder = db::upsert_folder(&conn, &vault_id, &vault_key, id.as_deref(), trimmed)?;

    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            vault.folders.insert(folder.id.clone(), folder.clone());
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    Ok(folder)
}

#[tauri::command]
pub fn delete_folder(app: AppHandle, state: State<'_, AppState>, id: String) -> AppResult<()> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    db::delete_folder(&conn, &vault_id, &vault_key, &id)?;
    drop(conn);

    // Refresh RAM item index and folders because deleting a folder clears folder_id on items.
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
    Ok(())
}
