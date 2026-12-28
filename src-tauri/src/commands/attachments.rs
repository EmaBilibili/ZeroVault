use std::path::Path;
use std::time::Duration;

use tauri::{AppHandle, Manager, State};
use tauri_plugin_opener::OpenerExt;

use crate::config::TEMP_PREVIEW_CLEANUP_SECS;
use crate::error::{AppError, AppResult};
use crate::models::AttachmentMeta;
use crate::services::{attachments, db};
use crate::state::{self, AppState, VaultSession};

#[tauri::command]
pub fn attach_file(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    source_path: String,
) -> AppResult<AttachmentMeta> {
    let trimmed_item_id = item_id.trim();
    let trimmed_source = source_path.trim();
    if trimmed_item_id.is_empty() || trimmed_source.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Item ID and source path cannot be empty".to_string(),
        });
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let max_mb = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .attachment_max_mb;

    let conn = db::open_connection(&vault_path)?;
    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, trimmed_item_id)?;
    if detail.deleted_at.is_some() {
        return Err(AppError::ItemNotFound);
    }

    let meta = attachments::attach_file_to_vault(
        &conn,
        &vault_id,
        &vault_key,
        Path::new(trimmed_source),
        max_mb,
    )?;

    let mut updated = detail.payload;
    let mut list = updated.attachments.unwrap_or_default();
    list.push(meta.clone());
    updated.attachments = Some(list);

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
    Ok(meta)
}

#[tauri::command]
pub fn export_attachment(
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
    dest_path: String,
) -> AppResult<()> {
    let trimmed_item_id = item_id.trim();
    let trimmed_att_id = attachment_id.trim();
    let trimmed_dest = dest_path.trim();
    if trimmed_item_id.is_empty() || trimmed_att_id.is_empty() || trimmed_dest.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Item ID, attachment ID, and destination path cannot be empty".to_string(),
        });
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, trimmed_item_id)?;
    let meta = detail
        .payload
        .attachments
        .as_deref()
        .and_then(|list| list.iter().find(|a| a.id == trimmed_att_id))
        .ok_or(AppError::AttachmentNotFound)?;

    attachments::export_attachment_to_path(
        &conn,
        &vault_id,
        &vault_key,
        meta,
        Path::new(trimmed_dest),
    )
}

#[tauri::command]
pub fn open_attachment_safely(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> AppResult<()> {
    let trimmed_item_id = item_id.trim();
    let trimmed_att_id = attachment_id.trim();
    if trimmed_item_id.is_empty() || trimmed_att_id.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Item ID and attachment ID cannot be empty".to_string(),
        });
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, trimmed_item_id)?;
    let meta = detail
        .payload
        .attachments
        .as_deref()
        .and_then(|list| list.iter().find(|a| a.id == trimmed_att_id))
        .ok_or(AppError::AttachmentNotFound)?;

    let bytes = attachments::read_attachment_bytes(&conn, &vault_id, &vault_key, meta)?;
    let preview_path = attachments::write_secure_temp_preview(&bytes, &meta.file_name)?;
    drop(bytes);

    if let Err(err) = app
        .opener()
        .open_path(preview_path.to_string_lossy().into_owned(), None::<&str>)
    {
        attachments::shred_temp_file(&preview_path);
        return Err(AppError::InvalidInput {
            message: format!("Could not open attachment preview: {err}"),
        });
    }

    state::register_temp_preview(&state, preview_path.clone());

    let app_for_timer = app.clone();
    let path_for_timer = preview_path;
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_secs(TEMP_PREVIEW_CLEANUP_SECS)).await;
        attachments::shred_temp_file(&path_for_timer);
        let state = app_for_timer.state::<AppState>();
        let mut guard = state
            .open_temp_previews
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.retain(|p| p != &path_for_timer);
    });

    state::reset_autolock_timer(&app, &state);
    Ok(())
}

#[tauri::command]
pub fn delete_attachment(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> AppResult<()> {
    let trimmed_item_id = item_id.trim();
    let trimmed_att_id = attachment_id.trim();
    if trimmed_item_id.is_empty() || trimmed_att_id.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Item ID and attachment ID cannot be empty".to_string(),
        });
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let detail = db::get_item_detail(&conn, &vault_id, &vault_key, trimmed_item_id)?;
    if detail.deleted_at.is_some() {
        return Err(AppError::ItemNotFound);
    }

    let mut updated = detail.payload;
    let mut list = updated.attachments.unwrap_or_default();
    let before_len = list.len();
    list.retain(|a| a.id != trimmed_att_id);
    if list.len() == before_len {
        return Err(AppError::AttachmentNotFound);
    }
    updated.attachments = if list.is_empty() { None } else { Some(list) };

    let saved = db::upsert_item(
        &conn,
        &vault_id,
        &vault_key,
        Some(trimmed_item_id),
        &updated,
    )?;
    let all_items = db::load_all_items(&conn, &vault_id, &vault_key)?;
    attachments::cleanup_orphan_chunks(&conn, &all_items)?;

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
    Ok(())
}
