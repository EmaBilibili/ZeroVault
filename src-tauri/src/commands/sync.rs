use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use chrono::Utc;
use secrecy::{ExposeSecret, SecretBox};
use tauri::{AppHandle, Manager, State};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{DEFAULT_SYNC_PORT, VAULT_FILE_EXTENSION};
use crate::error::{AppError, AppResult};
use crate::models::{
    ConflictResolution, LanFirewallStatus, PairingInfo, SyncConflictDetail, SyncFolderConfig,
    SyncPeerInfo, SyncServerStatus, SyncSummary, VaultStatus,
};
use crate::services::keyring_unlock::{KeyringStore, OsKeyringStore};
use crate::services::{
    db, settings as settings_service, sync_client, sync_engine, sync_folder, sync_server,
};
use crate::state::{self, AppState, UnlockedVault, VaultKeyBytes, VaultSession};

const MAX_QR_IMAGE_BYTES: usize = 20 * 1024 * 1024; // 20 MiB

fn webdav_keyring_account(vault_id: &str) -> String {
    format!("webdav:{vault_id}")
}

fn configured_sync_port(state: &AppState) -> u16 {
    state
        .settings
        .lock()
        .map(|s| s.sync_port)
        .unwrap_or(DEFAULT_SYNC_PORT)
}

fn stopped_server_status(port: u16) -> SyncServerStatus {
    SyncServerStatus {
        running: false,
        bind_address: format!("0.0.0.0:{port}"),
        addresses: sync_server::discover_local_addresses(),
        fingerprint: None,
        port,
    }
}

fn normalize_opt_string(value: Option<String>) -> Option<String> {
    value.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn normalize_sync_folder_config(config: SyncFolderConfig) -> SyncFolderConfig {
    SyncFolderConfig {
        enabled: config.enabled,
        folder_path: normalize_opt_string(config.folder_path),
        webdav_url: normalize_opt_string(config.webdav_url),
        webdav_username: normalize_opt_string(config.webdav_username),
    }
}

fn current_or_recent_vault_id(state: &AppState) -> Option<String> {
    if let Ok(guard) = state.session.lock() {
        if let VaultSession::Unlocked(vault) = &*guard {
            return Some(vault.vault_id.clone());
        }
    }
    let recent_path = state
        .settings
        .lock()
        .ok()
        .and_then(|s| s.recent_vault_path.clone())?;
    state::read_vault_id_fast(Path::new(&recent_path))
}

fn reload_session_and_notify(
    app: &AppHandle,
    state: &AppState,
    vault_id: &str,
    vault_path: &Path,
    vault_key: &SecretBox<VaultKeyBytes>,
    reset_autolock: bool,
    trigger_autosync: bool,
) -> AppResult<()> {
    let (item_index, folders) = state::load_ram_indexes(vault_path, vault_id, vault_key)?;
    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(ref mut vault) = *guard {
            if vault.vault_id == vault_id && vault.path == vault_path {
                vault.item_index = item_index;
                vault.folders = folders;
            }
        }
    }
    if trigger_autosync {
        state::emit_vault_changed(app);
    } else {
        state::emit_vault_changed_without_autosync(app);
    }
    state::emit_sync_updated(app);
    if reset_autolock {
        state::reset_autolock_timer(app, state);
    }
    Ok(())
}

/// Runs a silent best-effort background sync against all outbound paired peers
/// (`can_initiate_sync == true`) and any enabled local sync folder whose path exists.
///
/// Never resets the inactivity auto-lock timer and never re-triggers background auto-sync.
pub(crate) async fn run_background_sync_once(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let Ok((vault_id, vault_path, vault_key)) = state::snapshot_unlocked(&state) else {
        return;
    };

    let mut pulled_total = 0usize;
    let mut pushed_total = 0usize;
    let mut conflicts_total = 0usize;
    let mut any_synced = false;

    if let Ok((summary, synced_count)) =
        sync_client::sync_all_outbound_peers(&vault_path, &vault_id).await
    {
        if synced_count > 0 {
            any_synced = true;
            pulled_total = pulled_total.saturating_add(summary.pulled);
            pushed_total = pushed_total.saturating_add(summary.pushed);
            conflicts_total = conflicts_total.saturating_add(summary.conflicts_detected);
        }
    }

    let enabled_folder = state.settings.lock().ok().and_then(|s| {
        if s.sync_folder.enabled {
            normalize_opt_string(s.sync_folder.folder_path.clone())
        } else {
            None
        }
    });
    if let Some(folder) = enabled_folder {
        if Path::new(&folder).is_dir() {
            let db_path = vault_path.clone();
            let vid = vault_id.clone();
            let folder_key = SecretBox::new(Box::new(VaultKeyBytes(vault_key.expose_secret().0)));
            if let Ok(Ok(summary)) = tauri::async_runtime::spawn_blocking(move || {
                let conn = db::open_connection(&db_path)?;
                sync_folder::sync_with_folder_authenticated(
                    &conn,
                    &vid,
                    &folder_key,
                    Path::new(&folder),
                )
            })
            .await
            {
                any_synced = true;
                pulled_total = pulled_total.saturating_add(summary.pulled);
                pushed_total = pushed_total.saturating_add(summary.pushed);
                conflicts_total = conflicts_total.saturating_add(summary.conflicts_detected);
            }
        }
    }

    if pulled_total > 0 || conflicts_total > 0 {
        let _ = reload_session_and_notify(
            app,
            &state,
            &vault_id,
            &vault_path,
            &vault_key,
            false,
            false,
        );
    } else if pushed_total > 0 || any_synced {
        state::emit_sync_updated(app);
    }
}

/// When the embedded HTTPS sync server is running on this device, detects whether an
/// inbound paired client has paired or pushed new records into SQLite and silently
/// refreshes the unlocked RAM indexes and UI without resetting auto-lock.
pub(crate) fn refresh_if_inbound_sync_updated(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let server_running = state
        .sync_server
        .lock()
        .ok()
        .is_some_and(|guard| guard.as_ref().is_some_and(|h| h.status().running));
    if !server_running {
        return;
    }

    let Ok((vault_id, vault_path, vault_key)) = state::snapshot_unlocked(&state) else {
        return;
    };

    let marker = {
        let Ok(conn) = db::open_connection(&vault_path) else {
            return;
        };
        let Ok(peers) = db::list_sync_peers(&conn) else {
            return;
        };
        let mut inbound_count = 0usize;
        let mut latest_sync = 0i64;
        let mut max_pulled_rev = 0i64;
        for peer in &peers {
            if !sync_client::peer_can_initiate_sync(&peer.auth_token_hash) {
                inbound_count += 1;
                latest_sync = latest_sync.max(peer.last_synced_at.unwrap_or(0));
                max_pulled_rev = max_pulled_rev.max(peer.last_pulled_rev);
            }
        }
        (inbound_count, latest_sync, max_pulled_rev)
    };

    let changed = {
        let mut guard = state
            .last_inbound_sync_marker
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match *guard {
            None => {
                *guard = Some(marker);
                false
            }
            Some(prev) if prev != marker => {
                *guard = Some(marker);
                true
            }
            Some(_) => false,
        }
    };

    if changed {
        let _ = reload_session_and_notify(
            app,
            &state,
            &vault_id,
            &vault_path,
            &vault_key,
            false,
            false,
        );
    }
}

/// On desktop, automatically starts the embedded LAN HTTPS sync server in the background
/// after unlocking a vault when `settings.auto_start_sync_server` is enabled.
///
/// Non-blocking and best-effort: failures (e.g., port already in use by another instance)
/// never fail or delay vault unlock.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub(crate) fn auto_start_sync_server_if_enabled(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let Some((auto_start, sync_port)) = state
        .settings
        .lock()
        .ok()
        .map(|s| (s.auto_start_sync_server, s.sync_port))
    else {
        return;
    };
    if !auto_start || sync_port == 0 {
        return;
    }

    let Ok((vault_id, vault_path, _vault_key)) = state::snapshot_unlocked(&state) else {
        return;
    };

    let already_running = state
        .sync_server
        .lock()
        .ok()
        .is_some_and(|guard| match &*guard {
            Some(existing) => {
                let st = existing.status();
                st.running && st.port == sync_port && existing.db_path() == &vault_path
            }
            None => false,
        });
    if already_running {
        return;
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let Some(state) = app_handle.try_state::<AppState>() else {
            return;
        };

        let still_enabled = state
            .settings
            .lock()
            .ok()
            .is_some_and(|s| s.auto_start_sync_server && s.sync_port == sync_port);
        if !still_enabled {
            return;
        }

        let still_same_vault = state::snapshot_unlocked(&state)
            .is_ok_and(|(cur_id, cur_path, _)| cur_id == vault_id && cur_path == vault_path);
        if !still_same_vault {
            return;
        }

        let old_handle = {
            let Ok(mut guard) = state.sync_server.lock() else {
                return;
            };
            if let Some(ref existing) = *guard {
                let st = existing.status();
                if st.running && st.port == sync_port && existing.db_path() == &vault_path {
                    return;
                }
            }
            guard.take()
        };

        if let Some(mut old) = old_handle {
            old.shutdown();
            tokio::task::yield_now().await;
        }

        let bind_addr = SocketAddr::from(([0, 0, 0, 0], sync_port));
        let Ok(mut handle) =
            sync_server::start_server(vault_path.clone(), Some(vault_id.clone()), bind_addr)
        else {
            return;
        };

        let mut installed = false;
        let mut replaced_handle = None;
        let still_on = state
            .settings
            .lock()
            .ok()
            .is_some_and(|s| s.auto_start_sync_server && s.sync_port == sync_port);
        let same_vault = state::snapshot_unlocked(&state)
            .is_ok_and(|(cur_id, cur_path, _)| cur_id == vault_id && cur_path == vault_path);
        if still_on && same_vault {
            if let Ok(mut guard) = state.sync_server.lock() {
                let already_same = guard.as_ref().is_some_and(|existing| {
                    let st = existing.status();
                    st.running && st.port == sync_port && existing.db_path() == &vault_path
                });
                if !already_same {
                    replaced_handle = guard.replace(handle);
                    installed = true;
                } else {
                    handle.shutdown();
                }
            } else {
                handle.shutdown();
            }
        } else {
            handle.shutdown();
        }

        if let Some(mut old) = replaced_handle {
            old.shutdown();
        }
        if installed {
            state::emit_sync_updated(&app_handle);
        }
    });
}

#[tauri::command]
pub fn get_sync_server_status(state: State<'_, AppState>) -> AppResult<SyncServerStatus> {
    if let Some(ref handle) = *state
        .sync_server
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
    {
        return Ok(handle.status());
    }
    Ok(stopped_server_status(configured_sync_port(&state)))
}

#[tauri::command]
pub async fn start_sync_server(
    app: AppHandle,
    state: State<'_, AppState>,
    port: Option<u16>,
) -> AppResult<SyncServerStatus> {
    let (vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let effective_port = port.unwrap_or_else(|| configured_sync_port(&state));

    let old_handle = {
        let mut guard = state
            .sync_server
            .lock()
            .map_err(|_| AppError::CryptoFailure)?;
        if let Some(ref existing) = *guard {
            let st = existing.status();
            if st.running && st.port == effective_port && existing.db_path() == &vault_path {
                return Ok(st);
            }
        }
        guard.take()
    };

    if let Some(mut old) = old_handle {
        old.shutdown();
        tokio::task::yield_now().await;
    }

    let bind_addr = SocketAddr::from(([0, 0, 0, 0], effective_port));
    let handle = sync_server::start_server(vault_path, Some(vault_id), bind_addr)?;
    let status = handle.status();

    {
        let mut guard = state
            .sync_server
            .lock()
            .map_err(|_| AppError::CryptoFailure)?;
        *guard = Some(handle);
    }

    if let Some(requested_port) = port {
        if requested_port > 0 {
            {
                let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
                settings.sync_port = requested_port;
            }
            settings_service::persist_state_settings(&app, &state)?;
        }
    }

    state::emit_sync_updated(&app);
    state::reset_autolock_timer(&app, &state);
    Ok(status)
}

#[tauri::command]
pub fn stop_sync_server(app: AppHandle, state: State<'_, AppState>) -> AppResult<SyncServerStatus> {
    let old_handle = state
        .sync_server
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .take();
    if let Some(mut handle) = old_handle {
        handle.shutdown();
    }
    state::emit_sync_updated(&app);
    Ok(stopped_server_status(configured_sync_port(&state)))
}

#[tauri::command]
pub fn create_pairing_qr(app: AppHandle, state: State<'_, AppState>) -> AppResult<PairingInfo> {
    let (vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let device_name = {
        let conn = db::open_connection(&vault_path)?;
        db::get_or_init_sync_state(&conn)?.device_name
    };

    let pairing = {
        let guard = state
            .sync_server
            .lock()
            .map_err(|_| AppError::CryptoFailure)?;
        let handle = guard.as_ref().ok_or_else(|| AppError::SyncError {
            message: "Sync server is not running".to_string(),
        })?;
        sync_server::create_pairing_info(handle, &vault_id, &device_name)?
    };

    state::reset_autolock_timer(&app, &state);
    Ok(pairing)
}

#[tauri::command]
pub async fn pair_with_peer(
    app: AppHandle,
    state: State<'_, AppState>,
    pairing_uri_or_json: String,
    name: Option<String>,
) -> AppResult<SyncPeerInfo> {
    let (vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let peer = sync_client::pair_with_server(
        &vault_path,
        &vault_id,
        &pairing_uri_or_json,
        name.as_deref(),
    )
    .await?;
    state::emit_sync_updated(&app);
    state::schedule_background_sync(&app);
    state::reset_autolock_timer(&app, &state);
    Ok(peer)
}

#[tauri::command]
pub fn list_sync_peers(state: State<'_, AppState>) -> AppResult<Vec<SyncPeerInfo>> {
    let (_vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let rows = db::list_sync_peers(&conn)?;
    Ok(rows.iter().map(sync_client::row_to_peer_info).collect())
}

#[tauri::command]
pub fn remove_sync_peer(
    app: AppHandle,
    state: State<'_, AppState>,
    peer_id: String,
) -> AppResult<()> {
    let trimmed = peer_id.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Sync peer ID cannot be empty".to_string(),
        });
    }
    let (_vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    db::remove_sync_peer(&conn, trimmed)?;
    state::emit_sync_updated(&app);
    state::reset_autolock_timer(&app, &state);
    Ok(())
}

#[tauri::command]
pub async fn sync_with_peer(
    app: AppHandle,
    state: State<'_, AppState>,
    peer_id: String,
) -> AppResult<SyncSummary> {
    let trimmed = peer_id.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Sync peer ID cannot be empty".to_string(),
        });
    }
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let summary = sync_client::sync_with_peer(&vault_path, &vault_id, trimmed).await?;
    reload_session_and_notify(
        &app,
        &state,
        &vault_id,
        &vault_path,
        &vault_key,
        true,
        false,
    )?;
    Ok(summary)
}

#[tauri::command]
pub async fn sync_all_peers(app: AppHandle, state: State<'_, AppState>) -> AppResult<SyncSummary> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let (summary, synced_count) =
        sync_client::sync_all_outbound_peers(&vault_path, &vault_id).await?;

    if synced_count > 0 {
        reload_session_and_notify(
            &app,
            &state,
            &vault_id,
            &vault_path,
            &vault_key,
            true,
            false,
        )?;
    } else {
        state::reset_autolock_timer(&app, &state);
    }

    Ok(summary)
}

#[tauri::command]
pub fn list_sync_conflicts(state: State<'_, AppState>) -> AppResult<Vec<SyncConflictDetail>> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    sync_engine::list_decrypted_conflicts(&conn, &vault_id, &vault_key)
}

#[tauri::command]
pub fn resolve_sync_conflict(
    app: AppHandle,
    state: State<'_, AppState>,
    conflict_id: String,
    resolution: ConflictResolution,
) -> AppResult<()> {
    let trimmed = conflict_id.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Conflict ID cannot be empty".to_string(),
        });
    }
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    sync_engine::resolve_conflict(&conn, &vault_id, &vault_key, trimmed, resolution)?;
    drop(conn);
    reload_session_and_notify(&app, &state, &vault_id, &vault_path, &vault_key, true, true)?;
    Ok(())
}

#[tauri::command]
pub fn get_sync_folder_config(state: State<'_, AppState>) -> AppResult<SyncFolderConfig> {
    let config = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .sync_folder
        .clone();
    Ok(config)
}

#[tauri::command]
pub fn update_sync_folder_config(
    app: AppHandle,
    state: State<'_, AppState>,
    config: SyncFolderConfig,
    webdav_password: Option<String>,
) -> AppResult<SyncFolderConfig> {
    let normalized = normalize_sync_folder_config(config);
    {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings.sync_folder = normalized.clone();
    }
    settings_service::persist_state_settings(&app, &state)?;

    if let Some(raw_password) = webdav_password {
        let password = Zeroizing::new(raw_password);
        if let Some(vault_id) = current_or_recent_vault_id(&state) {
            let store = OsKeyringStore;
            let account = webdav_keyring_account(&vault_id);
            if password.is_empty() {
                let _ = store.delete_secret(&account);
            } else {
                let _ = store.set_secret(&account, password.as_str());
            }
        }
    }

    state::emit_sync_updated(&app);
    state::reset_autolock_timer(&app, &state);
    Ok(normalized)
}

#[tauri::command]
pub async fn sync_with_folder(
    app: AppHandle,
    state: State<'_, AppState>,
) -> AppResult<SyncSummary> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let folder_path = {
        let settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        normalize_opt_string(settings.sync_folder.folder_path.clone())
    }
    .ok_or_else(|| AppError::InvalidInput {
        message: "Sync folder path is not configured".to_string(),
    })?;

    let db_path = vault_path.clone();
    let vid = vault_id.clone();
    let folder_key = SecretBox::new(Box::new(VaultKeyBytes(vault_key.expose_secret().0)));
    let summary = tauri::async_runtime::spawn_blocking(move || {
        let conn = db::open_connection(&db_path)?;
        sync_folder::sync_with_folder_authenticated(
            &conn,
            &vid,
            &folder_key,
            Path::new(&folder_path),
        )
    })
    .await
    .map_err(|_| AppError::SyncError {
        message: "Folder sync task failed".to_string(),
    })??;

    reload_session_and_notify(
        &app,
        &state,
        &vault_id,
        &vault_path,
        &vault_key,
        true,
        false,
    )?;
    Ok(summary)
}

#[tauri::command]
pub async fn sync_with_webdav(
    app: AppHandle,
    state: State<'_, AppState>,
    webdav_password: Option<String>,
) -> AppResult<SyncSummary> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let (webdav_url, webdav_username) = {
        let settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        (
            normalize_opt_string(settings.sync_folder.webdav_url.clone()),
            settings
                .sync_folder
                .webdav_username
                .clone()
                .unwrap_or_default(),
        )
    };
    let url = webdav_url.ok_or_else(|| AppError::InvalidInput {
        message: "WebDAV URL is not configured".to_string(),
    })?;

    let password = match webdav_password {
        Some(pw) if !pw.is_empty() => Zeroizing::new(pw),
        _ => {
            let store = OsKeyringStore;
            let account = webdav_keyring_account(&vault_id);
            match store.get_secret(&account) {
                Ok(Some(stored)) => Zeroizing::new(stored),
                _ => Zeroizing::new(String::new()),
            }
        }
    };

    let summary = sync_folder::sync_with_webdav_authenticated(
        &vault_path,
        &vault_id,
        &vault_key,
        &url,
        &webdav_username,
        password.as_str(),
    )
    .await?;

    reload_session_and_notify(
        &app,
        &state,
        &vault_id,
        &vault_path,
        &vault_key,
        true,
        false,
    )?;
    Ok(summary)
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

fn strip_base64_data_uri(raw: &str) -> AppResult<&str> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("data:") {
        let (header, body) = rest.split_once(',').ok_or_else(|| AppError::InvalidInput {
            message: "Invalid base64 data URI".to_string(),
        })?;
        if !header.to_ascii_lowercase().contains(";base64") {
            return Err(AppError::InvalidInput {
                message: "Data URI must be base64 encoded".to_string(),
            });
        }
        Ok(body)
    } else {
        Ok(trimmed)
    }
}

fn decode_bounded_base64(raw: &str, max_bytes: usize, label: &str) -> AppResult<Vec<u8>> {
    let payload = strip_base64_data_uri(raw)?;
    let max_b64_len = max_bytes.div_ceil(3).saturating_mul(4).saturating_add(4);

    let mut cleaned = String::with_capacity(payload.len().min(max_b64_len));
    for byte in payload.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if cleaned.len() >= max_b64_len {
            return Err(AppError::InvalidInput {
                message: format!("{label} exceeds maximum allowed size"),
            });
        }
        cleaned.push(byte as char);
    }

    if cleaned.is_empty() {
        return Err(AppError::InvalidInput {
            message: format!("{label} cannot be empty"),
        });
    }

    match cleaned.len() % 4 {
        0 => {}
        2 => cleaned.push_str("=="),
        3 => cleaned.push('='),
        _ => {
            return Err(AppError::InvalidInput {
                message: "Invalid base64 encoding".to_string(),
            })
        }
    }

    let decoded = sync_engine::b64_decode(&cleaned)?;
    if decoded.len() > max_bytes {
        return Err(AppError::InvalidInput {
            message: format!("{label} exceeds maximum allowed size"),
        });
    }
    Ok(decoded)
}

fn record_vault_opened_with_default_profile(
    app: &AppHandle,
    state: &AppState,
    vault_path: &str,
) -> AppResult<()> {
    {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        let now = Utc::now().timestamp();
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
        settings_service::touch_profile_opened(&mut settings, vault_path, now);
    }
    settings_service::persist_state_settings(app, state)
}

#[tauri::command]
pub async fn clone_vault_from_peer(
    app: AppHandle,
    state: State<'_, AppState>,
    pairing_input: String,
    master_password: String,
    dest_path: Option<String>,
    device_name: Option<String>,
) -> AppResult<VaultStatus> {
    let password = Zeroizing::new(master_password);
    if password.is_empty() {
        return Err(AppError::InvalidMasterPassword);
    }

    let vault_path = match normalize_opt_string(dest_path) {
        Some(custom) => PathBuf::from(custom),
        None => {
            let data_dir = app.path().app_data_dir().map_err(|_| AppError::IoError)?;
            fs::create_dir_all(&data_dir).map_err(|_| AppError::IoError)?;
            choose_non_colliding_vault_path(&data_dir)
        }
    };

    let custom_name = normalize_opt_string(device_name);
    let (meta, vault_key, _peer_info) = sync_client::clone_vault_from_pairing(
        &vault_path,
        &pairing_input,
        password.as_str(),
        custom_name.as_deref(),
    )
    .await?;

    let (item_index, folders) = state::load_ram_indexes(&vault_path, &meta.vault_id, &vault_key)?;

    // Stop any previously running sync server bound to an older vault.
    let old_handle = state
        .sync_server
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .take();
    if let Some(mut handle) = old_handle {
        handle.shutdown();
    }

    let vault_path_str = vault_path.to_string_lossy().into_owned();
    state::reset_unlock_backoff(&state);
    {
        let mut session = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        *session = VaultSession::Unlocked(UnlockedVault {
            vault_id: meta.vault_id,
            path: vault_path,
            vault_key,
            item_index,
            folders,
        });
    }

    record_vault_opened_with_default_profile(&app, &state, &vault_path_str)?;
    state::reset_autolock_timer(&app, &state);
    state::emit_vault_unlocked(&app);
    state::emit_sync_updated(&app);
    state::build_vault_status(&state)
}

#[tauri::command]
pub fn decode_pairing_qr_bytes(image_base64: String) -> AppResult<String> {
    let decoded = decode_bounded_base64(&image_base64, MAX_QR_IMAGE_BYTES, "QR image")?;
    sync_client::decode_pairing_qr_image_bytes(&decoded)
}

fn resolve_firewall_port(state: &AppState, port: Option<u16>) -> u16 {
    if let Some(p) = port.filter(|&p| p > 0) {
        return p;
    }
    if let Ok(guard) = state.sync_server.lock() {
        if let Some(ref handle) = *guard {
            let status = handle.status();
            if status.port > 0 {
                return status.port;
            }
        }
    }
    configured_sync_port(state)
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn detect_active_linux_firewall() -> Option<&'static str> {
    use std::process::Command;

    for service in ["ufw", "firewalld"] {
        if let Ok(output) = Command::new("systemctl")
            .args(["is-active", service])
            .output()
        {
            if String::from_utf8_lossy(&output.stdout).trim() == "active" {
                return Some(service);
            }
        }
    }
    None
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn suggested_linux_firewall_command(firewall: &str, port: u16) -> Option<String> {
    match firewall {
        "ufw" => Some(format!("sudo ufw allow {port}/tcp")),
        "firewalld" => Some(format!(
            "sudo firewall-cmd --add-port={port}/tcp --permanent && sudo firewall-cmd --reload"
        )),
        _ => None,
    }
}

#[tauri::command]
pub fn get_lan_firewall_status(
    state: State<'_, AppState>,
    port: Option<u16>,
) -> AppResult<LanFirewallStatus> {
    let effective_port = resolve_firewall_port(&state, port);

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        let active_firewall = detect_active_linux_firewall();
        let suggested_command =
            active_firewall.and_then(|fw| suggested_linux_firewall_command(fw, effective_port));
        Ok(LanFirewallStatus {
            active_firewall: active_firewall.map(ToOwned::to_owned),
            port: effective_port,
            suggested_command,
        })
    }

    #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
    {
        Ok(LanFirewallStatus {
            active_firewall: None,
            port: effective_port,
            suggested_command: None,
        })
    }
}

#[tauri::command]
pub async fn open_lan_firewall_port(
    state: State<'_, AppState>,
    port: Option<u16>,
) -> AppResult<String> {
    let effective_port = resolve_firewall_port(&state, port);
    if effective_port < 1024 {
        return Err(AppError::InvalidInput {
            message: "Sync port must be between 1024 and 65535".to_string(),
        });
    }

    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    {
        tauri::async_runtime::spawn_blocking(move || {
            use std::io::ErrorKind;
            use std::process::Command;

            let Some(firewall) = detect_active_linux_firewall() else {
                return Ok(format!(
                    "No active Linux firewall (ufw/firewalld) detected; port {effective_port}/tcp is not blocked by ufw or firewalld."
                ));
            };

            let mut cmd = Command::new("pkexec");
            match firewall {
                "ufw" => {
                    cmd.args(["ufw", "allow", &format!("{effective_port}/tcp")]);
                }
                "firewalld" => {
                    cmd.args([
                        "sh",
                        "-c",
                        &format!(
                            "firewall-cmd --add-port={effective_port}/tcp --permanent && firewall-cmd --reload"
                        ),
                    ]);
                }
                _ => {
                    return Err(AppError::InvalidInput {
                        message: "Unsupported firewall backend".to_string(),
                    });
                }
            }

            let output = cmd.output().map_err(|err| {
                if err.kind() == ErrorKind::NotFound {
                    AppError::SyncError {
                        message: "pkexec is not installed. Run the firewall command manually in a terminal.".to_string(),
                    }
                } else {
                    AppError::SyncError {
                        message: format!("Failed to invoke pkexec: {err}"),
                    }
                }
            })?;

            if output.status.success() {
                return Ok(format!(
                    "Port {effective_port}/tcp allowed in {firewall}."
                ));
            }

            if matches!(output.status.code(), Some(126 | 127)) {
                return Err(AppError::SyncError {
                    message: "Administrator authorization was cancelled. Run the firewall command manually in a terminal if needed.".to_string(),
                });
            }

            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if !stderr.is_empty() {
                stderr
            } else if !stdout.is_empty() {
                stdout
            } else {
                format!("exit status {}", output.status)
            };

            Err(AppError::SyncError {
                message: format!("Failed to open port {effective_port}/tcp in {firewall}: {detail}"),
            })
        })
        .await
        .map_err(|_| AppError::SyncError {
            message: "Firewall configuration task failed".to_string(),
        })?
    }

    #[cfg(not(all(target_os = "linux", not(target_os = "android"))))]
    {
        let _ = effective_port;
        Err(AppError::InvalidInput {
            message: "Automatic LAN firewall configuration is only supported on Linux desktop"
                .to_string(),
        })
    }
}
