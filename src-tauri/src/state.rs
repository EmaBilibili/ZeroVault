use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use chrono::Utc;
use secrecy::{ExposeSecret, SecretBox};
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::oneshot;
use zeroize::Zeroize;

use crate::config::{
    BACKOFF_INITIAL_SECS, BACKOFF_MAX_SECS, BACKOFF_THRESHOLD, DEFAULT_QUICK_ACCESS_SHORTCUT,
    VAULT_KEY_LEN,
};
use crate::error::{AppError, AppResult};
use crate::models::{
    AppSettings, Folder, ShortcutStatus, VaultItemSummary, VaultLockReason, VaultLockedEvent,
    VaultStatus,
};
use crate::services::{clipboard, db, keyring_unlock, settings as settings_service};

/// Event emitted to the frontend whenever the vault is locked.
pub const VAULT_LOCKED_EVENT: &str = "vault-locked";
/// Event emitted to all windows whenever the vault is unlocked or created.
pub const VAULT_UNLOCKED_EVENT: &str = "vault-unlocked";
/// Event emitted to all windows whenever vault items or folders change.
pub const VAULT_CHANGED_EVENT: &str = "vault-changed";
/// Event emitted to all windows whenever sync server status, peers, or conflicts change.
pub const SYNC_UPDATED_EVENT: &str = "sync-updated";
/// Event emitted to the UI when a new browser extension requests pairing.
pub const NMH_PAIR_REQUEST_EVENT: &str = "nmh-pair-request";
/// Event emitted to the UI when Native Messaging bridge state changes.
pub const NMH_UPDATED_EVENT: &str = "nmh-updated";
/// Event emitted to the UI when a browser site requests passkey creation or assertion.
pub const PASSKEY_CONFIRM_REQUEST_EVENT: &str = "passkey-confirm-request";
/// Event emitted to the UI whenever passkeys change inside the vault.
pub const PASSKEY_UPDATED_EVENT: &str = "passkey-updated";

const AUTOSYNC_DEBOUNCE_SECS: u64 = 2;
const AUTOSYNC_UNLOCK_DELAY_SECS: u64 = 2;
const INBOUND_SYNC_POLL_SECS: u64 = 15;
const AUTOSYNC_PERIODIC_TICKS: u32 = 3; // 3 * 15s = 45s

/// Zeroizable in-memory 256-bit vault key wrapper.
#[derive(Zeroize)]
#[zeroize(drop)]
pub struct VaultKeyBytes(pub [u8; VAULT_KEY_LEN]);

/// State held in RAM exclusively while a vault is unlocked.
pub struct UnlockedVault {
    pub vault_id: String,
    pub path: PathBuf,
    pub vault_key: SecretBox<VaultKeyBytes>,
    pub item_index: HashMap<String, VaultItemSummary>,
    pub folders: HashMap<String, Folder>,
}

/// Top-level locked/unlocked vault session state.
#[derive(Default)]
pub enum VaultSession {
    #[default]
    Locked,
    Unlocked(UnlockedVault),
}

/// Tracks progressive backoff after failed unlock attempts.
#[derive(Default)]
pub struct UnlockBackoff {
    pub failed_attempts: u32,
    pub locked_until_unix: Option<i64>,
}

/// Shared Tauri managed state.
///
/// Keys and decrypted indexes live strictly in Rust memory and are zeroized/dropped
/// immediately when locked.
pub struct AppState {
    pub session: Mutex<VaultSession>,
    pub settings: Mutex<AppSettings>,
    pub backoff: Mutex<UnlockBackoff>,
    pub last_clipboard_hash: Mutex<Option<[u8; 32]>>,
    pub clipboard_cancel: Mutex<Option<oneshot::Sender<()>>>,
    pub autolock_cancel: Mutex<Option<oneshot::Sender<()>>>,
    pub autosync_debounce_cancel: Mutex<Option<oneshot::Sender<()>>>,
    pub autosync_loop_cancel: Mutex<Option<oneshot::Sender<()>>>,
    pub autosync_running: AtomicBool,
    pub autosync_pending: AtomicBool,
    pub last_inbound_sync_marker: Mutex<Option<(usize, i64, i64)>>,
    pub shortcut_status: Mutex<ShortcutStatus>,
    pub sync_server: Mutex<Option<crate::services::sync_server::SyncServerHandle>>,
    pub nmh_server: Mutex<Option<crate::services::nmh_server::NmhServerHandle>>,
    pub open_temp_previews: Mutex<Vec<PathBuf>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

impl AppState {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(VaultSession::Locked),
            settings: Mutex::new(AppSettings::default()),
            backoff: Mutex::new(UnlockBackoff::default()),
            last_clipboard_hash: Mutex::new(None),
            clipboard_cancel: Mutex::new(None),
            autolock_cancel: Mutex::new(None),
            autosync_debounce_cancel: Mutex::new(None),
            autosync_loop_cancel: Mutex::new(None),
            autosync_running: AtomicBool::new(false),
            autosync_pending: AtomicBool::new(false),
            last_inbound_sync_marker: Mutex::new(None),
            shortcut_status: Mutex::new(ShortcutStatus {
                shortcut: DEFAULT_QUICK_ACCESS_SHORTCUT.into(),
                registered: false,
                warning: None,
            }),
            sync_server: Mutex::new(None),
            nmh_server: Mutex::new(None),
            open_temp_previews: Mutex::new(Vec::new()),
        }
    }
}

/// Computes progressive backoff delay after repeated failed unlock attempts.
///
/// Returns `0` before `BACKOFF_THRESHOLD` failures, then doubles from
/// `BACKOFF_INITIAL_SECS` (`1s -> 2s -> 4s -> 8s -> 16s -> 30s`), capped at `BACKOFF_MAX_SECS`.
pub fn compute_backoff_secs(failed_attempts: u32) -> u64 {
    if failed_attempts < BACKOFF_THRESHOLD {
        return 0;
    }
    let exp = (failed_attempts - BACKOFF_THRESHOLD).min(6);
    BACKOFF_INITIAL_SECS
        .saturating_mul(1u64 << exp)
        .min(BACKOFF_MAX_SECS)
}

/// Returns remaining seconds before another unlock attempt is allowed.
pub fn remaining_backoff_secs(state: &AppState, now_unix: i64) -> u64 {
    let guard = state.backoff.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .locked_until_unix
        .map(|until| until.saturating_sub(now_unix).max(0) as u64)
        .unwrap_or(0)
}

/// Records a failed unlock attempt and returns the newly applied backoff duration (0 if none).
pub fn record_failed_unlock(state: &AppState, now_unix: i64) -> u64 {
    let mut guard = state.backoff.lock().unwrap_or_else(|e| e.into_inner());
    guard.failed_attempts = guard.failed_attempts.saturating_add(1);
    let wait_secs = compute_backoff_secs(guard.failed_attempts);
    guard.locked_until_unix = if wait_secs > 0 {
        Some(now_unix.saturating_add(wait_secs as i64))
    } else {
        None
    };
    wait_secs
}

/// Resets progressive unlock backoff after a successful unlock or vault creation.
pub fn reset_unlock_backoff(state: &AppState) {
    let mut guard = state.backoff.lock().unwrap_or_else(|e| e.into_inner());
    guard.failed_attempts = 0;
    guard.locked_until_unix = None;
}

/// Copies the active unlocked vault coordinates and key so callers can drop the session lock
/// before running SQLite or cryptographic operations.
pub fn snapshot_unlocked(
    state: &AppState,
) -> AppResult<(String, PathBuf, SecretBox<VaultKeyBytes>)> {
    let guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
    match &*guard {
        VaultSession::Locked => Err(AppError::VaultLocked),
        VaultSession::Unlocked(vault) => {
            let mut key_copy = Box::new(VaultKeyBytes([0u8; VAULT_KEY_LEN]));
            key_copy
                .0
                .copy_from_slice(&vault.vault_key.expose_secret().0);
            Ok((
                vault.vault_id.clone(),
                vault.path.clone(),
                SecretBox::new(key_copy),
            ))
        }
    }
}

/// Returns `true` if a vault session is currently unlocked.
pub fn is_unlocked(state: &AppState) -> bool {
    let guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
    matches!(&*guard, VaultSession::Unlocked(_))
}

/// Quickly reads `vault_id` from `vault_meta` without running Argon2id or decrypting items.
pub fn read_vault_id_fast(path: &std::path::Path) -> Option<String> {
    let conn = db::open_connection(path).ok()?;
    let meta = db::load_vault_meta(&conn).ok()?;
    Some(meta.vault_id)
}

/// Emits `vault-unlocked` to all open windows, starts background auto-sync,
/// and (on desktop) auto-starts the LAN sync server if enabled.
pub fn emit_vault_unlocked(app: &AppHandle) {
    #[cfg(target_os = "android")]
    if let Some(state) = app.try_state::<AppState>() {
        if let Ok((vault_id, db_path, vault_key)) = snapshot_unlocked(&state) {
            let auto_lock_minutes = state
                .settings
                .lock()
                .map(|s| s.auto_lock_minutes)
                .unwrap_or(crate::config::DEFAULT_AUTO_LOCK_MINUTES);
            crate::services::android_jni::set_active_vault(
                vault_id,
                db_path,
                &vault_key.expose_secret().0,
                auto_lock_minutes,
            );
        }
    }
    let _ = app.emit(VAULT_UNLOCKED_EVENT, ());
    start_periodic_background_sync(app);
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    crate::commands::sync::auto_start_sync_server_if_enabled(app);
}

/// Emits `vault-changed` to all open windows and schedules a debounced background auto-sync.
pub fn emit_vault_changed(app: &AppHandle) {
    let _ = app.emit(VAULT_CHANGED_EVENT, ());
    schedule_background_sync(app);
}

/// Emits `vault-changed` to all open windows without scheduling another background auto-sync.
/// Used after a sync cycle reloads RAM indexes so incoming syncs never trigger a sync loop.
pub fn emit_vault_changed_without_autosync(app: &AppHandle) {
    let _ = app.emit(VAULT_CHANGED_EVENT, ());
}

struct RunningGuard<'a>(&'a AtomicBool);

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

async fn run_serialized_background_sync(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    if !is_unlocked(&state) {
        return;
    }

    if state
        .autosync_running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        state.autosync_pending.store(true, Ordering::Release);
        return;
    }
    let _guard = RunningGuard(&state.autosync_running);

    loop {
        state.autosync_pending.store(false, Ordering::Release);
        if !is_unlocked(&state) {
            break;
        }

        crate::commands::sync::run_background_sync_once(app).await;

        if !state.autosync_pending.swap(false, Ordering::AcqRel) || !is_unlocked(&state) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// Schedules a debounced background sync after local vault changes (items, folders, etc.).
pub fn schedule_background_sync(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    if !is_unlocked(&state) {
        return;
    }

    let (tx, rx) = oneshot::channel::<()>();
    let old_tx = {
        let mut guard = state
            .autosync_debounce_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.replace(tx)
    };
    if let Some(sender) = old_tx {
        let _ = sender.send(());
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let timed_out = tokio::time::timeout(Duration::from_secs(AUTOSYNC_DEBOUNCE_SECS), rx)
            .await
            .is_err();
        if !timed_out {
            return;
        }
        run_serialized_background_sync(&app_handle).await;
    });
}

/// Cancels any active debounced and periodic background auto-sync tasks.
pub fn cancel_background_sync(state: &AppState) {
    let debounce_tx = {
        let mut guard = state
            .autosync_debounce_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.take()
    };
    if let Some(sender) = debounce_tx {
        let _ = sender.send(());
    }

    let loop_tx = {
        let mut guard = state
            .autosync_loop_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.take()
    };
    if let Some(sender) = loop_tx {
        let _ = sender.send(());
    }

    state.autosync_pending.store(false, Ordering::Release);
    let mut marker_guard = state
        .last_inbound_sync_marker
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *marker_guard = None;
}

/// Starts a lightweight periodic background sync loop while the vault is unlocked:
/// runs one initial outbound sync shortly after unlock, polls for incoming server syncs
/// every 15s when the embedded HTTPS server is running, and runs periodic outbound syncs
/// every 45s. Stops immediately on vault lock and never resets the auto-lock timer.
pub fn start_periodic_background_sync(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    cancel_background_sync(&state);
    if !is_unlocked(&state) {
        return;
    }

    let (tx, mut rx) = oneshot::channel::<()>();
    {
        let mut guard = state
            .autosync_loop_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = Some(tx);
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let initial_timed_out =
            tokio::time::timeout(Duration::from_secs(AUTOSYNC_UNLOCK_DELAY_SECS), &mut rx)
                .await
                .is_err();
        if !initial_timed_out {
            return;
        }

        crate::commands::sync::refresh_if_inbound_sync_updated(&app_handle);
        run_serialized_background_sync(&app_handle).await;

        let mut tick: u32 = 0;
        loop {
            let timed_out =
                tokio::time::timeout(Duration::from_secs(INBOUND_SYNC_POLL_SECS), &mut rx)
                    .await
                    .is_err();
            if !timed_out {
                break;
            }
            let Some(st) = app_handle.try_state::<AppState>() else {
                break;
            };
            if !is_unlocked(&st) {
                break;
            }

            crate::commands::sync::refresh_if_inbound_sync_updated(&app_handle);

            tick = tick.wrapping_add(1);
            if tick % AUTOSYNC_PERIODIC_TICKS == 0 {
                run_serialized_background_sync(&app_handle).await;
            }
        }
    });
}

/// Emits `sync-updated` to all open windows so sync views and conflict badges refresh.
pub fn emit_sync_updated(app: &AppHandle) {
    let _ = app.emit(SYNC_UPDATED_EVENT, ());
}

/// Emits `nmh-updated` to all open windows so browser bridge views refresh.
pub fn emit_nmh_updated(app: &AppHandle) {
    let _ = app.emit(NMH_UPDATED_EVENT, ());
}

/// Emits `passkey-updated` to all open windows so passkey views refresh.
pub fn emit_passkey_updated(app: &AppHandle) {
    let _ = app.emit(PASSKEY_UPDATED_EVENT, ());
}

/// Registers a decrypted temporary attachment preview file so it is shredded on lock or exit.
pub fn register_temp_preview(state: &AppState, path: PathBuf) {
    let mut guard = state
        .open_temp_previews
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.push(path);
}

/// Drains all tracked temporary preview files and shreds each one on disk.
pub fn shred_all_temp_previews(state: &AppState) {
    let paths: Vec<PathBuf> = {
        let mut guard = state
            .open_temp_previews
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    };
    for path in paths {
        crate::services::attachments::shred_temp_file(&path);
    }
}

/// Builds a live `VaultStatus` snapshot excluding trashed items from `item_count`.
pub fn build_vault_status(state: &AppState) -> AppResult<VaultStatus> {
    let settings_snapshot = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .clone();

    let (unlocked, vault_path, item_count) =
        match &*state.session.lock().map_err(|_| AppError::CryptoFailure)? {
            VaultSession::Locked => (false, settings_snapshot.recent_vault_path.clone(), 0),
            VaultSession::Unlocked(vault) => (
                true,
                Some(vault.path.to_string_lossy().into_owned()),
                vault
                    .item_index
                    .values()
                    .filter(|s| s.deleted_at.is_none())
                    .count(),
            ),
        };

    let has_vault = vault_path
        .as_deref()
        .map(|p| std::path::Path::new(p).exists())
        .unwrap_or(false);

    let active_profile_id =
        settings_service::active_profile_id(&settings_snapshot, vault_path.as_deref());

    let quick_unlock_available = if !unlocked && has_vault && settings_snapshot.quick_unlock_enabled
    {
        vault_path
            .as_deref()
            .and_then(|p| read_vault_id_fast(std::path::Path::new(p)))
            .map(|vid| {
                keyring_unlock::get_quick_unlock_status(
                    true,
                    settings_snapshot.quick_unlock_max_days,
                    Some(&vid),
                )
                .available_for_current_vault
            })
            .unwrap_or(false)
    } else {
        false
    };

    let retry_after_secs = remaining_backoff_secs(state, Utc::now().timestamp());

    Ok(VaultStatus {
        has_vault,
        vault_path,
        unlocked,
        item_count,
        retry_after_secs,
        active_profile_id,
        quick_unlock_available,
    })
}

/// Loads all items and active folders from SQLite into in-memory index maps.
pub fn load_ram_indexes(
    vault_path: &std::path::Path,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
) -> AppResult<(HashMap<String, VaultItemSummary>, HashMap<String, Folder>)> {
    let conn = db::open_connection(vault_path)?;
    let all_items = db::load_all_items(&conn, vault_id, vault_key)?;
    let folders_vec = db::list_folders(&conn, vault_id, vault_key)?;

    let mut item_index = HashMap::with_capacity(all_items.len());
    for item in all_items {
        let summary = db::summarize_item(&item.id, &item.payload, item.updated_at, item.deleted_at);
        item_index.insert(item.id, summary);
    }

    let mut folders = HashMap::with_capacity(folders_vec.len());
    for folder in folders_vec {
        folders.insert(folder.id.clone(), folder);
    }

    Ok((item_index, folders))
}

/// Cancels any active inactivity auto-lock timer.
pub fn cancel_autolock_timer(state: &AppState) {
    let tx = {
        let mut guard = state
            .autolock_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.take()
    };
    if let Some(sender) = tx {
        let _ = sender.send(());
    }
}

/// Locks the vault immediately: cancels auto-lock, stops the embedded sync server if running
/// (minimizing network attack surface while locked), drops and zeroizes the active session,
/// clears the OS clipboard if it still holds a ZeroVault secret, and emits `vault-locked`.
pub fn lock_session(app: &AppHandle, state: &AppState, reason: VaultLockReason) {
    #[cfg(target_os = "android")]
    crate::services::android_jni::clear_active_vault();

    cancel_autolock_timer(state);
    cancel_background_sync(state);

    let sync_handle = state
        .sync_server
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    let stopped_sync = sync_handle.is_some();
    if let Some(mut handle) = sync_handle {
        handle.shutdown();
    }

    {
        let mut session_guard = state.session.lock().unwrap_or_else(|e| e.into_inner());
        // Dropping `UnlockedVault` clears indexes/folders and zeroizes `VaultKeyBytes`.
        *session_guard = VaultSession::Locked;
    }

    clipboard::clear_clipboard_if_matching(app, state);
    shred_all_temp_previews(state);
    if stopped_sync {
        emit_sync_updated(app);
    }
    let _ = app.emit(VAULT_LOCKED_EVENT, VaultLockedEvent { reason });
}

/// Cancels the previous auto-lock timer and spawns a new one if the session is unlocked
/// and `settings.auto_lock_minutes > 0`.
pub fn reset_autolock_timer(app: &AppHandle, state: &AppState) {
    cancel_autolock_timer(state);

    let auto_lock_minutes = {
        let guard = state.settings.lock().unwrap_or_else(|e| e.into_inner());
        guard.auto_lock_minutes
    };
    if auto_lock_minutes == 0 || !is_unlocked(state) {
        return;
    }

    let (tx, rx) = oneshot::channel::<()>();
    let old_tx = {
        let mut guard = state
            .autolock_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.replace(tx)
    };
    if let Some(sender) = old_tx {
        let _ = sender.send(());
    }

    let app_handle = app.clone();
    let timeout_duration = Duration::from_secs(auto_lock_minutes.saturating_mul(60));
    tauri::async_runtime::spawn(async move {
        let timed_out = tokio::time::timeout(timeout_duration, rx).await.is_err();
        if !timed_out {
            return;
        }

        let state = app_handle.state::<AppState>();
        let is_current_timer = {
            let mut guard = state
                .autolock_cancel
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            // `rx` was dropped when `timeout` elapsed, so `is_closed()` identifies this timer.
            if guard.as_ref().is_some_and(|sender| sender.is_closed()) {
                *guard = None;
                true
            } else {
                false
            }
        };

        if is_current_timer && is_unlocked(&state) {
            lock_session(&app_handle, &state, VaultLockReason::Inactivity);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_backoff_secs_matches_progressive_schedule() {
        assert_eq!(compute_backoff_secs(0), 0);
        assert_eq!(compute_backoff_secs(1), 0);
        assert_eq!(compute_backoff_secs(2), 0);
        assert_eq!(compute_backoff_secs(3), 1);
        assert_eq!(compute_backoff_secs(4), 2);
        assert_eq!(compute_backoff_secs(5), 4);
        assert_eq!(compute_backoff_secs(6), 8);
        assert_eq!(compute_backoff_secs(7), 16);
        assert_eq!(compute_backoff_secs(8), BACKOFF_MAX_SECS);
        assert_eq!(compute_backoff_secs(9), BACKOFF_MAX_SECS);
        assert_eq!(compute_backoff_secs(100), BACKOFF_MAX_SECS);
        assert_eq!(compute_backoff_secs(u32::MAX), BACKOFF_MAX_SECS);
    }

    #[test]
    fn record_and_reset_unlock_backoff() {
        let state = AppState::new();
        let t0 = 1_700_000_000;

        assert_eq!(record_failed_unlock(&state, t0), 0);
        assert_eq!(record_failed_unlock(&state, t0), 0);
        assert_eq!(record_failed_unlock(&state, t0), 1);
        assert_eq!(remaining_backoff_secs(&state, t0), 1);
        assert_eq!(remaining_backoff_secs(&state, t0 + 2), 0);

        assert_eq!(record_failed_unlock(&state, t0), 2);
        assert_eq!(remaining_backoff_secs(&state, t0), 2);

        reset_unlock_backoff(&state);
        assert_eq!(remaining_backoff_secs(&state, t0), 0);
        assert_eq!(record_failed_unlock(&state, t0), 0);
    }

    #[test]
    fn register_and_shred_all_temp_previews_wipes_files() {
        let state = AppState::new();
        let path = crate::services::attachments::write_secure_temp_preview(b"secret", "doc.txt")
            .expect("write preview");
        assert!(path.exists());

        register_temp_preview(&state, path.clone());
        shred_all_temp_previews(&state);
        assert!(!path.exists());
        assert!(state.open_temp_previews.lock().expect("lock").is_empty());
    }
}
