use std::path::Path;

use tauri::{AppHandle, Manager, State};

use crate::error::{AppError, AppResult};
use crate::models::{AppSettings, AppSettingsPatch};
use crate::platform::shortcut;
use crate::services::{favicon, keyring_unlock, settings as settings_service};
use crate::state::{self, AppState, VaultSession};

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

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> AppResult<AppSettings> {
    let settings = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .clone();
    Ok(settings)
}

#[tauri::command]
pub fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    patch: AppSettingsPatch,
) -> AppResult<AppSettings> {
    let (prev_shortcut, prev_quick_unlock, prev_auto_start, updated) = {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        let prev_sc = settings.quick_access_shortcut.clone();
        let prev_qu = settings.quick_unlock_enabled;
        let prev_auto = settings.auto_start_sync_server;
        settings_service::apply_settings_patch(&mut settings, patch);
        (prev_sc, prev_qu, prev_auto, settings.clone())
    };

    settings_service::persist_state_settings(&app, &state)?;

    if prev_shortcut != updated.quick_access_shortcut {
        let _ =
            shortcut::register_quick_access_shortcut(&app, &state, &updated.quick_access_shortcut);
    }

    if prev_quick_unlock && !updated.quick_unlock_enabled {
        if let Some(vault_id) = current_or_recent_vault_id(&state) {
            let _ = keyring_unlock::revoke_quick_unlock(&vault_id);
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if !prev_auto_start && updated.auto_start_sync_server && state::is_unlocked(&state) {
        crate::commands::sync::auto_start_sync_server_if_enabled(&app);
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = prev_auto_start;

    state::reset_autolock_timer(&app, &state);
    Ok(updated)
}

#[tauri::command]
pub fn report_activity(app: AppHandle, state: State<'_, AppState>) -> AppResult<()> {
    state::reset_autolock_timer(&app, &state);
    Ok(())
}

/// Updates Android system bar icon appearance (`true` = dark icons for light backgrounds).
#[tauri::command]
pub async fn set_android_system_bars(app: AppHandle, light: bool) -> AppResult<bool> {
    #[cfg(target_os = "android")]
    {
        crate::services::android_jni::set_system_bars(&app, light).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(light)
    }
}

/// Opt-in SSRF-safe favicon fetch with local sanitized PNG 64×64 cache.
/// Returns `Ok(None)` immediately without network/disk access when `fetch_site_icons` is disabled.
#[tauri::command]
pub async fn fetch_site_favicon(
    app: AppHandle,
    state: State<'_, AppState>,
    url_or_domain: String,
) -> AppResult<Option<String>> {
    let enabled = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .fetch_site_icons;
    if !enabled {
        return Ok(None);
    }
    let cache_dir = app.path().app_cache_dir().map_err(|_| AppError::IoError)?;
    favicon::fetch_or_get_cached_favicon(&cache_dir, &url_or_domain).await
}

/// Clears all locally cached sanitized favicons.
#[tauri::command]
pub fn clear_favicon_cache(app: AppHandle) -> AppResult<u64> {
    let cache_dir = app.path().app_cache_dir().map_err(|_| AppError::IoError)?;
    favicon::clear_favicon_cache_dir(&cache_dir)
}
