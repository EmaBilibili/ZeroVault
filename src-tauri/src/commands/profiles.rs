use tauri::{AppHandle, State};

use crate::error::{AppError, AppResult};
use crate::models::{VaultLockReason, VaultProfile, VaultStatus};
use crate::services::settings as settings_service;
use crate::state::{self, AppState};

#[tauri::command]
pub fn list_vault_profiles(state: State<'_, AppState>) -> AppResult<Vec<VaultProfile>> {
    let profiles = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .vault_profiles
        .clone();
    Ok(profiles)
}

#[tauri::command]
pub fn upsert_vault_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Option<String>,
    name: String,
    path: String,
    color: String,
) -> AppResult<VaultProfile> {
    let saved = {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings_service::upsert_profile(&mut settings, id.as_deref(), &name, &path, &color)?
    };
    settings_service::persist_state_settings(&app, &state)?;
    Ok(saved)
}

#[tauri::command]
pub fn remove_vault_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> AppResult<()> {
    {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings_service::remove_profile(&mut settings, &id)?;
    }
    settings_service::persist_state_settings(&app, &state)?;
    Ok(())
}

#[tauri::command]
pub fn switch_vault_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> AppResult<VaultStatus> {
    let target_path = {
        let settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings
            .vault_profiles
            .iter()
            .find(|p| p.id == profile_id)
            .map(|p| p.path.clone())
            .ok_or(AppError::ProfileNotFound)?
    };

    if state::is_unlocked(&state) {
        state::lock_session(&app, &state, VaultLockReason::Manual);
    }

    {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings.recent_vault_path = Some(target_path);
    }
    settings_service::persist_state_settings(&app, &state)?;
    state::build_vault_status(&state)
}
