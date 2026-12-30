use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::Utc;
#[cfg(any(target_os = "android", test))]
use secrecy::SecretBox;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "android")]
use subtle::ConstantTimeEq;
use tauri::{AppHandle, Manager, State};
#[cfg(target_os = "android")]
use zeroize::Zeroize;
#[cfg(any(target_os = "android", test))]
use zeroize::Zeroizing;

#[cfg(any(target_os = "android", test))]
use crate::config::VAULT_KEY_LEN;
use crate::config::{
    MAX_QUICK_UNLOCK_MAX_DAYS, MIN_PASSWORD_LENGTH, MIN_QUICK_UNLOCK_MAX_DAYS, VAULT_FILE_EXTENSION,
};
use crate::error::{AppError, AppResult};
use crate::models::{PasswordStrength, QuickUnlockStatus, VaultLockReason, VaultStatus};
#[cfg(any(target_os = "android", test))]
use crate::services::sync_engine;
use crate::services::{crypto, db, keyring_unlock, settings as settings_service};
#[cfg(any(target_os = "android", test))]
use crate::state::VaultKeyBytes;
use crate::state::{self, AppState, UnlockedVault, VaultSession};

fn validate_master_password_len(password: &str) -> AppResult<()> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err(AppError::InvalidInput {
            message: format!("Master password must be at least {MIN_PASSWORD_LENGTH} characters"),
        });
    }
    Ok(())
}

fn record_vault_opened(app: &AppHandle, state: &AppState, vault_path: &str) -> AppResult<()> {
    {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings.recent_vault_path = Some(vault_path.to_string());
        settings_service::touch_profile_opened(&mut settings, vault_path, Utc::now().timestamp());
    }
    settings_service::persist_state_settings(app, state)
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

#[tauri::command]
pub fn get_vault_status(state: State<'_, AppState>) -> AppResult<VaultStatus> {
    state::build_vault_status(&state)
}

#[tauri::command]
pub fn create_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    master_password: String,
) -> AppResult<VaultStatus> {
    validate_master_password_len(&master_password)?;

    let trimmed = path.trim();
    let vault_path = if trimmed.is_empty() {
        let data_dir = app.path().app_data_dir().map_err(|_| AppError::IoError)?;
        data_dir.join(format!("zerovault.{VAULT_FILE_EXTENSION}"))
    } else {
        PathBuf::from(trimmed)
    };

    let (meta, vault_key) = db::create_vault_db(&vault_path, &master_password)?;
    let vault_path_str = vault_path.to_string_lossy().into_owned();

    state::reset_unlock_backoff(&state);
    {
        let mut session = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        *session = VaultSession::Unlocked(UnlockedVault {
            vault_id: meta.vault_id,
            path: vault_path,
            vault_key,
            item_index: HashMap::new(),
            folders: HashMap::new(),
        });
    }

    record_vault_opened(&app, &state, &vault_path_str)?;
    state::reset_autolock_timer(&app, &state);
    state::emit_vault_unlocked(&app);
    state::build_vault_status(&state)
}

#[tauri::command]
pub fn unlock_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    master_password: String,
) -> AppResult<VaultStatus> {
    let now = Utc::now().timestamp();
    let retry_after_secs = state::remaining_backoff_secs(&state, now);
    if retry_after_secs > 0 {
        return Err(AppError::RateLimited { retry_after_secs });
    }

    let resolved_path = {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            state
                .settings
                .lock()
                .map_err(|_| AppError::CryptoFailure)?
                .recent_vault_path
                .clone()
                .ok_or(AppError::VaultNotFound)?
        }
    };
    let vault_path = PathBuf::from(&resolved_path);

    let (meta, vault_key) = match db::unlock_vault_db(&vault_path, &master_password) {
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

    let (item_index, folders) = state::load_ram_indexes(&vault_path, &meta.vault_id, &vault_key)?;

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

    record_vault_opened(&app, &state, &resolved_path)?;
    state::reset_autolock_timer(&app, &state);
    state::emit_vault_unlocked(&app);
    state::build_vault_status(&state)
}

#[tauri::command]
pub fn lock_vault(app: AppHandle, state: State<'_, AppState>) -> AppResult<()> {
    state::lock_session(&app, &state, VaultLockReason::Manual);
    Ok(())
}

#[tauri::command]
pub async fn change_master_password(
    app: AppHandle,
    state: State<'_, AppState>,
    current: String,
    next: String,
) -> AppResult<()> {
    validate_master_password_len(&next)?;
    let retry_after_secs = state::remaining_backoff_secs(&state, Utc::now().timestamp());
    if retry_after_secs > 0 {
        return Err(AppError::RateLimited { retry_after_secs });
    }

    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    if let Err(err) = db::rekey_vault_db(&vault_path, &current, &next, &vault_key) {
        if matches!(err, AppError::InvalidMasterPassword) {
            let wait_secs = state::record_failed_unlock(&state, Utc::now().timestamp());
            if wait_secs > 0 {
                return Err(AppError::RateLimited {
                    retry_after_secs: wait_secs,
                });
            }
        }
        return Err(err);
    }
    state::reset_unlock_backoff(&state);

    // Invalidate any stored OS Quick Unlock entry whenever the master password changes.
    let _ = keyring_unlock::revoke_quick_unlock(&vault_id);
    let was_enabled = {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        let prev = settings.quick_unlock_enabled;
        settings.quick_unlock_enabled = false;
        prev
    };
    if was_enabled {
        let _ = settings_service::persist_state_settings(&app, &state);
    }

    #[cfg(target_os = "android")]
    {
        let _ = crate::services::android_jni::biometric_disable(&app).await;
    }

    state::reset_autolock_timer(&app, &state);
    Ok(())
}

#[tauri::command]
pub fn get_quick_unlock_status(state: State<'_, AppState>) -> AppResult<QuickUnlockStatus> {
    let (enabled, max_days) = {
        let settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        (
            settings.quick_unlock_enabled,
            settings.quick_unlock_max_days,
        )
    };
    let vault_id = current_or_recent_vault_id(&state);
    Ok(keyring_unlock::get_quick_unlock_status(
        enabled,
        max_days,
        vault_id.as_deref(),
    ))
}

#[tauri::command]
pub fn enable_quick_unlock(
    app: AppHandle,
    state: State<'_, AppState>,
    max_days: Option<u64>,
) -> AppResult<QuickUnlockStatus> {
    let (vault_id, _vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let days = match max_days {
        Some(value) => value,
        None => {
            state
                .settings
                .lock()
                .map_err(|_| AppError::CryptoFailure)?
                .quick_unlock_max_days
        }
    }
    .clamp(MIN_QUICK_UNLOCK_MAX_DAYS, MAX_QUICK_UNLOCK_MAX_DAYS);

    keyring_unlock::enroll_quick_unlock(&vault_id, &vault_key, days)?;

    {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings.quick_unlock_enabled = true;
        settings.quick_unlock_max_days = days;
    }
    settings_service::persist_state_settings(&app, &state)?;
    state::reset_autolock_timer(&app, &state);

    Ok(keyring_unlock::get_quick_unlock_status(
        true,
        days,
        Some(&vault_id),
    ))
}

#[tauri::command]
pub fn disable_quick_unlock(app: AppHandle, state: State<'_, AppState>) -> AppResult<()> {
    if let Some(vault_id) = current_or_recent_vault_id(&state) {
        let _ = keyring_unlock::revoke_quick_unlock(&vault_id);
    }
    {
        let mut settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings.quick_unlock_enabled = false;
    }
    settings_service::persist_state_settings(&app, &state)?;
    Ok(())
}

#[tauri::command]
pub fn unlock_vault_with_os(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> AppResult<VaultStatus> {
    let now = Utc::now().timestamp();
    let retry_after_secs = state::remaining_backoff_secs(&state, now);
    if retry_after_secs > 0 {
        return Err(AppError::RateLimited { retry_after_secs });
    }

    let (enabled, resolved_path) = {
        let settings = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        let trimmed = path.trim();
        let resolved = if !trimmed.is_empty() {
            trimmed.to_string()
        } else {
            settings
                .recent_vault_path
                .clone()
                .ok_or(AppError::VaultNotFound)?
        };
        (settings.quick_unlock_enabled, resolved)
    };

    if !enabled {
        return Err(AppError::QuickUnlockExpired);
    }

    let vault_path = PathBuf::from(&resolved_path);
    if !vault_path.exists() {
        return Err(AppError::VaultNotFound);
    }

    let conn = db::open_connection(&vault_path)?;
    let meta = db::load_vault_meta(&conn)?;
    drop(conn);

    let vault_key = keyring_unlock::unlock_with_os(&meta.vault_id)?;
    let (item_index, folders) =
        match state::load_ram_indexes(&vault_path, &meta.vault_id, &vault_key) {
            Ok(indexes) => indexes,
            Err(err) => {
                if matches!(err, AppError::CorruptedVault | AppError::CryptoFailure) {
                    let _ = keyring_unlock::revoke_quick_unlock(&meta.vault_id);
                    return Err(AppError::QuickUnlockExpired);
                }
                return Err(err);
            }
        };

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

    record_vault_opened(&app, &state, &resolved_path)?;
    state::reset_autolock_timer(&app, &state);
    state::emit_vault_unlocked(&app);
    state::build_vault_status(&state)
}

#[tauri::command]
pub fn estimate_password_strength(password: String) -> AppResult<PasswordStrength> {
    Ok(crypto::estimate_strength(&password))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BiometricAvailability {
    pub available: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BiometricStatus {
    pub enabled: bool,
    pub vault_id: Option<String>,
}

#[cfg(any(target_os = "android", test))]
fn decode_biometric_vault_key(raw_b64: &str) -> AppResult<SecretBox<VaultKeyBytes>> {
    let decoded = Zeroizing::new(sync_engine::b64_decode(raw_b64.trim()).map_err(|_| {
        AppError::InvalidInput {
            message: "Invalid biometric vault key encoding".to_string(),
        }
    })?);
    if decoded.len() != VAULT_KEY_LEN {
        return Err(AppError::InvalidInput {
            message: "Biometric vault key must decode to exactly 32 bytes".to_string(),
        });
    }
    let mut key_bytes = Box::new(VaultKeyBytes([0u8; VAULT_KEY_LEN]));
    key_bytes.0.copy_from_slice(&decoded);
    Ok(SecretBox::new(key_bytes))
}

/// Checks whether hardware-backed strong biometric unlock (`BIOMETRIC_STRONG`) is available.
#[tauri::command]
pub async fn biometric_is_available(app: AppHandle) -> AppResult<BiometricAvailability> {
    #[cfg(target_os = "android")]
    {
        let resp = crate::services::android_jni::biometric_is_available(&app).await?;
        Ok(BiometricAvailability {
            available: resp.available,
            reason: resp.reason,
        })
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(BiometricAvailability {
            available: false,
            reason: Some("Biometric unlock is only available on Android".to_string()),
        })
    }
}

/// Reports whether biometric unlock is enrolled (for `vault_id` or the active/recent vault).
#[tauri::command]
pub async fn biometric_is_enabled(
    app: AppHandle,
    state: State<'_, AppState>,
    vault_id: Option<String>,
) -> AppResult<BiometricStatus> {
    #[cfg(target_os = "android")]
    {
        let target_vault_id = vault_id
            .map(|id| id.trim().to_string())
            .filter(|id| !id.is_empty())
            .or_else(|| current_or_recent_vault_id(&state));
        let resp =
            crate::services::android_jni::biometric_is_enabled(&app, target_vault_id).await?;
        Ok(BiometricStatus {
            enabled: resp.enabled,
            vault_id: resp.vault_id,
        })
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, state, vault_id);
        Ok(BiometricStatus {
            enabled: false,
            vault_id: None,
        })
    }
}

/// Enrolls the currently unlocked vault key into Android Keystore (`BIOMETRIC_STRONG`)
/// entirely inside Rust/Kotlin so the key never crosses into the WebView.
#[tauri::command]
pub async fn biometric_enable(app: AppHandle, state: State<'_, AppState>) -> AppResult<()> {
    #[cfg(target_os = "android")]
    {
        use secrecy::ExposeSecret;
        let (vault_id, _vault_path, vault_key) = state::snapshot_unlocked(&state)?;
        let key_b64 = Zeroizing::new(sync_engine::b64_encode(&vault_key.expose_secret().0));
        crate::services::android_jni::biometric_enable(&app, vault_id, key_b64).await?;
        state::reset_autolock_timer(&app, &state);
        Ok(())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, state);
        Err(AppError::InvalidInput {
            message: "Biometric unlock is only available on Android".to_string(),
        })
    }
}

/// Prompts hardware biometric verification in native Android, unwraps the vault key inside
/// Rust, verifies `vault_id` and real database decryption, and unlocks the session without
/// ever returning the vault key to the WebView.
#[tauri::command]
pub async fn biometric_unlock(
    app: AppHandle,
    state: State<'_, AppState>,
) -> AppResult<VaultStatus> {
    #[cfg(target_os = "android")]
    {
        let now = Utc::now().timestamp();
        let retry_after_secs = state::remaining_backoff_secs(&state, now);
        if retry_after_secs > 0 {
            return Err(AppError::RateLimited { retry_after_secs });
        }

        let recent_path = state
            .settings
            .lock()
            .map_err(|_| AppError::CryptoFailure)?
            .recent_vault_path
            .clone()
            .ok_or(AppError::VaultNotFound)?;
        let vault_path = PathBuf::from(&recent_path);
        if !vault_path.exists() {
            return Err(AppError::VaultNotFound);
        }

        let actual_vault_id =
            state::read_vault_id_fast(&vault_path).ok_or(AppError::CorruptedVault)?;

        let mut unwrapped = crate::services::android_jni::biometric_unlock(&app).await?;
        let expected_vault_id = unwrapped.vault_id.trim();
        if expected_vault_id.is_empty()
            || !bool::from(
                actual_vault_id
                    .as_bytes()
                    .ct_eq(expected_vault_id.as_bytes()),
            )
        {
            return Err(AppError::VaultIdMismatch);
        }

        let vault_key = decode_biometric_vault_key(&unwrapped.vault_key_b64)?;
        unwrapped.vault_key_b64.zeroize();
        drop(unwrapped);

        let (item_index, folders) =
            state::load_ram_indexes(&vault_path, &actual_vault_id, &vault_key)?;

        state::reset_unlock_backoff(&state);
        {
            let mut session = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
            *session = VaultSession::Unlocked(UnlockedVault {
                vault_id: actual_vault_id,
                path: vault_path,
                vault_key,
                item_index,
                folders,
            });
        }

        record_vault_opened(&app, &state, &recent_path)?;
        state::reset_autolock_timer(&app, &state);
        state::emit_vault_unlocked(&app);
        state::build_vault_status(&state)
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, state);
        Err(AppError::InvalidInput {
            message: "Biometric unlock is only available on Android".to_string(),
        })
    }
}

/// Removes any enrolled biometric key from Android Keystore and SharedPreferences.
#[tauri::command]
pub async fn biometric_disable(app: AppHandle) -> AppResult<()> {
    #[cfg(target_os = "android")]
    {
        crate::services::android_jni::biometric_disable(&app).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(())
    }
}

/// Opens Android system Autofill service selection settings for ZeroVault.
#[tauri::command]
pub async fn open_android_autofill_settings(app: AppHandle) -> AppResult<bool> {
    #[cfg(target_os = "android")]
    {
        crate::services::android_jni::open_autofill_settings(&app).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(false)
    }
}

/// Returns whether Android screenshots/scrcpy are currently permitted (default `false`).
#[tauri::command]
pub async fn get_android_allow_screenshots(app: AppHandle) -> AppResult<bool> {
    #[cfg(target_os = "android")]
    {
        crate::services::android_jni::get_allow_screenshots(&app).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = app;
        Ok(false)
    }
}

/// Toggles Android `FLAG_SECURE` screen-capture protection immediately and persists the preference.
#[tauri::command]
pub async fn set_android_allow_screenshots(app: AppHandle, allow: bool) -> AppResult<bool> {
    #[cfg(target_os = "android")]
    {
        crate::services::android_jni::set_allow_screenshots(&app, allow).await
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (app, allow);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn decode_biometric_vault_key_validates_base64_and_length() {
        let valid_bytes = [0x42u8; VAULT_KEY_LEN];
        let valid_b64 = sync_engine::b64_encode(&valid_bytes);
        let decoded = decode_biometric_vault_key(&valid_b64).expect("valid 32-byte key");
        assert_eq!(decoded.expose_secret().0, valid_bytes);

        let short_b64 = sync_engine::b64_encode(&[0x11u8; 16]);
        assert!(decode_biometric_vault_key(&short_b64).is_err());

        let long_b64 = sync_engine::b64_encode(&[0x11u8; 33]);
        assert!(decode_biometric_vault_key(&long_b64).is_err());

        assert!(decode_biometric_vault_key("not-valid-base64!!!").is_err());
        assert!(decode_biometric_vault_key("").is_err());
    }
}
