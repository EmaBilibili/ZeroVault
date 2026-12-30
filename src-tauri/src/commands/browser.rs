use std::path::PathBuf;

use tauri::{AppHandle, State};
use tauri_plugin_opener::OpenerExt;

use crate::error::{AppError, AppResult};
use crate::models::{AuthorizedExtension, BrowserInstallTarget, NmhBridgeStatus};
use crate::services::{nmh_install, nmh_server, settings as settings_service};
use crate::state::{self, AppState};

fn normalize_chromium_extension_ids(raw_ids: Vec<String>) -> AppResult<Vec<String>> {
    let mut normalized = Vec::with_capacity(raw_ids.len());
    for raw in raw_ids {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !nmh_install::is_valid_chromium_extension_id(trimmed) {
            return Err(AppError::InvalidInput {
                message: "Invalid Chromium extension ID (expected 32 lowercase characters a-p)"
                    .to_string(),
            });
        }
        if !normalized
            .iter()
            .any(|existing: &String| existing == trimmed)
        {
            normalized.push(trimmed.to_string());
        }
    }
    Ok(normalized)
}

fn build_nmh_bridge_status(
    state: &AppState,
    browsers_override: Option<Vec<BrowserInstallTarget>>,
) -> AppResult<NmhBridgeStatus> {
    let (running, socket_path, pending_requests) = {
        let guard = state
            .nmh_server
            .lock()
            .map_err(|_| AppError::CryptoFailure)?;
        match guard.as_ref() {
            Some(handle) => (
                true,
                handle.socket_path().to_string_lossy().into_owned(),
                nmh_server::list_pending_requests(handle),
            ),
            None => (
                false,
                nmh_server::default_socket_path()
                    .to_string_lossy()
                    .into_owned(),
                Vec::new(),
            ),
        }
    };

    let nmh_binary_path = nmh_install::resolve_nmh_binary_path();
    let nmh_binary_exists = nmh_binary_path.exists();
    let browsers = browsers_override.unwrap_or_else(nmh_install::detect_browser_targets);
    let authorized_extensions = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .authorized_extensions
        .clone();

    Ok(NmhBridgeStatus {
        running,
        socket_path,
        nmh_binary_path: nmh_binary_path.to_string_lossy().into_owned(),
        nmh_binary_exists,
        browsers,
        authorized_extensions,
        pending_requests,
    })
}

fn nmh_not_running_error() -> AppError {
    AppError::NativeMessagingError {
        message: "Native messaging bridge is not running".to_string(),
    }
}

#[tauri::command]
pub fn get_nmh_bridge_status(state: State<'_, AppState>) -> AppResult<NmhBridgeStatus> {
    build_nmh_bridge_status(&state, None)
}

#[tauri::command]
pub fn install_browser_manifests(
    app: AppHandle,
    state: State<'_, AppState>,
    extra_chromium_ids: Option<Vec<String>>,
) -> AppResult<NmhBridgeStatus> {
    let chromium_ids = if let Some(ids) = extra_chromium_ids {
        let normalized = normalize_chromium_extension_ids(ids)?;
        {
            let mut guard = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
            guard.allowed_chromium_extension_ids = normalized.clone();
        }
        settings_service::persist_state_settings(&app, &state)?;
        normalized
    } else {
        state
            .settings
            .lock()
            .map_err(|_| AppError::CryptoFailure)?
            .allowed_chromium_extension_ids
            .clone()
    };

    let browsers = nmh_install::install_manifests(&chromium_ids)?;
    state::emit_nmh_updated(&app);
    build_nmh_bridge_status(&state, Some(browsers))
}

#[tauri::command]
pub fn open_extension_folder(app: AppHandle, browser: String) -> AppResult<()> {
    let target = validate_extension_browser_target(&browser)?;
    let dir = resolve_extension_dist_dir(target).ok_or_else(|| AppError::InvalidInput {
        message: format!(
            "Extension folder extension/dist/{target} was not found. Build it first with: node extension/build.mjs"
        ),
    })?;
    let canonical = std::fs::canonicalize(&dir).unwrap_or(dir);
    app.opener()
        .open_path(canonical.to_string_lossy().into_owned(), None::<&str>)
        .map_err(|err| AppError::InvalidInput {
            message: format!("Could not open extension folder: {err}"),
        })
}

fn validate_extension_browser_target(browser: &str) -> AppResult<&'static str> {
    match browser.trim() {
        "chromium" => Ok("chromium"),
        "firefox" => Ok("firefox"),
        _ => Err(AppError::InvalidInput {
            message: "Unsupported browser target (expected 'chromium' or 'firefox')".to_string(),
        }),
    }
}

fn resolve_extension_dist_dir(browser: &str) -> Option<PathBuf> {
    let rel = PathBuf::from("extension").join("dist").join(browser);

    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors() {
            let candidate = ancestor.join(&rel);
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            let candidate = ancestor.join(&rel);
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }

    None
}

#[tauri::command]
pub fn approve_extension_pairing(
    app: AppHandle,
    state: State<'_, AppState>,
    request_id: String,
) -> AppResult<AuthorizedExtension> {
    let trimmed_id = request_id.trim();
    if trimmed_id.is_empty() {
        return Err(AppError::PairingInvalid);
    }

    let (authorized, _raw_token) = {
        let guard = state
            .nmh_server
            .lock()
            .map_err(|_| AppError::CryptoFailure)?;
        let handle = guard.as_ref().ok_or_else(nmh_not_running_error)?;
        nmh_server::approve_pending_request(handle, trimmed_id)?
    };

    {
        let mut settings_guard = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings_guard
            .authorized_extensions
            .push(authorized.clone());
    }
    settings_service::persist_state_settings(&app, &state)?;
    state::emit_nmh_updated(&app);
    Ok(authorized)
}

#[tauri::command]
pub fn reject_extension_pairing(
    app: AppHandle,
    state: State<'_, AppState>,
    request_id: String,
) -> AppResult<()> {
    let trimmed_id = request_id.trim();
    if trimmed_id.is_empty() {
        return Err(AppError::PairingInvalid);
    }

    {
        let guard = state
            .nmh_server
            .lock()
            .map_err(|_| AppError::CryptoFailure)?;
        let handle = guard.as_ref().ok_or_else(nmh_not_running_error)?;
        nmh_server::reject_pending_request(handle, trimmed_id)?;
    }

    state::emit_nmh_updated(&app);
    Ok(())
}

#[tauri::command]
pub fn revoke_extension(
    app: AppHandle,
    state: State<'_, AppState>,
    extension_id: String,
) -> AppResult<()> {
    let target = extension_id.trim();
    if target.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Extension ID cannot be empty".to_string(),
        });
    }

    {
        let mut settings_guard = state.settings.lock().map_err(|_| AppError::CryptoFailure)?;
        settings_guard
            .authorized_extensions
            .retain(|ext| ext.id != target && ext.extension_id != target);
    }
    settings_service::persist_state_settings(&app, &state)?;
    state::emit_nmh_updated(&app);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_chromium_extension_ids_trims_validates_and_deduplicates() {
        let id_a = "abcdefghijklmnopabcdefghijklmnop";
        let id_b = "ponmlkjihgfedcbaponmlkjihgfedcba";
        let out = normalize_chromium_extension_ids(vec![
            format!("  {id_a}  "),
            "".to_string(),
            "   ".to_string(),
            id_a.to_string(),
            id_b.to_string(),
        ])
        .expect("valid ids");
        assert_eq!(out, vec![id_a.to_string(), id_b.to_string()]);

        assert!(normalize_chromium_extension_ids(vec!["abcdef".to_string()]).is_err());
        assert!(normalize_chromium_extension_ids(vec![
            "ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP".to_string()
        ])
        .is_err());
        assert!(normalize_chromium_extension_ids(vec![
            "abcdefghijklmnopabcdefghijklmnoq".to_string()
        ])
        .is_err());
    }

    #[test]
    fn validate_extension_browser_target_accepts_only_chromium_or_firefox() {
        assert_eq!(
            validate_extension_browser_target("chromium").ok(),
            Some("chromium")
        );
        assert_eq!(
            validate_extension_browser_target("firefox").ok(),
            Some("firefox")
        );
        assert!(validate_extension_browser_target("safari").is_err());
        assert!(validate_extension_browser_target("../chromium").is_err());
        assert!(validate_extension_browser_target("").is_err());
    }
}
