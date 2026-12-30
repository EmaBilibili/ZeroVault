use tauri::{AppHandle, State};

use crate::config::{MAX_CLIPBOARD_CLEAR_SECS, MIN_CLIPBOARD_CLEAR_SECS};
use crate::error::{AppError, AppResult};
use crate::services::clipboard;
use crate::state::AppState;

const ALLOWED_KINDS: &[&str] = &[
    "password",
    "username",
    "totp",
    "cvv",
    "pin",
    "card_number",
    "wifi_password",
    "license_key",
    "ssh_private_key",
    "ssh_passphrase",
    "custom",
    "other",
];

#[tauri::command]
pub fn copy_secret(
    app: AppHandle,
    state: State<'_, AppState>,
    value: String,
    kind: String,
) -> AppResult<()> {
    if !ALLOWED_KINDS.contains(&kind.as_str()) {
        return Err(AppError::InvalidInput {
            message: "Unsupported clipboard secret kind".to_string(),
        });
    }

    let clear_secs = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .clipboard_clear_seconds
        .clamp(MIN_CLIPBOARD_CLEAR_SECS, MAX_CLIPBOARD_CLEAR_SECS);

    clipboard::copy_secret_with_auto_clear(&app, &state, &value, clear_secs)
}

#[tauri::command]
pub fn clear_clipboard_now(app: AppHandle, state: State<'_, AppState>) -> AppResult<()> {
    clipboard::clear_clipboard_now(&app, &state)
}
