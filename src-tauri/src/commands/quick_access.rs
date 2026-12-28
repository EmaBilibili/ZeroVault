use tauri::{AppHandle, State};

use crate::error::{AppError, AppResult};
use crate::models::ShortcutStatus;
use crate::platform::shortcut;
use crate::state::AppState;

#[tauri::command]
pub fn toggle_quick_access(app: AppHandle) -> AppResult<()> {
    shortcut::toggle_quick_access_window(&app);
    Ok(())
}

#[tauri::command]
pub fn hide_quick_access(app: AppHandle) -> AppResult<()> {
    shortcut::hide_quick_access_window(&app);
    Ok(())
}

#[tauri::command]
pub fn show_main_window(app: AppHandle) -> AppResult<()> {
    shortcut::show_main_window(&app);
    Ok(())
}

#[tauri::command]
pub fn get_shortcut_status(state: State<'_, AppState>) -> AppResult<ShortcutStatus> {
    let status = state
        .shortcut_status
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .clone();
    Ok(status)
}
