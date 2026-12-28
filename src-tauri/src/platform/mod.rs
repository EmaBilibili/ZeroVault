#[cfg(desktop)]
pub mod shortcut;
#[cfg(desktop)]
pub mod tray;

#[cfg(not(desktop))]
pub mod shortcut {
    use tauri::AppHandle;

    use crate::config::DEFAULT_QUICK_ACCESS_SHORTCUT;
    use crate::models::ShortcutStatus;
    use crate::state::AppState;

    /// No-op desktop shortcut registration stub for mobile targets.
    pub fn register_quick_access_shortcut(
        _app: &AppHandle,
        state: &AppState,
        shortcut_str: &str,
    ) -> ShortcutStatus {
        let trimmed = shortcut_str.trim();
        let effective = if trimmed.is_empty() {
            DEFAULT_QUICK_ACCESS_SHORTCUT
        } else {
            trimmed
        };
        let status = ShortcutStatus {
            shortcut: effective.to_string(),
            registered: false,
            warning: Some("Los atajos globales solo están disponibles en escritorio.".to_string()),
        };
        let mut guard = state
            .shortcut_status
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = status.clone();
        status
    }

    /// No-op Quick Access toggle stub for mobile targets.
    pub fn toggle_quick_access_window(_app: &AppHandle) {}

    /// No-op Quick Access hide stub for mobile targets.
    pub fn hide_quick_access_window(_app: &AppHandle) {}

    /// No-op main window focus stub for mobile targets.
    pub fn show_main_window(_app: &AppHandle) {}
}
