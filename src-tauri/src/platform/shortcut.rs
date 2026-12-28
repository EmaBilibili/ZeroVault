use tauri::{AppHandle, Manager};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use crate::config::DEFAULT_QUICK_ACCESS_SHORTCUT;
use crate::models::ShortcutStatus;
use crate::state::AppState;

const QUICK_ACCESS_LABEL: &str = "quick-access";
const MAIN_LABEL: &str = "main";

#[cfg(target_os = "linux")]
fn is_wayland_session() -> bool {
    if let Ok(xdg) = std::env::var("XDG_SESSION_TYPE") {
        if xdg.trim().eq_ignore_ascii_case("wayland") {
            return true;
        }
    }
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
}

#[cfg(not(target_os = "linux"))]
fn is_wayland_session() -> bool {
    false
}

fn registration_warning() -> String {
    if is_wayland_session() {
        "No se pudo registrar el atajo global en esta sesión Wayland. Puedes abrir Acceso rápido desde el icono de la bandeja del sistema o usando el atajo interno dentro de ZeroVault.".to_string()
    } else {
        "No se pudo registrar el atajo global (puede estar en uso por otra aplicación). Puedes abrir Acceso rápido desde la bandeja del sistema o usando el atajo interno dentro de ZeroVault.".to_string()
    }
}

fn store_shortcut_status(state: &AppState, status: ShortcutStatus) -> ShortcutStatus {
    let mut guard = state
        .shortcut_status
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *guard = status.clone();
    status
}

/// Registers (or replaces) the global Quick Access shortcut.
///
/// Failures (e.g., Wayland compositors without global shortcut support or conflicting
/// hotkeys) are handled gracefully without crashing and recorded in `AppState::shortcut_status`.
pub fn register_quick_access_shortcut(
    app: &AppHandle,
    state: &AppState,
    shortcut_str: &str,
) -> ShortcutStatus {
    let trimmed = shortcut_str.trim();
    let effective = if trimmed.is_empty() {
        DEFAULT_QUICK_ACCESS_SHORTCUT
    } else {
        trimmed
    };

    let global_shortcut = app.global_shortcut();
    let _ = global_shortcut.unregister_all();

    let parsed = match effective.parse::<Shortcut>() {
        Ok(shortcut) => shortcut,
        Err(_) => {
            let status = ShortcutStatus {
                shortcut: effective.to_string(),
                registered: false,
                warning: Some(
                    "El atajo global configurado no es válido. Usa una combinación como CommandOrControl+Shift+Space, o abre Acceso rápido desde la bandeja del sistema o el atajo interno."
                        .to_string(),
                ),
            };
            return store_shortcut_status(state, status);
        }
    };

    let result = global_shortcut.on_shortcut(parsed, |app_handle, _shortcut, event| {
        if event.state() == ShortcutState::Pressed {
            toggle_quick_access_window(app_handle);
        }
    });

    let status = match result {
        Ok(()) => ShortcutStatus {
            shortcut: effective.to_string(),
            registered: true,
            warning: None,
        },
        Err(_) => ShortcutStatus {
            shortcut: effective.to_string(),
            registered: false,
            warning: Some(registration_warning()),
        },
    };

    store_shortcut_status(state, status)
}

/// Shows, centers, and focuses the Quick Access window if hidden or unfocused;
/// hides it if currently visible and focused.
pub fn toggle_quick_access_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(QUICK_ACCESS_LABEL) {
        let is_visible = window.is_visible().unwrap_or(false);
        let is_focused = window.is_focused().unwrap_or(false);
        if is_visible && is_focused {
            let _ = window.hide();
        } else {
            let _ = window.unminimize();
            let _ = window.center();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }
}

/// Safely hides the Quick Access window if it exists.
pub fn hide_quick_access_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(QUICK_ACCESS_LABEL) {
        let _ = window.hide();
    }
}

/// Hides Quick Access (if open) and brings the main ZeroVault window to focus.
pub fn show_main_window(app: &AppHandle) {
    hide_quick_access_window(app);
    if let Some(window) = app.get_webview_window(MAIN_LABEL) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}
