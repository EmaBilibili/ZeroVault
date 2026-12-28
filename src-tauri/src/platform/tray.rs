use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

use crate::models::VaultLockReason;
use crate::platform::shortcut;
use crate::state::{self, AppState};

/// Configures the system tray icon with Quick Access, show, quick-lock, and quit actions.
pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let quick_access_item = MenuItem::with_id(
        app,
        "tray_quick_access",
        "Acceso rápido",
        true,
        None::<&str>,
    )?;
    let show_item = MenuItem::with_id(app, "tray_show", "Abrir ZeroVault", true, None::<&str>)?;
    let lock_item = MenuItem::with_id(app, "tray_lock", "Bloquear bóveda", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "Salir", true, None::<&str>)?;
    let menu = Menu::with_items(
        app,
        &[&quick_access_item, &show_item, &lock_item, &quit_item],
    )?;

    let mut builder = TrayIconBuilder::with_id("main-tray")
        .menu(&menu)
        .tooltip("ZeroVault")
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                shortcut::show_main_window(tray.app_handle());
            }
        })
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray_quick_access" => {
                shortcut::toggle_quick_access_window(app);
            }
            "tray_show" => {
                shortcut::show_main_window(app);
            }
            "tray_lock" => {
                let app_state = app.state::<AppState>();
                if state::is_unlocked(&app_state) {
                    state::lock_session(app, &app_state, VaultLockReason::Tray);
                }
            }
            "tray_quit" => {
                app.exit(0);
            }
            _ => {}
        });

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    let _tray = builder.build(app)?;
    Ok(())
}
