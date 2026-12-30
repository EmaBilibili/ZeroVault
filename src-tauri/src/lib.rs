pub mod commands;
pub mod config;
pub mod error;
pub mod headless;
pub mod models;
pub mod platform;
pub mod services;
pub mod state;

use tauri::Manager;
#[cfg(desktop)]
use tauri::WindowEvent;

#[cfg(desktop)]
use config::DEFAULT_QUICK_ACCESS_SHORTCUT;
#[cfg(desktop)]
use models::VaultLockReason;
use state::AppState;

/// Entry point for the ZeroVault Tauri v2 application.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let mut builder = tauri::Builder::default();

    #[cfg(desktop)]
    {
        builder = builder
            .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
                platform::shortcut::show_main_window(app);
            }))
            .plugin(tauri_plugin_global_shortcut::Builder::new().build());
    }

    builder = builder
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_process::init());

    #[cfg(target_os = "android")]
    {
        builder = builder
            .plugin(services::updater::init_android_apk_plugin())
            .plugin(services::android_jni::init_android_biometric_plugin());
    }

    builder = builder.manage(AppState::new()).setup(|app| {
        #[cfg(desktop)]
        let mut loaded_shortcut = DEFAULT_QUICK_ACCESS_SHORTCUT.to_string();
        #[cfg(desktop)]
        let mut extra_chromium_ids: Vec<String> = Vec::new();
        let app_state = app.state::<AppState>();
        if let Ok(settings_path) = services::settings::settings_file_path(app.handle()) {
            let loaded = services::settings::load_settings(&settings_path);
            #[cfg(desktop)]
            {
                loaded_shortcut = loaded.quick_access_shortcut.clone();
                extra_chromium_ids = loaded.allowed_chromium_extension_ids.clone();
            }
            if let Ok(mut guard) = app_state.settings.lock() {
                *guard = loaded;
            };
        }
        #[cfg(desktop)]
        {
            let _ = platform::shortcut::register_quick_access_shortcut(
                app.handle(),
                &app_state,
                &loaded_shortcut,
            );
            platform::tray::setup_tray(app.handle())?;
            if services::nmh_install::resolve_nmh_binary_path().exists() {
                let _ = services::nmh_install::install_manifests(&extra_chromium_ids);
            }
            if let Ok(handle) = services::nmh_server::start_server(app.handle().clone()) {
                if let Ok(mut guard) = app_state.nmh_server.lock() {
                    *guard = Some(handle);
                }
            }
        }
        Ok(())
    });

    #[cfg(desktop)]
    {
        builder = builder.on_window_event(|window, event| match window.label() {
            "quick-access" => match event {
                WindowEvent::Focused(false) => {
                    platform::shortcut::hide_quick_access_window(window.app_handle());
                }
                WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    platform::shortcut::hide_quick_access_window(window.app_handle());
                }
                _ => {}
            },
            "main" => match event {
                WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    let _ = window.hide();
                }
                WindowEvent::Resized(_) if window.is_minimized().unwrap_or(false) => {
                    let app = window.app_handle();
                    let app_state = app.state::<AppState>();
                    let lock_on_minimize = app_state
                        .settings
                        .lock()
                        .map(|s| s.lock_on_minimize)
                        .unwrap_or(false);
                    if lock_on_minimize && state::is_unlocked(&app_state) {
                        state::lock_session(app, &app_state, VaultLockReason::Manual);
                    }
                }
                _ => {}
            },
            _ => {}
        });
    }

    builder
        .invoke_handler(tauri::generate_handler![
            // Vault & OS Quick Unlock
            commands::vault::get_vault_status,
            commands::vault::create_vault,
            commands::vault::unlock_vault,
            commands::vault::lock_vault,
            commands::vault::change_master_password,
            commands::vault::estimate_password_strength,
            commands::vault::get_quick_unlock_status,
            commands::vault::enable_quick_unlock,
            commands::vault::disable_quick_unlock,
            commands::vault::unlock_vault_with_os,
            // Android Biometrics & Autofill (native plugin bridge; key never enters WebView)
            commands::vault::biometric_is_available,
            commands::vault::biometric_is_enabled,
            commands::vault::biometric_enable,
            commands::vault::biometric_unlock,
            commands::vault::biometric_disable,
            commands::vault::open_android_autofill_settings,
            commands::vault::get_android_allow_screenshots,
            commands::vault::set_android_allow_screenshots,
            // Items
            commands::items::list_item_summaries,
            commands::items::get_item_detail,
            commands::items::upsert_item,
            commands::items::trash_item,
            commands::items::restore_item,
            commands::items::delete_item_forever,
            commands::items::empty_trash,
            // Folders
            commands::folders::list_folders,
            commands::folders::upsert_folder,
            commands::folders::delete_folder,
            // Tools
            commands::tools::generate_password,
            commands::tools::generate_passphrase,
            commands::tools::get_totp_code,
            commands::tools::parse_totp_input,
            // Audit & opt-in Breach Check (v0.5)
            commands::audit::run_password_audit,
            commands::audit::run_breach_check,
            // Clipboard
            commands::clipboard::copy_secret,
            commands::clipboard::clear_clipboard_now,
            // Transfer (import / backup / export)
            commands::transfer::preview_import,
            commands::transfer::execute_import,
            commands::transfer::export_encrypted_backup,
            commands::transfer::restore_encrypted_backup,
            commands::transfer::restore_backup_and_open,
            commands::transfer::export_plaintext,
            // Settings
            commands::settings::get_settings,
            commands::settings::update_settings,
            commands::settings::report_activity,
            commands::settings::set_android_system_bars,
            commands::settings::fetch_site_favicon,
            commands::settings::clear_favicon_cache,
            // Quick Access & Shortcuts
            commands::quick_access::toggle_quick_access,
            commands::quick_access::hide_quick_access,
            commands::quick_access::show_main_window,
            commands::quick_access::get_shortcut_status,
            // Auto-Type
            commands::autotype::get_auto_type_status,
            commands::autotype::install_auto_type_deps,
            commands::autotype::execute_auto_type,
            commands::autotype::validate_auto_type_sequence,
            // Vault Profiles
            commands::profiles::list_vault_profiles,
            commands::profiles::upsert_vault_profile,
            commands::profiles::remove_vault_profile,
            commands::profiles::switch_vault_profile,
            // Reminders & Wi-Fi QR
            commands::reminders::get_expiring_items,
            commands::reminders::generate_wifi_qr_svg,
            // Direct Sync (v0.3)
            commands::sync::get_sync_server_status,
            commands::sync::start_sync_server,
            commands::sync::stop_sync_server,
            commands::sync::create_pairing_qr,
            commands::sync::pair_with_peer,
            commands::sync::list_sync_peers,
            commands::sync::remove_sync_peer,
            commands::sync::sync_with_peer,
            commands::sync::sync_all_peers,
            commands::sync::list_sync_conflicts,
            commands::sync::resolve_sync_conflict,
            commands::sync::get_sync_folder_config,
            commands::sync::update_sync_folder_config,
            commands::sync::sync_with_folder,
            commands::sync::sync_with_webdav,
            commands::sync::clone_vault_from_peer,
            commands::sync::decode_pairing_qr_bytes,
            commands::sync::get_lan_firewall_status,
            commands::sync::open_lan_firewall_port,
            // Browser Extension / Native Messaging Bridge (v0.4)
            commands::browser::get_nmh_bridge_status,
            commands::browser::install_browser_manifests,
            commands::browser::open_extension_folder,
            commands::browser::approve_extension_pairing,
            commands::browser::reject_extension_pairing,
            commands::browser::revoke_extension,
            // Passkeys (WebAuthn, v0.5)
            commands::passkeys::list_passkeys,
            commands::passkeys::create_passkey,
            commands::passkeys::delete_passkey,
            commands::passkeys::export_passkeys_cxf,
            commands::passkeys::import_passkeys_cxf,
            commands::passkeys::approve_passkey_request,
            commands::passkeys::reject_passkey_request,
            // Encrypted Attachments (v0.5)
            commands::attachments::attach_file,
            commands::attachments::export_attachment,
            commands::attachments::open_attachment_safely,
            commands::attachments::delete_attachment,
            // Signed GitHub Releases Updater
            commands::updater::check_for_updates,
            commands::updater::download_and_install_update,
        ])
        .build(tauri::generate_context!())
        .expect("error while building ZeroVault")
        .run(|app, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                #[cfg(target_os = "android")]
                services::android_jni::clear_active_vault();
                state::shred_all_temp_previews(&app.state::<AppState>());
            }
        });
}
