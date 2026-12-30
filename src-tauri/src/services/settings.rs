//! Persisted application settings (`settings.json`) with atomic writes and bounds clamping.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use tauri::{AppHandle, Manager};
use uuid::Uuid;

use crate::config::{
    DEFAULT_QUICK_ACCESS_SHORTCUT, MAX_ATTACHMENT_MAX_MB, MAX_CLIPBOARD_CLEAR_SECS,
    MAX_QUICK_UNLOCK_MAX_DAYS, MIN_ATTACHMENT_MAX_MB, MIN_CLIPBOARD_CLEAR_SECS,
    MIN_QUICK_UNLOCK_MAX_DAYS, SETTINGS_FILE_NAME,
};
use crate::error::{AppError, AppResult};
use crate::models::{AppSettings, AppSettingsPatch, VaultProfile};
use crate::state::AppState;

/// Maximum configurable auto-lock timeout in minutes (24 hours; 0 disables auto-lock).
pub const MAX_AUTO_LOCK_MINUTES: u64 = 1_440;
/// Maximum number of retained historical passwords per login item.
pub const MAX_PASSWORD_HISTORY_LIMIT: usize = 100;
/// Default display name for the auto-seeded vault profile.
pub const DEFAULT_PROFILE_NAME: &str = "Personal";
/// Default accent color for the auto-seeded vault profile.
pub const DEFAULT_PROFILE_COLOR: &str = "#6366f1";

/// Resolves the canonical `settings.json` path inside Tauri's `app_config_dir`.
pub fn settings_file_path(app: &AppHandle) -> AppResult<PathBuf> {
    let dir = app.path().app_config_dir().map_err(|_| AppError::IoError)?;
    Ok(dir.join(SETTINGS_FILE_NAME))
}

/// Clamps numeric bounds and normalizes default string fields in `AppSettings`.
pub fn sanitize_settings(settings: &mut AppSettings) {
    settings.auto_lock_minutes = settings.auto_lock_minutes.min(MAX_AUTO_LOCK_MINUTES);
    settings.clipboard_clear_seconds = settings
        .clipboard_clear_seconds
        .clamp(MIN_CLIPBOARD_CLEAR_SECS, MAX_CLIPBOARD_CLEAR_SECS);
    settings.password_history_limit = settings
        .password_history_limit
        .min(MAX_PASSWORD_HISTORY_LIMIT);
    settings.quick_unlock_max_days = settings
        .quick_unlock_max_days
        .clamp(MIN_QUICK_UNLOCK_MAX_DAYS, MAX_QUICK_UNLOCK_MAX_DAYS);
    settings.attachment_max_mb = settings
        .attachment_max_mb
        .clamp(MIN_ATTACHMENT_MAX_MB, MAX_ATTACHMENT_MAX_MB);
    let trimmed_shortcut = settings.quick_access_shortcut.trim();
    if trimmed_shortcut.is_empty() {
        settings.quick_access_shortcut = DEFAULT_QUICK_ACCESS_SHORTCUT.to_string();
    } else if trimmed_shortcut.len() != settings.quick_access_shortcut.len() {
        settings.quick_access_shortcut = trimmed_shortcut.to_string();
    }
    settings.update_repo = settings
        .update_repo
        .take()
        .and_then(|repo| crate::services::updater::validate_repo_slug(&repo).ok());
}

/// Backward-compatible alias for [`sanitize_settings`].
pub fn clamp_settings(settings: &mut AppSettings) {
    sanitize_settings(settings);
}

/// Applies a partial settings patch and sanitizes resulting bounds.
pub fn apply_settings_patch(current: &mut AppSettings, patch: AppSettingsPatch) {
    if let Some(recent_path) = patch.recent_vault_path {
        current.recent_vault_path = recent_path.and_then(|p| {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
    }
    if let Some(minutes) = patch.auto_lock_minutes {
        current.auto_lock_minutes = minutes;
    }
    if let Some(lock_on_minimize) = patch.lock_on_minimize {
        current.lock_on_minimize = lock_on_minimize;
    }
    if let Some(clear_secs) = patch.clipboard_clear_seconds {
        current.clipboard_clear_seconds = clear_secs;
    }
    if let Some(history_limit) = patch.password_history_limit {
        current.password_history_limit = history_limit;
    }
    if let Some(shortcut) = patch.quick_access_shortcut {
        current.quick_access_shortcut = shortcut;
    }
    if let Some(quick_unlock_enabled) = patch.quick_unlock_enabled {
        current.quick_unlock_enabled = quick_unlock_enabled;
    }
    if let Some(quick_unlock_max_days) = patch.quick_unlock_max_days {
        current.quick_unlock_max_days = quick_unlock_max_days;
    }
    if let Some(breach_check_enabled) = patch.breach_check_enabled {
        current.breach_check_enabled = breach_check_enabled;
    }
    if let Some(attachment_max_mb) = patch.attachment_max_mb {
        current.attachment_max_mb = attachment_max_mb;
    }
    if let Some(auto_start_sync_server) = patch.auto_start_sync_server {
        current.auto_start_sync_server = auto_start_sync_server;
    }
    if let Some(update_repo) = patch.update_repo {
        current.update_repo = update_repo.and_then(|repo| {
            let trimmed = repo.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
    }
    if let Some(auto_check_updates) = patch.auto_check_updates {
        current.auto_check_updates = auto_check_updates;
    }
    if let Some(fetch_site_icons) = patch.fetch_site_icons {
        current.fetch_site_icons = fetch_site_icons;
    }
    sanitize_settings(current);
}

/// Inserts a new vault profile or updates an existing one, preserving `last_opened_at`.
pub fn upsert_profile(
    settings: &mut AppSettings,
    id: Option<&str>,
    name: &str,
    path: &str,
    color: &str,
) -> AppResult<VaultProfile> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Profile name cannot be empty".to_string(),
        });
    }
    let trimmed_path = path.trim();
    if trimmed_path.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Profile path cannot be empty".to_string(),
        });
    }
    let trimmed_color = color.trim();
    let final_color = if trimmed_color.is_empty() {
        DEFAULT_PROFILE_COLOR
    } else {
        trimmed_color
    };

    if let Some(raw_id) = id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(existing) = settings.vault_profiles.iter_mut().find(|p| p.id == raw_id) {
            existing.name = trimmed_name.to_string();
            existing.path = trimmed_path.to_string();
            existing.color = final_color.to_string();
            return Ok(existing.clone());
        }
        let profile = VaultProfile {
            id: raw_id.to_string(),
            name: trimmed_name.to_string(),
            path: trimmed_path.to_string(),
            color: final_color.to_string(),
            last_opened_at: None,
        };
        settings.vault_profiles.push(profile.clone());
        return Ok(profile);
    }

    let profile = VaultProfile {
        id: Uuid::new_v4().to_string(),
        name: trimmed_name.to_string(),
        path: trimmed_path.to_string(),
        color: final_color.to_string(),
        last_opened_at: None,
    };
    settings.vault_profiles.push(profile.clone());
    Ok(profile)
}

/// Removes a vault profile by ID, returning `AppError::ProfileNotFound` if missing.
pub fn remove_profile(settings: &mut AppSettings, id: &str) -> AppResult<()> {
    let Some(pos) = settings.vault_profiles.iter().position(|p| p.id == id) else {
        return Err(AppError::ProfileNotFound);
    };
    settings.vault_profiles.remove(pos);
    Ok(())
}

/// Updates `last_opened_at` for the profile matching `path`, returning its profile ID if found.
pub fn touch_profile_opened(
    settings: &mut AppSettings,
    path: &str,
    now_unix: i64,
) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let profile = settings
        .vault_profiles
        .iter_mut()
        .find(|p| p.path.trim() == trimmed)?;
    profile.last_opened_at = Some(now_unix);
    Some(profile.id.clone())
}

/// Returns the profile ID matching `path`, if any.
pub fn active_profile_id(settings: &AppSettings, path: Option<&str>) -> Option<String> {
    let target = path.map(str::trim).filter(|s| !s.is_empty())?;
    settings
        .vault_profiles
        .iter()
        .find(|p| p.path.trim() == target)
        .map(|p| p.id.clone())
}

/// Loads `settings.json` from `path`, falling back to defaults if missing or invalid.
pub fn load_settings(path: &Path) -> AppSettings {
    let Ok(raw) = fs::read_to_string(path) else {
        return AppSettings::default();
    };
    let mut parsed = serde_json::from_str::<AppSettings>(&raw).unwrap_or_default();
    sanitize_settings(&mut parsed);
    if parsed.vault_profiles.is_empty() {
        if let Some(recent_path) = parsed
            .recent_vault_path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            parsed.vault_profiles.push(VaultProfile {
                id: Uuid::new_v4().to_string(),
                name: DEFAULT_PROFILE_NAME.to_string(),
                path: recent_path.to_string(),
                color: DEFAULT_PROFILE_COLOR.to_string(),
                last_opened_at: None,
            });
        }
    }
    parsed
}

/// Atomically writes `settings.json` (temp file + sync + rename) with `0o600` mode on Unix.
pub fn save_settings(path: &Path, settings: &AppSettings) -> AppResult<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;

    let json = serde_json::to_vec_pretty(settings).map_err(|_| AppError::SerializationError)?;
    let tmp_path = parent.join(format!(".{SETTINGS_FILE_NAME}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|_| AppError::IoError)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = file.metadata() {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = file.set_permissions(perms);
            }
        }

        file.write_all(&json).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        drop(file);
        fs::rename(&tmp_path, path).map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

/// Saves the current in-memory `AppState::settings` snapshot to `app_config_dir/settings.json`.
pub fn persist_state_settings(app: &AppHandle, state: &AppState) -> AppResult<()> {
    let snapshot = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .clone();
    let path = settings_file_path(app)?;
    save_settings(&path, &snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("zv-settings-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn save_load_and_patch_settings_round_trip() {
        let dir = TempDir::new();
        let file_path = dir.0.join(SETTINGS_FILE_NAME);

        // Missing file returns defaults.
        assert_eq!(load_settings(&file_path), AppSettings::default());

        let mut settings = AppSettings::default();
        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                recent_vault_path: Some(Some("  /home/u/v.vaultdb  ".to_string())),
                auto_lock_minutes: Some(9_999),
                lock_on_minimize: Some(true),
                clipboard_clear_seconds: Some(1),
                password_history_limit: Some(500),
                ..Default::default()
            },
        );
        assert_eq!(
            settings.recent_vault_path.as_deref(),
            Some("/home/u/v.vaultdb")
        );
        assert_eq!(settings.auto_lock_minutes, MAX_AUTO_LOCK_MINUTES);
        assert!(settings.lock_on_minimize);
        assert_eq!(settings.clipboard_clear_seconds, MIN_CLIPBOARD_CLEAR_SECS);
        assert_eq!(settings.password_history_limit, MAX_PASSWORD_HISTORY_LIMIT);

        save_settings(&file_path, &settings).expect("save settings");
        let loaded = load_settings(&file_path);
        assert_eq!(loaded.recent_vault_path, settings.recent_vault_path);
        assert_eq!(loaded.auto_lock_minutes, settings.auto_lock_minutes);
        assert_eq!(loaded.lock_on_minimize, settings.lock_on_minimize);
        assert_eq!(
            loaded.clipboard_clear_seconds,
            settings.clipboard_clear_seconds
        );
        assert_eq!(
            loaded.password_history_limit,
            settings.password_history_limit
        );
        assert_eq!(loaded.vault_profiles.len(), 1);
        assert_eq!(loaded.vault_profiles[0].name, DEFAULT_PROFILE_NAME);
        assert_eq!(loaded.vault_profiles[0].color, DEFAULT_PROFILE_COLOR);
        assert_eq!(loaded.vault_profiles[0].path, "/home/u/v.vaultdb");

        // Saving with an existing profile preserves it across reload without re-seeding.
        save_settings(&file_path, &loaded).expect("resave settings with profile");
        assert_eq!(load_settings(&file_path), loaded);

        // Explicit null clears recent_vault_path while omitted fields stay untouched.
        let mut updated = loaded;
        apply_settings_patch(
            &mut updated,
            AppSettingsPatch {
                recent_vault_path: Some(None),
                ..Default::default()
            },
        );
        assert_eq!(updated.recent_vault_path, None);
        assert!(updated.lock_on_minimize);
        assert_eq!(updated.clipboard_clear_seconds, MIN_CLIPBOARD_CLEAR_SECS);
    }

    #[test]
    fn v01_settings_json_loads_with_defaults_and_seeds_personal_profile() {
        let dir = TempDir::new();
        let file_path = dir.0.join(SETTINGS_FILE_NAME);
        let v01_json = r#"{
            "recentVaultPath": "/home/alice/personal.vaultdb",
            "autoLockMinutes": 10,
            "lockOnMinimize": true,
            "clipboardClearSeconds": 30,
            "passwordHistoryLimit": 15
        }"#;
        fs::write(&file_path, v01_json).expect("write v0.1 json");

        let loaded = load_settings(&file_path);
        assert_eq!(
            loaded.recent_vault_path.as_deref(),
            Some("/home/alice/personal.vaultdb")
        );
        assert_eq!(loaded.quick_access_shortcut, DEFAULT_QUICK_ACCESS_SHORTCUT);
        assert!(!loaded.quick_unlock_enabled);
        assert_eq!(loaded.quick_unlock_max_days, 7);
        assert_eq!(loaded.vault_profiles.len(), 1);
        assert_eq!(loaded.vault_profiles[0].name, "Personal");
        assert_eq!(loaded.vault_profiles[0].color, "#6366f1");
        assert_eq!(
            loaded.vault_profiles[0].path,
            "/home/alice/personal.vaultdb"
        );
        assert_eq!(loaded.vault_profiles[0].last_opened_at, None);
    }

    #[test]
    fn sanitize_settings_clamps_quick_unlock_and_restores_empty_shortcut() {
        let mut settings = AppSettings {
            quick_unlock_max_days: 0,
            quick_access_shortcut: "   ".to_string(),
            ..Default::default()
        };
        sanitize_settings(&mut settings);
        assert_eq!(settings.quick_unlock_max_days, MIN_QUICK_UNLOCK_MAX_DAYS);
        assert_eq!(
            settings.quick_access_shortcut,
            DEFAULT_QUICK_ACCESS_SHORTCUT
        );

        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                quick_unlock_enabled: Some(true),
                quick_unlock_max_days: Some(999),
                quick_access_shortcut: Some("  Ctrl+Alt+V  ".to_string()),
                ..Default::default()
            },
        );
        assert!(settings.quick_unlock_enabled);
        assert_eq!(settings.quick_unlock_max_days, MAX_QUICK_UNLOCK_MAX_DAYS);
        assert_eq!(settings.quick_access_shortcut, "Ctrl+Alt+V");

        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                quick_access_shortcut: Some(String::new()),
                ..Default::default()
            },
        );
        assert_eq!(
            settings.quick_access_shortcut,
            DEFAULT_QUICK_ACCESS_SHORTCUT
        );
    }

    #[test]
    fn profile_upsert_rename_touch_active_and_remove() {
        let mut settings = AppSettings::default();

        // Validation rejects empty name or path.
        assert!(matches!(
            upsert_profile(&mut settings, None, "  ", "/a.vaultdb", "#111111"),
            Err(AppError::InvalidInput { .. })
        ));
        assert!(matches!(
            upsert_profile(&mut settings, None, "Work", "   ", "#111111"),
            Err(AppError::InvalidInput { .. })
        ));

        let work = upsert_profile(
            &mut settings,
            None,
            "  Work  ",
            "  /vaults/work.vaultdb  ",
            "#10b981",
        )
        .expect("create profile");
        assert!(!work.id.is_empty());
        assert_eq!(work.name, "Work");
        assert_eq!(work.path, "/vaults/work.vaultdb");
        assert_eq!(work.color, "#10b981");
        assert_eq!(work.last_opened_at, None);

        // Touch opened updates last_opened_at and returns ID.
        let touched = touch_profile_opened(&mut settings, "/vaults/work.vaultdb", 1_700_000_123);
        assert_eq!(touched.as_deref(), Some(work.id.as_str()));
        assert_eq!(
            touch_profile_opened(&mut settings, "/vaults/missing.vaultdb", 1_700_000_999),
            None
        );

        // Active profile lookup matches trimmed path.
        assert_eq!(
            active_profile_id(&settings, Some(" /vaults/work.vaultdb ")).as_deref(),
            Some(work.id.as_str())
        );
        assert_eq!(active_profile_id(&settings, None), None);

        // Updating existing profile preserves last_opened_at.
        let renamed = upsert_profile(
            &mut settings,
            Some(&work.id),
            "Office",
            "/vaults/office.vaultdb",
            "",
        )
        .expect("rename profile");
        assert_eq!(renamed.id, work.id);
        assert_eq!(renamed.name, "Office");
        assert_eq!(renamed.path, "/vaults/office.vaultdb");
        assert_eq!(renamed.color, DEFAULT_PROFILE_COLOR);
        assert_eq!(renamed.last_opened_at, Some(1_700_000_123));
        assert_eq!(settings.vault_profiles.len(), 1);

        // Remove missing returns ProfileNotFound.
        assert!(matches!(
            remove_profile(&mut settings, "does-not-exist"),
            Err(AppError::ProfileNotFound)
        ));

        // Remove existing succeeds.
        remove_profile(&mut settings, &work.id).expect("remove profile");
        assert!(settings.vault_profiles.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn saved_settings_file_uses_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new();
        let file_path = dir.0.join(SETTINGS_FILE_NAME);
        save_settings(&file_path, &AppSettings::default()).expect("save settings");

        let mode = fs::metadata(&file_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn sanitize_and_patch_v05_breach_check_and_attachment_limit() {
        let mut settings = AppSettings {
            attachment_max_mb: 0,
            ..Default::default()
        };
        sanitize_settings(&mut settings);
        assert_eq!(settings.attachment_max_mb, MIN_ATTACHMENT_MAX_MB);
        assert!(!settings.breach_check_enabled);

        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                breach_check_enabled: Some(true),
                attachment_max_mb: Some(999),
                ..Default::default()
            },
        );
        assert!(settings.breach_check_enabled);
        assert_eq!(settings.attachment_max_mb, MAX_ATTACHMENT_MAX_MB);

        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                breach_check_enabled: Some(false),
                attachment_max_mb: Some(15),
                ..Default::default()
            },
        );
        assert!(!settings.breach_check_enabled);
        assert_eq!(settings.attachment_max_mb, 15);
    }

    #[test]
    fn auto_start_sync_server_defaults_true_patches_false_and_loads_legacy_json() {
        let defaults = AppSettings::default();
        assert!(defaults.auto_start_sync_server);
        assert!(!defaults.lock_on_minimize);

        // Legacy JSON without autoStartSyncServer deserializes with true.
        let legacy_json = r#"{
            "recentVaultPath": "/home/alice/legacy.vaultdb",
            "autoLockMinutes": 5,
            "lockOnMinimize": false,
            "clipboardClearSeconds": 25,
            "passwordHistoryLimit": 20
        }"#;
        let legacy: AppSettings = serde_json::from_str(legacy_json).expect("parse legacy json");
        assert!(legacy.auto_start_sync_server);
        assert!(!legacy.lock_on_minimize);

        // Patching auto_start_sync_server to false persists and reloads cleanly.
        let dir = TempDir::new();
        let file_path = dir.0.join(SETTINGS_FILE_NAME);
        let mut settings = legacy;
        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                auto_start_sync_server: Some(false),
                ..Default::default()
            },
        );
        assert!(!settings.auto_start_sync_server);

        save_settings(&file_path, &settings).expect("save patched settings");
        let reloaded = load_settings(&file_path);
        assert!(!reloaded.auto_start_sync_server);

        // Omitted field in patch leaves existing value untouched.
        let mut unchanged = reloaded;
        apply_settings_patch(&mut unchanged, AppSettingsPatch::default());
        assert!(!unchanged.auto_start_sync_server);

        // Patching back to true works.
        apply_settings_patch(
            &mut unchanged,
            AppSettingsPatch {
                auto_start_sync_server: Some(true),
                ..Default::default()
            },
        );
        assert!(unchanged.auto_start_sync_server);
    }

    #[test]
    fn updater_settings_default_opt_in_and_validate_repo_slug() {
        let defaults = AppSettings::default();
        assert_eq!(defaults.update_repo, None);
        assert!(!defaults.auto_check_updates);

        let mut settings = defaults;
        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                update_repo: Some(Some("  octocat/ZeroVault  ".to_string())),
                auto_check_updates: Some(true),
                ..Default::default()
            },
        );
        assert_eq!(settings.update_repo.as_deref(), Some("octocat/ZeroVault"));
        assert!(settings.auto_check_updates);

        // Omitted patch keeps update_repo intact.
        apply_settings_patch(&mut settings, AppSettingsPatch::default());
        assert_eq!(settings.update_repo.as_deref(), Some("octocat/ZeroVault"));
        assert!(settings.auto_check_updates);

        // Invalid repo slug is sanitized to None.
        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                update_repo: Some(Some("https://evil.example/a/b".to_string())),
                ..Default::default()
            },
        );
        assert_eq!(settings.update_repo, None);

        // Explicit null clears update_repo.
        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                update_repo: Some(Some("alice/my-repo_1.0".to_string())),
                ..Default::default()
            },
        );
        assert_eq!(settings.update_repo.as_deref(), Some("alice/my-repo_1.0"));
        apply_settings_patch(
            &mut settings,
            AppSettingsPatch {
                update_repo: Some(None),
                auto_check_updates: Some(false),
                ..Default::default()
            },
        );
        assert_eq!(settings.update_repo, None);
        assert!(!settings.auto_check_updates);
    }
}
