use serde::{Deserialize, Deserializer, Serialize};

use crate::config::{
    DEFAULT_ATTACHMENT_MAX_MB, DEFAULT_AUTO_LOCK_MINUTES, DEFAULT_CLIPBOARD_CLEAR_SECS,
    DEFAULT_LOCK_ON_MINIMIZE, DEFAULT_PASSWORD_HISTORY_LIMIT, DEFAULT_QUICK_ACCESS_SHORTCUT,
    DEFAULT_QUICK_UNLOCK_MAX_DAYS, DEFAULT_SYNC_PORT,
};
use crate::models::{AuthorizedExtension, SyncFolderConfig};

fn default_quick_access_shortcut() -> String {
    DEFAULT_QUICK_ACCESS_SHORTCUT.to_string()
}

fn default_quick_unlock_max_days() -> u64 {
    DEFAULT_QUICK_UNLOCK_MAX_DAYS
}

fn default_sync_port() -> u16 {
    DEFAULT_SYNC_PORT
}

fn default_auto_start_sync_server() -> bool {
    true
}

fn default_attachment_max_mb() -> u64 {
    DEFAULT_ATTACHMENT_MAX_MB
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultProfile {
    pub id: String,
    pub name: String,
    pub path: String,
    pub color: String,
    pub last_opened_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub recent_vault_path: Option<String>,
    pub auto_lock_minutes: u64,
    pub lock_on_minimize: bool,
    pub clipboard_clear_seconds: u64,
    pub password_history_limit: usize,
    #[serde(default = "default_quick_access_shortcut")]
    pub quick_access_shortcut: String,
    #[serde(default)]
    pub quick_unlock_enabled: bool,
    #[serde(default = "default_quick_unlock_max_days")]
    pub quick_unlock_max_days: u64,
    #[serde(default)]
    pub vault_profiles: Vec<VaultProfile>,
    #[serde(default)]
    pub sync_folder: SyncFolderConfig,
    #[serde(default = "default_sync_port")]
    pub sync_port: u16,
    #[serde(default = "default_auto_start_sync_server")]
    pub auto_start_sync_server: bool,
    #[serde(default)]
    pub authorized_extensions: Vec<AuthorizedExtension>,
    #[serde(default)]
    pub allowed_chromium_extension_ids: Vec<String>,
    #[serde(default)]
    pub breach_check_enabled: bool,
    #[serde(default = "default_attachment_max_mb")]
    pub attachment_max_mb: u64,
    #[serde(default)]
    pub update_repo: Option<String>,
    #[serde(default)]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub fetch_site_icons: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            recent_vault_path: None,
            auto_lock_minutes: DEFAULT_AUTO_LOCK_MINUTES,
            lock_on_minimize: DEFAULT_LOCK_ON_MINIMIZE,
            clipboard_clear_seconds: DEFAULT_CLIPBOARD_CLEAR_SECS,
            password_history_limit: DEFAULT_PASSWORD_HISTORY_LIMIT,
            quick_access_shortcut: default_quick_access_shortcut(),
            quick_unlock_enabled: false,
            quick_unlock_max_days: default_quick_unlock_max_days(),
            vault_profiles: Vec::new(),
            sync_folder: SyncFolderConfig::default(),
            sync_port: default_sync_port(),
            auto_start_sync_server: default_auto_start_sync_server(),
            authorized_extensions: Vec::new(),
            allowed_chromium_extension_ids: Vec::new(),
            breach_check_enabled: false,
            attachment_max_mb: default_attachment_max_mb(),
            update_repo: None,
            auto_check_updates: false,
            fetch_site_icons: false,
        }
    }
}

/// Custom deserializer that distinguishes an omitted field (`None`),
/// an explicit JSON `null` (`Some(None)`), and a string value (`Some(Some(s))`).
fn deserialize_optional_nullable<'de, D>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Some(Option::deserialize(deserializer)?))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppSettingsPatch {
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub recent_vault_path: Option<Option<String>>,
    #[serde(default)]
    pub auto_lock_minutes: Option<u64>,
    #[serde(default)]
    pub lock_on_minimize: Option<bool>,
    #[serde(default)]
    pub clipboard_clear_seconds: Option<u64>,
    #[serde(default)]
    pub password_history_limit: Option<usize>,
    #[serde(default)]
    pub quick_access_shortcut: Option<String>,
    #[serde(default)]
    pub quick_unlock_enabled: Option<bool>,
    #[serde(default)]
    pub quick_unlock_max_days: Option<u64>,
    #[serde(default)]
    pub sync_port: Option<u16>,
    #[serde(default)]
    pub auto_start_sync_server: Option<bool>,
    #[serde(default)]
    pub breach_check_enabled: Option<bool>,
    #[serde(default)]
    pub attachment_max_mb: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_optional_nullable")]
    pub update_repo: Option<Option<String>>,
    #[serde(default)]
    pub auto_check_updates: Option<bool>,
    #[serde(default)]
    pub fetch_site_icons: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_patch_distinguishes_omitted_null_and_string() {
        let omitted: AppSettingsPatch =
            serde_json::from_str(r#"{"autoLockMinutes": 10}"#).expect("parse omitted");
        assert_eq!(omitted.recent_vault_path, None);
        assert_eq!(omitted.auto_lock_minutes, Some(10));

        let explicit_null: AppSettingsPatch =
            serde_json::from_str(r#"{"recentVaultPath": null}"#).expect("parse null");
        assert_eq!(explicit_null.recent_vault_path, Some(None));

        let with_path: AppSettingsPatch =
            serde_json::from_str(r#"{"recentVaultPath": "/tmp/my.vaultdb"}"#).expect("parse path");
        assert_eq!(
            with_path.recent_vault_path,
            Some(Some("/tmp/my.vaultdb".to_string()))
        );
    }
}
