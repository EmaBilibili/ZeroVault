use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultStatus {
    pub has_vault: bool,
    pub vault_path: Option<String>,
    pub unlocked: bool,
    pub item_count: usize,
    pub retry_after_secs: u64,
    #[serde(default)]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub quick_unlock_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QuickUnlockStatus {
    pub supported: bool,
    pub enabled: bool,
    pub available_for_current_vault: bool,
    pub max_days: u64,
    pub expires_at_unix: Option<i64>,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ShortcutStatus {
    pub shortcut: String,
    pub registered: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum VaultLockReason {
    Manual,
    Inactivity,
    Tray,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultLockedEvent {
    pub reason: VaultLockReason,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasswordStrength {
    pub score: u8,
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
    pub crack_time_display: String,
}
