use serde::{Deserialize, Serialize};

use super::item::VaultItemPayload;

/// Kind of replicated vault entity.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "camelCase")]
pub enum SyncEntityType {
    Item,
    Folder,
}

impl SyncEntityType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Item => "item",
            Self::Folder => "folder",
        }
    }

    pub fn from_db_str(value: &str) -> Option<Self> {
        match value {
            "item" => Some(Self::Item),
            "folder" => Some(Self::Folder),
            _ => None,
        }
    }
}

/// Encrypted delta record exchanged between peers or stored in a cloud dropbox folder.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncRecord {
    pub entity_type: SyncEntityType,
    pub entity_id: String,
    pub encrypted_payload_b64: String,
    pub nonce_b64: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    pub rev: i64,
    pub last_modified_by: String,
}

/// Public metadata for a paired synchronization peer (never contains auth token hashes).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncPeerInfo {
    pub peer_id: String,
    pub name: String,
    pub address: String,
    pub tls_fingerprint: String,
    pub last_pulled_rev: i64,
    pub last_pushed_rev: i64,
    pub last_synced_at: Option<i64>,
    #[serde(default)]
    pub can_initiate_sync: bool,
}

/// Decrypted side-by-side detail for resolving a synchronization conflict.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncConflictDetail {
    pub id: String,
    pub entity_type: SyncEntityType,
    pub entity_id: String,
    pub remote_peer_id: String,
    pub local_title: Option<String>,
    pub remote_title: Option<String>,
    pub local_payload: Option<VaultItemPayload>,
    pub remote_payload: Option<VaultItemPayload>,
    pub local_folder_name: Option<String>,
    pub remote_folder_name: Option<String>,
    pub local_updated_at: Option<i64>,
    pub remote_updated_at: i64,
    pub remote_deleted_at: Option<i64>,
    pub detected_at: i64,
}

/// User-selected strategy to resolve a stored sync conflict.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ConflictResolution {
    KeepLocal,
    KeepRemote,
    KeepBoth,
}

/// Ephemeral pairing payload rendered as a QR code for linking a new peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairingInfo {
    pub address: String,
    pub fingerprint: String,
    pub token: String,
    pub expires_at: i64,
    pub qr_svg: String,
    pub pairing_uri: String,
}

/// Live status of the embedded HTTPS sync server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncServerStatus {
    pub running: bool,
    pub bind_address: String,
    pub addresses: Vec<String>,
    pub fingerprint: Option<String>,
    pub port: u16,
}

/// Outcome summary returned after a sync cycle completes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncSummary {
    pub pulled: usize,
    pub pushed: usize,
    pub conflicts_detected: usize,
    pub synced_at: i64,
}

/// Configuration for optional "dumb dropbox" folder or WebDAV delta sync.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SyncFolderConfig {
    pub enabled: bool,
    pub folder_path: Option<String>,
    pub webdav_url: Option<String>,
    pub webdav_username: Option<String>,
}

/// Local OS firewall status relevant to incoming LAN sync traffic.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LanFirewallStatus {
    pub active_firewall: Option<String>,
    pub port: u16,
    pub suggested_command: Option<String>,
}
