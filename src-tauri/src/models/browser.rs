use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedExtension {
    pub id: String,
    pub browser_name: String,
    pub extension_id: String,
    pub token_hash: String,
    pub approved_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingPairingRequest {
    pub request_id: String,
    pub browser_name: String,
    pub extension_id: String,
    pub verification_code: String,
    pub requested_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BrowserInstallTarget {
    pub browser: String,
    pub installed: bool,
    pub manifest_path: String,
    pub manifest_written: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NmhBridgeStatus {
    pub running: bool,
    pub socket_path: String,
    pub nmh_binary_path: String,
    pub nmh_binary_exists: bool,
    pub browsers: Vec<BrowserInstallTarget>,
    pub authorized_extensions: Vec<AuthorizedExtension>,
    pub pending_requests: Vec<PendingPairingRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAutofillQuery {
    pub package_name: String,
    pub sha256_cert_fingerprint: String,
    pub web_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAutofillCandidate {
    pub id: String,
    pub title: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub has_totp: bool,
}
