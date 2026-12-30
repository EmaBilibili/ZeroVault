//! Passkey (WebAuthn / FIDO2) credential and ceremony models (`v0.5`).

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PasskeyAlgorithm {
    #[default]
    Es256,
    Ed25519,
}

/// Full passkey credential stored inside an item's encrypted vault payload.
///
/// The custom `Debug` implementation redacts `private_key_pkcs8_b64url` to avoid
/// accidental key disclosure in diagnostics. `Zeroize`/`ZeroizeOnDrop` clear key
/// material and metadata buffers from RAM on drop.
///
/// NOTE: Do NOT add `#[serde(skip_serializing)]` on `private_key_pkcs8_b64url` because
/// `VaultItemPayload` is serialized to encrypted SQLite and CXF exports. WebView IPC
/// commands strip it explicitly via `redact_private_key()` / `redact_passkey_private_keys()`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyCredential {
    pub id: String,
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_id_b64url: String,
    pub user_name: String,
    pub user_display_name: String,
    #[zeroize(skip)]
    pub algorithm: PasskeyAlgorithm,
    pub private_key_pkcs8_b64url: String,
    pub public_key_spki_b64url: String,
    pub sign_count: u32,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

impl PasskeyCredential {
    /// Zeroizes and clears `private_key_pkcs8_b64url` before returning over WebView IPC.
    pub fn redact_private_key(&mut self) {
        self.private_key_pkcs8_b64url.zeroize();
    }
}

impl fmt::Debug for PasskeyCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyCredential")
            .field("id", &self.id)
            .field("credential_id_b64url", &self.credential_id_b64url)
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field("user_id_b64url", &self.user_id_b64url)
            .field("user_name", &self.user_name)
            .field("user_display_name", &self.user_display_name)
            .field("algorithm", &self.algorithm)
            .field("private_key_pkcs8_b64url", &"[REDACTED]")
            .field("public_key_spki_b64url", &self.public_key_spki_b64url)
            .field("sign_count", &self.sign_count)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

/// Safe list-view summary for a passkey credential (never exposes private key material).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasskeySummary {
    pub id: String,
    pub item_id: String,
    pub item_title: String,
    pub credential_id_b64url: String,
    pub rp_id: String,
    pub user_name: String,
    pub algorithm: PasskeyAlgorithm,
    pub sign_count: u32,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingPasskeyRequest {
    pub request_id: String,
    pub kind: String,
    pub rp_id: String,
    pub origin: String,
    pub user_name: Option<String>,
    pub matching_item_ids: Vec<String>,
    pub requested_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WebAuthnCreateResult {
    pub id: String,
    pub raw_id_b64url: String,
    pub client_data_json_b64url: String,
    pub attestation_object_b64url: String,
    pub public_key_spki_b64url: String,
    pub algorithm: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WebAuthnGetResult {
    pub id: String,
    pub raw_id_b64url: String,
    pub client_data_json_b64url: String,
    pub authenticator_data_b64url: String,
    pub signature_b64url: String,
    pub user_handle_b64url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CxfImportResult {
    pub imported_count: usize,
    pub skipped_count: usize,
}
