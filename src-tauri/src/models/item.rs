use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::attachment::AttachmentMeta;
use super::passkey::PasskeyCredential;
use super::vault::PasswordStrength;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum UrlMatchMode {
    #[default]
    BaseDomain,
    ExactHost,
    ExactOrigin,
    Regex,
    Never,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAppBinding {
    pub package_name: String,
    pub sha256_cert_fingerprint: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ItemKind {
    #[default]
    Login,
    Note,
    Card,
    Identity,
    Wifi,
    License,
    SshKey,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
#[serde(rename_all = "camelCase")]
pub struct CustomField {
    pub id: String,
    pub label: String,
    pub value: String,
    pub hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct PasswordHistoryEntry {
    pub password: String,
    pub changed_at: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TotpAlgorithm {
    SHA1,
    SHA256,
    SHA512,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct TotpConfig {
    pub secret: String,
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
}

/// Decrypted JSON payload stored encrypted inside `items.encrypted_payload`.
///
/// NOTE: Derives `Zeroize` (not `ZeroizeOnDrop`) so `..Default::default()` struct update
/// syntax remains usable across the codebase; child secret structs (`TotpConfig`,
/// `PasswordHistoryEntry`, `CustomField`, `PasskeyCredential`) implement `ZeroizeOnDrop`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, Zeroize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItemPayload {
    #[zeroize(skip)]
    pub kind: ItemKind,
    pub title: String,
    pub favorite: bool,
    pub folder_id: Option<String>,
    pub tags: Vec<String>,
    pub notes: String,
    pub custom_fields: Vec<CustomField>,

    // Common optional v0.2 fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_type_sequence: Option<String>,
    /// ISO date string (`YYYY-MM-DD`) for optional expiry reminders.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,

    // Login-only fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_updated_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_history: Option<Vec<PasswordHistoryEntry>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub urls: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<TotpConfig>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_match_mode: Option<UrlMatchMode>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub android_apps: Option<Vec<AndroidAppBinding>>,

    // Card-only fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,

    // Identity-only fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub birth_date: Option<String>,

    // Wi-Fi-only fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_password: Option<String>,
    /// `"WPA3" | "WPA2" | "WEP" | "nopass"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_security: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_hidden: Option<bool>,

    // License-only fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub licensed_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purchase_date: Option<String>,

    // SSH Key-only fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_private_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_type: Option<String>,

    // Passkeys & encrypted attachments (v0.5)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<Vec<PasskeyCredential>>,
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Vec<AttachmentMeta>>,
}

/// Lightweight summary kept in the list view (never includes passwords, CVVs, or PINs).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultItemSummary {
    pub id: String,
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: Option<String>,
    pub favorite: bool,
    pub folder_id: Option<String>,
    pub tags: Vec<String>,
    pub has_totp: bool,
    pub primary_url: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
    #[serde(default)]
    pub passkey_count: usize,
    #[serde(default)]
    pub attachment_count: usize,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

/// Full decrypted item returned only when inspecting or editing a single record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VaultItemDetail {
    pub id: String,
    pub payload: VaultItemPayload,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ParsedTotpInput {
    pub secret: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period: u32,
    pub issuer: Option<String>,
    pub account_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub numbers: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PassphraseOptions {
    pub words: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct GeneratedSecret {
    pub value: String,
    pub entropy_bits: f64,
    pub strength: PasswordStrength,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AutoTypeStatus {
    pub available: bool,
    pub backend: String,
    pub session_type: String,
    pub warning: Option<String>,
    #[serde(default)]
    pub can_auto_install: bool,
    #[serde(default)]
    pub install_command: Option<String>,
    #[serde(default)]
    pub distro_family: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ExpiryStatus {
    Expired,
    ExpiringSoon,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExpiringItem {
    pub id: String,
    pub title: String,
    pub kind: ItemKind,
    pub expires_at: String,
    pub days_remaining: i64,
    pub status: ExpiryStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WifiQrSvg {
    pub ssid: String,
    pub svg: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_item_payload_serde_round_trip_camel_case() {
        let payload = VaultItemPayload {
            kind: ItemKind::Login,
            title: "Example".to_string(),
            favorite: true,
            folder_id: Some("folder-1".to_string()),
            tags: vec!["work".to_string()],
            notes: "Test note".to_string(),
            custom_fields: vec![CustomField {
                id: "cf-1".to_string(),
                label: "Recovery".to_string(),
                value: "alpha-beta".to_string(),
                hidden: true,
            }],
            username: Some("alice@example.com".to_string()),
            password: Some("S3cur3!Passphrase".to_string()),
            password_updated_at: Some(1_700_000_000),
            password_history: Some(vec![PasswordHistoryEntry {
                password: "OldPassword!1".to_string(),
                changed_at: 1_699_000_000,
            }]),
            urls: Some(vec!["https://example.com".to_string()]),
            totp: Some(TotpConfig {
                secret: "JBSWY3DPEHPK3PXP".to_string(),
                algorithm: TotpAlgorithm::SHA1,
                digits: 6,
                period: 30,
                issuer: Some("Example".to_string()),
            }),
            cardholder: None,
            card_number: None,
            exp_month: None,
            exp_year: None,
            cvv: None,
            pin: None,
            ..Default::default()
        };

        let json = serde_json::to_value(&payload).expect("serialize VaultItemPayload");
        assert_eq!(
            json.get("folderId").and_then(|v| v.as_str()),
            Some("folder-1")
        );
        assert!(json.get("customFields").is_some());
        assert!(json.get("passwordUpdatedAt").is_some());
        assert!(json.get("passwordHistory").is_some());
        assert_eq!(
            json.get("totp")
                .and_then(|t| t.get("algorithm"))
                .and_then(|a| a.as_str()),
            Some("SHA1")
        );
        // Card-only fields omitted when None
        assert!(json.get("cardNumber").is_none());

        let decoded: VaultItemPayload =
            serde_json::from_value(json).expect("deserialize VaultItemPayload");
        assert_eq!(decoded, payload);
    }
}
