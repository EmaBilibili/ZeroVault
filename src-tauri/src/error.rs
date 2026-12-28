use serde::{Serialize, Serializer};
use thiserror::Error;

/// Structured IPC error serialized strictly as `{ code, message }`.
///
/// Security invariant: variants and messages MUST NEVER contain secrets,
/// master passwords, vault keys, TOTP seeds, decrypted payloads, or raw SQL data.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("Feature not yet implemented: {feature}")]
    NotImplemented { feature: &'static str },

    #[error("Vault is locked")]
    VaultLocked,

    #[error("A vault already exists at the specified path")]
    VaultAlreadyExists,

    #[error("Vault file was not found")]
    VaultNotFound,

    #[error("Invalid master password")]
    InvalidMasterPassword,

    #[error("Too many failed attempts; retry in {retry_after_secs} seconds")]
    RateLimited { retry_after_secs: u64 },

    #[error("Cryptographic operation failed")]
    CryptoFailure,

    #[error("Vault file is corrupted or tampered with")]
    CorruptedVault,

    #[error("Database operation failed")]
    Database,

    #[error("Item not found")]
    ItemNotFound,

    #[error("Folder not found")]
    FolderNotFound,

    #[error("{message}")]
    InvalidInput { message: String },

    #[error("URL is invalid or uses an unsupported scheme")]
    InvalidUrl,

    #[error("Invalid TOTP configuration or QR input")]
    InvalidTotp,

    #[error("Import failed: {message}")]
    ImportError { message: String },

    #[error("Backup operation failed: {message}")]
    BackupError { message: String },

    #[error("Clipboard operation failed")]
    ClipboardError,

    #[error("File system operation failed")]
    IoError,

    #[error("Data serialization failed")]
    SerializationError,

    #[error("Auto-Type is unavailable: {message}")]
    AutoTypeUnavailable { message: String },

    #[error("Auto-Type failed: {message}")]
    AutoTypeFailed { message: String },

    #[error("OS keyring is unavailable: {message}")]
    KeyringUnavailable { message: String },

    #[error("Quick unlock has expired; enter your master password")]
    QuickUnlockExpired,

    #[error("Vault profile not found")]
    ProfileNotFound,

    #[error("Sync error: {message}")]
    SyncError { message: String },

    #[error("TLS certificate fingerprint mismatch")]
    TlsPinMismatch,

    #[error("Invalid or expired pairing token")]
    PairingInvalid,

    #[error("Vault ID does not match the remote peer")]
    VaultIdMismatch,

    #[error("Sync conflict not found")]
    ConflictNotFound,

    #[error("Browser extension is not authorized")]
    ExtensionUnauthorized,

    #[error("Browser extension pairing is pending approval")]
    ExtensionPairingPending {
        request_id: String,
        verification_code: String,
    },

    #[error("Native messaging error: {message}")]
    NativeMessagingError { message: String },

    #[error("Passkey error: {message}")]
    PasskeyError { message: String },

    #[error("Passkey request was rejected")]
    PasskeyRejected,

    #[error("Attachment exceeds maximum allowed size of {max_mb} MB")]
    AttachmentTooLarge { max_mb: u64 },

    #[error("Attachment not found")]
    AttachmentNotFound,

    #[error("Breach check is disabled")]
    BreachCheckDisabled,

    #[error("Breach check failed: {message}")]
    BreachCheckFailed { message: String },
}

impl AppError {
    pub fn not_implemented(feature: &'static str) -> Self {
        Self::NotImplemented { feature }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::NotImplemented { .. } => "NOT_IMPLEMENTED",
            Self::VaultLocked => "VAULT_LOCKED",
            Self::VaultAlreadyExists => "VAULT_ALREADY_EXISTS",
            Self::VaultNotFound => "VAULT_NOT_FOUND",
            Self::InvalidMasterPassword => "INVALID_MASTER_PASSWORD",
            Self::RateLimited { .. } => "RATE_LIMITED",
            Self::CryptoFailure => "CRYPTO_FAILURE",
            Self::CorruptedVault => "CORRUPTED_VAULT",
            Self::Database => "DATABASE_ERROR",
            Self::ItemNotFound => "ITEM_NOT_FOUND",
            Self::FolderNotFound => "FOLDER_NOT_FOUND",
            Self::InvalidInput { .. } => "INVALID_INPUT",
            Self::InvalidUrl => "INVALID_URL",
            Self::InvalidTotp => "INVALID_TOTP",
            Self::ImportError { .. } => "IMPORT_ERROR",
            Self::BackupError { .. } => "BACKUP_ERROR",
            Self::ClipboardError => "CLIPBOARD_ERROR",
            Self::IoError => "IO_ERROR",
            Self::SerializationError => "SERIALIZATION_ERROR",
            Self::AutoTypeUnavailable { .. } => "AUTO_TYPE_UNAVAILABLE",
            Self::AutoTypeFailed { .. } => "AUTO_TYPE_FAILED",
            Self::KeyringUnavailable { .. } => "KEYRING_UNAVAILABLE",
            Self::QuickUnlockExpired => "QUICK_UNLOCK_EXPIRED",
            Self::ProfileNotFound => "PROFILE_NOT_FOUND",
            Self::SyncError { .. } => "SYNC_ERROR",
            Self::TlsPinMismatch => "TLS_PIN_MISMATCH",
            Self::PairingInvalid => "PAIRING_INVALID",
            Self::VaultIdMismatch => "VAULT_ID_MISMATCH",
            Self::ConflictNotFound => "CONFLICT_NOT_FOUND",
            Self::ExtensionUnauthorized => "EXTENSION_UNAUTHORIZED",
            Self::ExtensionPairingPending { .. } => "EXTENSION_PAIRING_PENDING",
            Self::NativeMessagingError { .. } => "NATIVE_MESSAGING_ERROR",
            Self::PasskeyError { .. } => "PASSKEY_ERROR",
            Self::PasskeyRejected => "PASSKEY_REJECTED",
            Self::AttachmentTooLarge { .. } => "ATTACHMENT_TOO_LARGE",
            Self::AttachmentNotFound => "ATTACHMENT_NOT_FOUND",
            Self::BreachCheckDisabled => "BREACH_CHECK_DISABLED",
            Self::BreachCheckFailed { .. } => "BREACH_CHECK_FAILED",
        }
    }
}

#[derive(Serialize)]
struct SerializedAppError<'a> {
    code: &'static str,
    message: &'a str,
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let message = self.to_string();
        SerializedAppError {
            code: self.code(),
            message: &message,
        }
        .serialize(serializer)
    }
}

pub type AppResult<T> = Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_error_serializes_to_code_and_message() {
        let err = AppError::InvalidMasterPassword;
        let value = serde_json::to_value(&err).expect("serialize AppError");
        assert_eq!(
            value.get("code").and_then(|v| v.as_str()),
            Some("INVALID_MASTER_PASSWORD")
        );
        assert_eq!(
            value.get("message").and_then(|v| v.as_str()),
            Some("Invalid master password")
        );
        assert_eq!(value.as_object().map(|m| m.len()), Some(2));
    }

    #[test]
    fn not_implemented_serializes_expected_shape() {
        let err = AppError::not_implemented("unlock_vault");
        let value = serde_json::to_value(&err).expect("serialize AppError");
        assert_eq!(
            value.get("code").and_then(|v| v.as_str()),
            Some("NOT_IMPLEMENTED")
        );
        assert!(value
            .get("message")
            .and_then(|v| v.as_str())
            .is_some_and(|m| m.contains("unlock_vault")));
        assert_eq!(value.as_object().map(|m| m.len()), Some(2));
    }
}
