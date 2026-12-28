//! Security parameters, cryptographic constants, and application defaults.

// Vault format
pub const FORMAT_VERSION: u32 = 1;
pub const KDF_ALGORITHM: &str = "argon2id";
pub const VAULT_FILE_EXTENSION: &str = "vaultdb";
pub const SETTINGS_FILE_NAME: &str = "settings.json";

// OWASP Argon2id baseline parameters
pub const ARGON2_MEMORY_KIB: u32 = 65_536; // 64 MiB
pub const ARGON2_ITERATIONS: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 4;

// Key and AEAD sizes (XChaCha20-Poly1305)
pub const KDF_SALT_LEN: usize = 32;
pub const MASTER_KEY_LEN: usize = 32;
pub const VAULT_KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const AEAD_TAG_LEN: usize = 16;

// Progressive unlock backoff defaults
pub const BACKOFF_THRESHOLD: u32 = 3;
pub const BACKOFF_INITIAL_SECS: u64 = 1;
pub const BACKOFF_MAX_SECS: u64 = 30;

// Clipboard auto-clear defaults
pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 25;
pub const MIN_CLIPBOARD_CLEAR_SECS: u64 = 5;
pub const MAX_CLIPBOARD_CLEAR_SECS: u64 = 300;

// Auto-lock defaults
pub const DEFAULT_AUTO_LOCK_MINUTES: u64 = 5;
pub const DEFAULT_LOCK_ON_MINIMIZE: bool = false;

// Item & audit defaults
pub const DEFAULT_PASSWORD_HISTORY_LIMIT: usize = 20;
pub const OLD_PASSWORD_DAYS: i64 = 365;
pub const DEFAULT_TOTP_PERIOD_SECS: u32 = 30;

// Generator defaults
pub const DEFAULT_PASSWORD_LENGTH: usize = 20;
pub const MIN_PASSWORD_LENGTH: usize = 8;
pub const MAX_PASSWORD_LENGTH: usize = 128;
pub const DEFAULT_PASSPHRASE_WORDS: usize = 5;

// Quick Access, Quick Unlock, Auto-Type & Expiry defaults (v0.2)
pub const DEFAULT_QUICK_ACCESS_SHORTCUT: &str = "CommandOrControl+Shift+Space";
pub const DEFAULT_QUICK_UNLOCK_MAX_DAYS: u64 = 7;
pub const MIN_QUICK_UNLOCK_MAX_DAYS: u64 = 1;
pub const MAX_QUICK_UNLOCK_MAX_DAYS: u64 = 30;
pub const DEFAULT_AUTO_TYPE_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}{ENTER}";
pub const DEFAULT_EXPIRY_WARNING_DAYS: i64 = 30;
pub const MAX_AUTO_TYPE_DELAY_MS: u64 = 5_000;

// Direct Sync defaults (v0.3)
pub const DEFAULT_SYNC_PORT: u16 = 8443;
pub const PAIRING_TOKEN_TTL_SECS: i64 = 300;
pub const SYNC_PROTOCOL_VERSION: u32 = 1;

// Browser extension & Native Messaging defaults (v0.4)
pub const NMH_HOST_NAME: &str = "com.zerovault.nmh";
pub const NMH_MAX_MESSAGE_BYTES: usize = 1_048_576;
pub const DEFAULT_CHROMIUM_EXTENSION_ID: &str = "nefehhefamjaofahjmgknfjnjkbopnfe";
pub const FIREFOX_EXTENSION_ID: &str = "zerovault@zerovault.app";
pub const MAX_URL_MATCH_REGEX_LEN: usize = 256;

// Passkeys, encrypted attachments & opt-in breach check defaults (v0.5)
pub const ATTACHMENT_CHUNK_SIZE: usize = 262_144; // 256 KiB
pub const DEFAULT_ATTACHMENT_MAX_MB: u64 = 25;
pub const MIN_ATTACHMENT_MAX_MB: u64 = 1;
pub const MAX_ATTACHMENT_MAX_MB: u64 = 50;
pub const TEMP_PREVIEW_CLEANUP_SECS: u64 = 300;
pub const ZEROVAULT_AAGUID: [u8; 16] = [
    0x5a, 0x45, 0x52, 0x4f, 0x56, 0x41, 0x55, 0x4c, 0x54, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
];

// Signed GitHub Releases updater (Ed25519 + SHA-256)
/// Raw 32-byte Ed25519 public key (lowercase hex) for verifying release manifests.
/// Private signing seed resides outside the repository at
/// `~/.config/zerovault/updater-ed25519.key` (mode `0o600`, 32-byte hex seed or PKCS#8 PEM).
pub const UPDATE_SIGNING_PUBKEY_HEX: &str =
    "a9441955e163cc3ce23e1582446605b5d354cf75dea5bcf90c4729f188e5ef26";
pub const UPDATE_MANIFEST_MAX_BYTES: usize = 256 * 1024; // 256 KiB
pub const UPDATE_ASSET_MAX_BYTES: usize = 120 * 1024 * 1024; // 120 MiB
pub const UPDATE_MAX_REDIRECTS: usize = 5;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owasp_argon2_and_format_constants_match_spec() {
        assert_eq!(FORMAT_VERSION, 1);
        assert_eq!(KDF_ALGORITHM, "argon2id");
        assert_eq!(ARGON2_MEMORY_KIB, 65_536);
        assert_eq!(ARGON2_ITERATIONS, 3);
        assert_eq!(ARGON2_PARALLELISM, 4);
        assert_eq!(KDF_SALT_LEN, 32);
        assert_eq!(MASTER_KEY_LEN, 32);
        assert_eq!(VAULT_KEY_LEN, 32);
        assert_eq!(NONCE_LEN, 24);
        assert_eq!(AEAD_TAG_LEN, 16);
    }

    #[test]
    fn backoff_and_default_limits_are_sane() {
        const _: () = {
            assert!(BACKOFF_INITIAL_SECS <= BACKOFF_MAX_SECS);
            assert!(DEFAULT_CLIPBOARD_CLEAR_SECS >= MIN_CLIPBOARD_CLEAR_SECS);
            assert!(DEFAULT_CLIPBOARD_CLEAR_SECS <= MAX_CLIPBOARD_CLEAR_SECS);
            assert!(DEFAULT_AUTO_LOCK_MINUTES > 0);
            assert!(DEFAULT_PASSWORD_HISTORY_LIMIT > 0);
            assert!(DEFAULT_QUICK_UNLOCK_MAX_DAYS >= MIN_QUICK_UNLOCK_MAX_DAYS);
            assert!(DEFAULT_QUICK_UNLOCK_MAX_DAYS <= MAX_QUICK_UNLOCK_MAX_DAYS);
            assert!(DEFAULT_EXPIRY_WARNING_DAYS > 0);
            assert!(MAX_AUTO_TYPE_DELAY_MS > 0);
            assert!(DEFAULT_SYNC_PORT > 0);
            assert!(PAIRING_TOKEN_TTL_SECS > 0);
            assert!(SYNC_PROTOCOL_VERSION >= 1);
            assert!(NMH_MAX_MESSAGE_BYTES > 0);
            assert!(MAX_URL_MATCH_REGEX_LEN > 0);
            assert!(ATTACHMENT_CHUNK_SIZE > 0);
            assert!(DEFAULT_ATTACHMENT_MAX_MB >= MIN_ATTACHMENT_MAX_MB);
            assert!(DEFAULT_ATTACHMENT_MAX_MB <= MAX_ATTACHMENT_MAX_MB);
            assert!(TEMP_PREVIEW_CLEANUP_SECS > 0);
            assert!(UPDATE_MANIFEST_MAX_BYTES > 0);
            assert!(UPDATE_ASSET_MAX_BYTES > 0);
            assert!(UPDATE_MAX_REDIRECTS > 0);
        };
        assert_eq!(UPDATE_SIGNING_PUBKEY_HEX.len(), 64);
        assert!(UPDATE_SIGNING_PUBKEY_HEX
            .bytes()
            .all(|b| b.is_ascii_hexdigit()));
        assert_eq!(ZEROVAULT_AAGUID.len(), 16);
        assert_eq!(BACKOFF_THRESHOLD, 3);
        assert!(!NMH_HOST_NAME.is_empty());
        assert!(
            DEFAULT_CHROMIUM_EXTENSION_ID.len() == 32
                && DEFAULT_CHROMIUM_EXTENSION_ID
                    .bytes()
                    .all(|b| (b'a'..=b'p').contains(&b))
        );
        assert!(!FIREFOX_EXTENSION_ID.is_empty());
    }
}
