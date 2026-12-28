//! Opt-in OS keyring Quick Unlock storage.
//!
//! Security invariants:
//! - Stores ONLY the random 256-bit `VaultKey` (hex-encoded inside a JSON envelope).
//! - NEVER stores the user's master password.
//! - Invalidates and deletes the stored entry if the OS rebooted (`boot_id` changed),
//!   the entry expired (`now_unix - enrolled_at_unix > max_days * 86_400`), the clock
//!   moved backward, the `vault_id` mismatched, or the payload is corrupt.
//! - Keyring errors returned to callers never contain secrets or raw entry values.

use chrono::Utc;
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{MAX_QUICK_UNLOCK_MAX_DAYS, MIN_QUICK_UNLOCK_MAX_DAYS, VAULT_KEY_LEN};
use crate::error::{AppError, AppResult};
use crate::models::QuickUnlockStatus;
use crate::state::VaultKeyBytes;

/// OS keyring service name used by ZeroVault.
pub const SERVICE_NAME: &str = "com.zerovault.app";

const SECS_PER_DAY: i64 = 86_400;
const FALLBACK_BOOT_ID: &str = "unknown-boot";

/// Builds the OS keyring account key for a specific vault ID.
pub fn account_key(vault_id: &str) -> String {
    format!("vault-key:{vault_id}")
}

/// Abstract secret storage backend enabling deterministic unit tests without
/// touching the host operating system's real keyring.
pub trait KeyringStore: Send + Sync {
    fn get_secret(&self, account: &str) -> AppResult<Option<String>>;
    fn set_secret(&self, account: &str, value: &str) -> AppResult<()>;
    fn delete_secret(&self, account: &str) -> AppResult<()>;
}

/// Production keyring backend powered by the `keyring` crate (Secret Service /
/// Credential Manager / macOS Keychain).
pub struct OsKeyringStore;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn map_keyring_error(err: keyring::Error) -> AppError {
    let message = match err {
        keyring::Error::NoStorageAccess(_) => "No access to OS keyring storage",
        keyring::Error::PlatformFailure(_) => "OS keyring backend failed",
        keyring::Error::BadEncoding(_) => "OS keyring entry has invalid encoding",
        keyring::Error::TooLong(_, _) => "OS keyring entry exceeds platform limit",
        keyring::Error::Invalid(_, _) => "Invalid OS keyring entry parameter",
        keyring::Error::Ambiguous(_) => "Ambiguous OS keyring entry",
        keyring::Error::NoEntry => "OS keyring entry not found",
        _ => "OS keyring operation failed",
    };
    AppError::KeyringUnavailable {
        message: message.to_string(),
    }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
fn mobile_keyring_unavailable() -> AppError {
    AppError::KeyringUnavailable {
        message: "Desbloqueo rápido por keyring de escritorio no disponible en móvil".into(),
    }
}

impl KeyringStore for OsKeyringStore {
    fn get_secret(&self, account: &str) -> AppResult<Option<String>> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let entry = keyring::Entry::new(SERVICE_NAME, account).map_err(map_keyring_error)?;
            match entry.get_password() {
                Ok(secret) => Ok(Some(secret)),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(err) => Err(map_keyring_error(err)),
            }
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let _ = account;
            Err(mobile_keyring_unavailable())
        }
    }

    fn set_secret(&self, account: &str, value: &str) -> AppResult<()> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let entry = keyring::Entry::new(SERVICE_NAME, account).map_err(map_keyring_error)?;
            entry.set_password(value).map_err(map_keyring_error)
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let _ = (account, value);
            Err(mobile_keyring_unavailable())
        }
    }

    fn delete_secret(&self, account: &str) -> AppResult<()> {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let entry = keyring::Entry::new(SERVICE_NAME, account).map_err(map_keyring_error)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(err) => Err(map_keyring_error(err)),
            }
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            let _ = account;
            Err(mobile_keyring_unavailable())
        }
    }
}

/// Returns a boot session identifier used to expire Quick Unlock on OS reboot.
pub fn current_boot_id() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        FALLBACK_BOOT_ID.to_string()
    }

    #[cfg(not(target_os = "linux"))]
    {
        FALLBACK_BOOT_ID.to_string()
    }
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct QuickUnlockEnvelope {
    vault_id: String,
    boot_id: String,
    enrolled_at_unix: i64,
    max_days: u64,
    vault_key_hex: String,
}

fn clamp_max_days(max_days: u64) -> u64 {
    max_days.clamp(MIN_QUICK_UNLOCK_MAX_DAYS, MAX_QUICK_UNLOCK_MAX_DAYS)
}

fn expires_at_unix(enrolled_at_unix: i64, max_days: u64) -> i64 {
    let age = (clamp_max_days(max_days) as i64).saturating_mul(SECS_PER_DAY);
    enrolled_at_unix.saturating_add(age)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_32(hex: &str) -> Option<Zeroizing<[u8; VAULT_KEY_LEN]>> {
    let bytes = hex.as_bytes();
    if bytes.len() != VAULT_KEY_LEN * 2 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; VAULT_KEY_LEN]);
    for i in 0..VAULT_KEY_LEN {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

enum EnvelopeValidation {
    Valid { expires_at: i64 },
    Invalid { warning: &'static str },
}

fn validate_envelope(
    envelope: &QuickUnlockEnvelope,
    expected_vault_id: &str,
    boot_id: &str,
    now_unix: i64,
) -> EnvelopeValidation {
    if envelope.vault_id != expected_vault_id {
        return EnvelopeValidation::Invalid {
            warning: "Quick unlock entry does not match this vault",
        };
    }
    if envelope.boot_id.is_empty() || envelope.boot_id != boot_id {
        return EnvelopeValidation::Invalid {
            warning: "Quick unlock was cleared after system restart",
        };
    }
    if now_unix < envelope.enrolled_at_unix {
        return EnvelopeValidation::Invalid {
            warning: "Quick unlock expired due to system clock change",
        };
    }
    let effective_max_days = clamp_max_days(envelope.max_days);
    let max_age_secs = (effective_max_days as i64).saturating_mul(SECS_PER_DAY);
    if now_unix.saturating_sub(envelope.enrolled_at_unix) > max_age_secs {
        return EnvelopeValidation::Invalid {
            warning: "Quick unlock expired; enter your master password",
        };
    }
    EnvelopeValidation::Valid {
        expires_at: expires_at_unix(envelope.enrolled_at_unix, effective_max_days),
    }
}

/// Enrolls the active vault's `VaultKey` (never the master password) into `store`.
pub fn enroll_quick_unlock_with_store(
    store: &dyn KeyringStore,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    max_days: u64,
    boot_id: &str,
    now_unix: i64,
) -> AppResult<()> {
    if vault_id.trim().is_empty() {
        return Err(AppError::InvalidInput {
            message: "Vault ID cannot be empty".to_string(),
        });
    }
    let envelope = QuickUnlockEnvelope {
        vault_id: vault_id.to_string(),
        boot_id: boot_id.to_string(),
        enrolled_at_unix: now_unix,
        max_days: clamp_max_days(max_days),
        vault_key_hex: encode_hex(&vault_key.expose_secret().0),
    };
    let payload =
        Zeroizing::new(serde_json::to_string(&envelope).map_err(|_| AppError::SerializationError)?);
    store.set_secret(&account_key(vault_id), &payload)
}

/// Retrieves and validates the stored `VaultKey` from `store`.
///
/// Deletes the stored entry and returns `AppError::QuickUnlockExpired` if the entry
/// is corrupt, mismatched, from a previous boot, clock-skewed, or expired.
pub fn unlock_with_store(
    store: &dyn KeyringStore,
    expected_vault_id: &str,
    boot_id: &str,
    now_unix: i64,
) -> AppResult<SecretBox<VaultKeyBytes>> {
    let account = account_key(expected_vault_id);
    let Some(raw) = store.get_secret(&account)? else {
        return Err(AppError::QuickUnlockExpired);
    };
    let raw = Zeroizing::new(raw);

    let Ok(envelope) = serde_json::from_str::<QuickUnlockEnvelope>(&raw) else {
        let _ = store.delete_secret(&account);
        return Err(AppError::QuickUnlockExpired);
    };

    if matches!(
        validate_envelope(&envelope, expected_vault_id, boot_id, now_unix),
        EnvelopeValidation::Invalid { .. }
    ) {
        let _ = store.delete_secret(&account);
        return Err(AppError::QuickUnlockExpired);
    }

    let Some(decoded) = decode_hex_32(&envelope.vault_key_hex) else {
        let _ = store.delete_secret(&account);
        return Err(AppError::QuickUnlockExpired);
    };

    let mut key_box = Box::new(VaultKeyBytes([0u8; VAULT_KEY_LEN]));
    key_box.0.copy_from_slice(&decoded[..]);
    Ok(SecretBox::new(key_box))
}

/// Deletes any Quick Unlock entry associated with `vault_id`.
pub fn revoke_quick_unlock_with_store(store: &dyn KeyringStore, vault_id: &str) -> AppResult<()> {
    store.delete_secret(&account_key(vault_id))
}

/// Computes `QuickUnlockStatus` using `store` without exposing any key material.
pub fn status_with_store(
    store: &dyn KeyringStore,
    enabled: bool,
    max_days: u64,
    vault_id: Option<&str>,
    boot_id: &str,
    now_unix: i64,
) -> QuickUnlockStatus {
    let clamped_max_days = clamp_max_days(max_days);
    if !enabled {
        return QuickUnlockStatus {
            supported: true,
            enabled: false,
            available_for_current_vault: false,
            max_days: clamped_max_days,
            expires_at_unix: None,
            warning: None,
        };
    }

    let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return QuickUnlockStatus {
            supported: true,
            enabled: true,
            available_for_current_vault: false,
            max_days: clamped_max_days,
            expires_at_unix: None,
            warning: None,
        };
    };

    let account = account_key(vid);
    let raw = match store.get_secret(&account) {
        Ok(Some(secret)) => Zeroizing::new(secret),
        Ok(None) => {
            return QuickUnlockStatus {
                supported: true,
                enabled: true,
                available_for_current_vault: false,
                max_days: clamped_max_days,
                expires_at_unix: None,
                warning: None,
            };
        }
        Err(err) => {
            return QuickUnlockStatus {
                supported: false,
                enabled: true,
                available_for_current_vault: false,
                max_days: clamped_max_days,
                expires_at_unix: None,
                warning: Some(err.to_string()),
            };
        }
    };

    let Ok(envelope) = serde_json::from_str::<QuickUnlockEnvelope>(&raw) else {
        let _ = store.delete_secret(&account);
        return QuickUnlockStatus {
            supported: true,
            enabled: true,
            available_for_current_vault: false,
            max_days: clamped_max_days,
            expires_at_unix: None,
            warning: Some("Quick unlock entry was corrupted and cleared".to_string()),
        };
    };

    match validate_envelope(&envelope, vid, boot_id, now_unix) {
        EnvelopeValidation::Invalid { warning } => {
            let _ = store.delete_secret(&account);
            QuickUnlockStatus {
                supported: true,
                enabled: true,
                available_for_current_vault: false,
                max_days: clamped_max_days,
                expires_at_unix: None,
                warning: Some(warning.to_string()),
            }
        }
        EnvelopeValidation::Valid { expires_at } => {
            if decode_hex_32(&envelope.vault_key_hex).is_none() {
                let _ = store.delete_secret(&account);
                return QuickUnlockStatus {
                    supported: true,
                    enabled: true,
                    available_for_current_vault: false,
                    max_days: clamped_max_days,
                    expires_at_unix: None,
                    warning: Some("Quick unlock entry was corrupted and cleared".to_string()),
                };
            }
            QuickUnlockStatus {
                supported: true,
                enabled: true,
                available_for_current_vault: true,
                max_days: clamped_max_days,
                expires_at_unix: Some(expires_at),
                warning: None,
            }
        }
    }
}

/// OS-backed convenience wrapper to enroll Quick Unlock for `vault_id`.
pub fn enroll_quick_unlock(
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    max_days: u64,
) -> AppResult<()> {
    let store = OsKeyringStore;
    let boot_id = current_boot_id();
    enroll_quick_unlock_with_store(
        &store,
        vault_id,
        vault_key,
        max_days,
        &boot_id,
        Utc::now().timestamp(),
    )
}

/// OS-backed convenience wrapper to retrieve a valid `VaultKey` for `expected_vault_id`.
pub fn unlock_with_os(expected_vault_id: &str) -> AppResult<SecretBox<VaultKeyBytes>> {
    let store = OsKeyringStore;
    let boot_id = current_boot_id();
    unlock_with_store(&store, expected_vault_id, &boot_id, Utc::now().timestamp())
}

/// OS-backed convenience wrapper to revoke Quick Unlock for `vault_id`.
pub fn revoke_quick_unlock(vault_id: &str) -> AppResult<()> {
    let store = OsKeyringStore;
    revoke_quick_unlock_with_store(&store, vault_id)
}

/// OS-backed convenience wrapper returning live `QuickUnlockStatus`.
pub fn get_quick_unlock_status(
    enabled: bool,
    max_days: u64,
    vault_id: Option<&str>,
) -> QuickUnlockStatus {
    let store = OsKeyringStore;
    let boot_id = current_boot_id();
    status_with_store(
        &store,
        enabled,
        max_days,
        vault_id,
        &boot_id,
        Utc::now().timestamp(),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct MockKeyringStore {
        entries: Mutex<HashMap<String, String>>,
        unavailable: bool,
    }

    impl MockKeyringStore {
        fn new() -> Self {
            Self::default()
        }

        fn unavailable() -> Self {
            Self {
                entries: Mutex::new(HashMap::new()),
                unavailable: true,
            }
        }

        fn contains(&self, account: &str) -> bool {
            self.entries.lock().expect("lock").contains_key(account)
        }
    }

    impl KeyringStore for MockKeyringStore {
        fn get_secret(&self, account: &str) -> AppResult<Option<String>> {
            if self.unavailable {
                return Err(AppError::KeyringUnavailable {
                    message: "mock unavailable".to_string(),
                });
            }
            Ok(self.entries.lock().expect("lock").get(account).cloned())
        }

        fn set_secret(&self, account: &str, value: &str) -> AppResult<()> {
            if self.unavailable {
                return Err(AppError::KeyringUnavailable {
                    message: "mock unavailable".to_string(),
                });
            }
            self.entries
                .lock()
                .expect("lock")
                .insert(account.to_string(), value.to_string());
            Ok(())
        }

        fn delete_secret(&self, account: &str) -> AppResult<()> {
            if self.unavailable {
                return Err(AppError::KeyringUnavailable {
                    message: "mock unavailable".to_string(),
                });
            }
            self.entries.lock().expect("lock").remove(account);
            Ok(())
        }
    }

    fn sample_key(seed: u8) -> SecretBox<VaultKeyBytes> {
        let mut raw = [0u8; VAULT_KEY_LEN];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8);
        }
        SecretBox::new(Box::new(VaultKeyBytes(raw)))
    }

    #[test]
    fn enroll_and_unlock_round_trip_recovers_exact_key() {
        let store = MockKeyringStore::new();
        let key = sample_key(0x2a);
        let t0 = 1_700_000_000;

        enroll_quick_unlock_with_store(&store, "vault-1", &key, 7, "boot-a", t0)
            .expect("enroll succeeds");
        assert!(store.contains(&account_key("vault-1")));

        let recovered = unlock_with_store(&store, "vault-1", "boot-a", t0 + SECS_PER_DAY * 7)
            .expect("unlock succeeds right at boundary");
        assert_eq!(recovered.expose_secret().0, key.expose_secret().0);
    }

    #[test]
    fn enroll_clamps_max_days_to_bounds() {
        let store = MockKeyringStore::new();
        let key = sample_key(0x11);
        let t0 = 1_700_000_000;

        enroll_quick_unlock_with_store(&store, "v-low", &key, 0, "boot-a", t0).expect("enroll");
        let low_status = status_with_store(&store, true, 0, Some("v-low"), "boot-a", t0);
        assert_eq!(low_status.max_days, MIN_QUICK_UNLOCK_MAX_DAYS);
        assert_eq!(low_status.expires_at_unix, Some(t0 + SECS_PER_DAY));

        enroll_quick_unlock_with_store(&store, "v-high", &key, 999, "boot-a", t0).expect("enroll");
        let high_status = status_with_store(&store, true, 999, Some("v-high"), "boot-a", t0);
        assert_eq!(high_status.max_days, MAX_QUICK_UNLOCK_MAX_DAYS);
        assert_eq!(
            high_status.expires_at_unix,
            Some(t0 + (MAX_QUICK_UNLOCK_MAX_DAYS as i64) * SECS_PER_DAY)
        );
    }

    fn assert_expired(res: AppResult<SecretBox<VaultKeyBytes>>, msg: &str) {
        match res {
            Err(AppError::QuickUnlockExpired) => {}
            Err(other) => panic!("{msg}: expected QuickUnlockExpired, got {other:?}"),
            Ok(_) => panic!("{msg}: expected QuickUnlockExpired, got Ok"),
        }
    }

    #[test]
    fn reboot_invalidates_and_deletes_stored_entry() {
        let store = MockKeyringStore::new();
        let key = sample_key(0x05);
        let t0 = 1_700_000_000;

        enroll_quick_unlock_with_store(&store, "vault-1", &key, 7, "boot-a", t0).expect("enroll");
        assert_expired(
            unlock_with_store(&store, "vault-1", "boot-b", t0 + 10),
            "must fail after reboot",
        );
        assert!(!store.contains(&account_key("vault-1")));
    }

    #[test]
    fn expiration_and_clock_rollback_delete_stored_entry() {
        let store = MockKeyringStore::new();
        let key = sample_key(0x77);
        let t0 = 1_700_000_000;

        enroll_quick_unlock_with_store(&store, "vault-1", &key, 3, "boot-a", t0).expect("enroll");
        assert_expired(
            unlock_with_store(&store, "vault-1", "boot-a", t0 + 3 * SECS_PER_DAY + 1),
            "must expire",
        );
        assert!(!store.contains(&account_key("vault-1")));

        enroll_quick_unlock_with_store(&store, "vault-1", &key, 3, "boot-a", t0).expect("enroll");
        assert_expired(
            unlock_with_store(&store, "vault-1", "boot-a", t0 - 1),
            "must reject clock rollback",
        );
        assert!(!store.contains(&account_key("vault-1")));
    }

    #[test]
    fn wrong_vault_id_is_rejected_and_corrupt_json_is_deleted() {
        let store = MockKeyringStore::new();
        let key = sample_key(0x33);
        let t0 = 1_700_000_000;

        enroll_quick_unlock_with_store(&store, "vault-a", &key, 7, "boot-a", t0).expect("enroll");
        assert_expired(
            unlock_with_store(&store, "vault-b", "boot-a", t0 + 1),
            "must reject wrong vault_id",
        );

        // Corrupt payload inside the matching account key is deleted on unlock.
        store
            .set_secret(&account_key("vault-c"), "{not-valid-json")
            .expect("seed corrupt");
        assert_expired(
            unlock_with_store(&store, "vault-c", "boot-a", t0 + 1),
            "must reject corrupt JSON",
        );
        assert!(!store.contains(&account_key("vault-c")));

        // Tampered vault_id inside the matching account key is also rejected and deleted.
        let tampered = serde_json::json!({
            "vault_id": "other-vault",
            "boot_id": "boot-a",
            "enrolled_at_unix": t0,
            "max_days": 7,
            "vault_key_hex": encode_hex(&key.expose_secret().0),
        })
        .to_string();
        store
            .set_secret(&account_key("vault-d"), &tampered)
            .expect("seed tampered");
        assert_expired(
            unlock_with_store(&store, "vault-d", "boot-a", t0 + 1),
            "must reject tampered vault_id",
        );
        assert!(!store.contains(&account_key("vault-d")));
    }

    #[test]
    fn revoke_cleans_stored_entry() {
        let store = MockKeyringStore::new();
        let key = sample_key(0x55);
        let t0 = 1_700_000_000;

        enroll_quick_unlock_with_store(&store, "vault-1", &key, 7, "boot-a", t0).expect("enroll");
        assert!(store.contains(&account_key("vault-1")));

        revoke_quick_unlock_with_store(&store, "vault-1").expect("revoke");
        assert!(!store.contains(&account_key("vault-1")));

        // Revoking a missing entry is idempotent.
        revoke_quick_unlock_with_store(&store, "vault-1").expect("second revoke ok");
    }

    #[test]
    fn status_reports_availability_accurately() {
        let store = MockKeyringStore::new();
        let key = sample_key(0x99);
        let t0 = 1_700_000_000;

        // Disabled even when nothing enrolled.
        let disabled = status_with_store(&store, false, 7, Some("vault-1"), "boot-a", t0);
        assert!(disabled.supported);
        assert!(!disabled.enabled);
        assert!(!disabled.available_for_current_vault);
        assert_eq!(disabled.expires_at_unix, None);

        // Enabled but missing entry.
        let missing = status_with_store(&store, true, 7, Some("vault-1"), "boot-a", t0);
        assert!(missing.supported);
        assert!(missing.enabled);
        assert!(!missing.available_for_current_vault);

        // Enrolled and valid.
        enroll_quick_unlock_with_store(&store, "vault-1", &key, 5, "boot-a", t0).expect("enroll");
        let ready = status_with_store(&store, true, 5, Some("vault-1"), "boot-a", t0 + 10);
        assert!(ready.supported);
        assert!(ready.enabled);
        assert!(ready.available_for_current_vault);
        assert_eq!(ready.expires_at_unix, Some(t0 + 5 * SECS_PER_DAY));
        assert_eq!(ready.warning, None);

        // Different vault reports unavailable.
        let other = status_with_store(&store, true, 5, Some("vault-2"), "boot-a", t0 + 10);
        assert!(!other.available_for_current_vault);

        // Opt-in respected when disabled even with enrolled key.
        let disabled_with_entry =
            status_with_store(&store, false, 5, Some("vault-1"), "boot-a", t0 + 10);
        assert!(!disabled_with_entry.available_for_current_vault);

        // Reboot clears entry and reports unavailable with warning.
        let after_reboot = status_with_store(&store, true, 5, Some("vault-1"), "boot-b", t0 + 10);
        assert!(!after_reboot.available_for_current_vault);
        assert!(after_reboot.warning.is_some());
        assert!(!store.contains(&account_key("vault-1")));

        // Unavailable backend sets supported = false.
        let down_store = MockKeyringStore::unavailable();
        let down = status_with_store(&down_store, true, 7, Some("vault-1"), "boot-a", t0);
        assert!(!down.supported);
        assert!(!down.available_for_current_vault);
        assert!(down.warning.is_some());
    }

    #[test]
    fn hex_round_trip_and_invalid_inputs() {
        let key = sample_key(0xab);
        let encoded = encode_hex(&key.expose_secret().0);
        assert_eq!(encoded.len(), VAULT_KEY_LEN * 2);
        let decoded = decode_hex_32(&encoded).expect("decode valid hex");
        assert_eq!(&decoded[..], &key.expose_secret().0[..]);
        let decoded_upper = decode_hex_32(&encoded.to_ascii_uppercase()).expect("decode upper");
        assert_eq!(&decoded_upper[..], &key.expose_secret().0[..]);

        assert!(decode_hex_32("abcd").is_none());
        assert!(decode_hex_32(&"z".repeat(VAULT_KEY_LEN * 2)).is_none());
    }
}
