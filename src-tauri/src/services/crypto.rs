//! Cryptographic primitives: Argon2id key derivation, envelope encryption,
//! XChaCha20-Poly1305 AEAD with length-prefixed AAD, zxcvbn strength estimation,
//! BLAKE3 hashing, and constant-time equality.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use secrecy::{ExposeSecret, SecretBox};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::config::{
    ARGON2_ITERATIONS, ARGON2_MEMORY_KIB, ARGON2_PARALLELISM, MASTER_KEY_LEN, NONCE_LEN,
    VAULT_KEY_LEN,
};
use crate::error::{AppError, AppResult};
use crate::models::PasswordStrength;
use crate::state::VaultKeyBytes;

/// Canonical AAD entity identifier used when wrapping/unwrapping the `VaultKey`.
pub const VAULT_KEY_AAD_ENTITY: &str = "vault_key";

/// Minimum accepted Argon2 salt length in bytes.
const MIN_SALT_LEN: usize = 8;

/// Explicit safety bounds for untrusted Argon2id parameters loaded from vault files,
/// portable backups, or sync bootstrap payloads.
pub const MIN_ARGON2_MEMORY_KIB: u32 = 16_384;
pub const MAX_ARGON2_MEMORY_KIB: u32 = 524_288;
pub const MIN_ARGON2_ITERATIONS: u32 = 1;
pub const MAX_ARGON2_ITERATIONS: u32 = 32;
pub const MIN_ARGON2_PARALLELISM: u32 = 1;
pub const MAX_ARGON2_PARALLELISM: u32 = 16;

/// Tunable Argon2id cost parameters persisted in `vault_meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// Rejects Argon2id parameters outside explicit memory, iteration, and parallelism bounds.
    pub fn validate(&self) -> AppResult<()> {
        if !(MIN_ARGON2_MEMORY_KIB..=MAX_ARGON2_MEMORY_KIB).contains(&self.memory_kib) {
            return Err(AppError::InvalidInput {
                message: format!(
                    "Argon2id memory_kib must be between {MIN_ARGON2_MEMORY_KIB} and {MAX_ARGON2_MEMORY_KIB}"
                ),
            });
        }
        if !(MIN_ARGON2_ITERATIONS..=MAX_ARGON2_ITERATIONS).contains(&self.iterations) {
            return Err(AppError::InvalidInput {
                message: format!(
                    "Argon2id iterations must be between {MIN_ARGON2_ITERATIONS} and {MAX_ARGON2_ITERATIONS}"
                ),
            });
        }
        if !(MIN_ARGON2_PARALLELISM..=MAX_ARGON2_PARALLELISM).contains(&self.parallelism) {
            return Err(AppError::InvalidInput {
                message: format!(
                    "Argon2id parallelism must be between {MIN_ARGON2_PARALLELISM} and {MAX_ARGON2_PARALLELISM}"
                ),
            });
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: ARGON2_MEMORY_KIB,
            iterations: ARGON2_ITERATIONS,
            parallelism: ARGON2_PARALLELISM,
        }
    }
}

/// Generates `N` cryptographically secure random bytes from the OS CSPRNG.
pub fn generate_random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Generates a fresh random 256-bit `VaultKey` wrapped in a zeroizable `SecretBox`.
pub fn generate_vault_key() -> SecretBox<VaultKeyBytes> {
    let key = Box::new(VaultKeyBytes(generate_random_bytes::<VAULT_KEY_LEN>()));
    SecretBox::new(key)
}

/// Derives a 256-bit `MasterKey` from a master password and salt using Argon2id v0x13.
pub fn derive_master_key(
    password: &str,
    salt: &[u8],
    params: &KdfParams,
) -> AppResult<SecretBox<VaultKeyBytes>> {
    if salt.len() < MIN_SALT_LEN {
        return Err(AppError::CryptoFailure);
    }
    params.validate()?;

    let argon2_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(MASTER_KEY_LEN),
    )
    .map_err(|_| AppError::CryptoFailure)?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut key = Box::new(VaultKeyBytes([0u8; MASTER_KEY_LEN]));

    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key.0)
        .map_err(|_| AppError::CryptoFailure)?;

    Ok(SecretBox::new(key))
}

/// Builds canonical length-prefixed Additional Authenticated Data (AAD):
/// `version_be || len(vault_id)_be || vault_id || len(entity_id)_be || entity_id`.
pub fn build_aad(format_version: u32, vault_id: &str, entity_id: &str) -> Vec<u8> {
    let vault_bytes = vault_id.as_bytes();
    let entity_bytes = entity_id.as_bytes();

    let vault_len = u32::try_from(vault_bytes.len()).expect("vault_id exceeds u32::MAX bytes");
    let entity_len = u32::try_from(entity_bytes.len()).expect("entity_id exceeds u32::MAX bytes");

    let mut aad = Vec::with_capacity(12 + vault_bytes.len() + entity_bytes.len());
    aad.extend_from_slice(&format_version.to_be_bytes());
    aad.extend_from_slice(&vault_len.to_be_bytes());
    aad.extend_from_slice(vault_bytes);
    aad.extend_from_slice(&entity_len.to_be_bytes());
    aad.extend_from_slice(entity_bytes);
    aad
}

/// Encrypts `plaintext` with `XChaCha20-Poly1305`, binding `aad` and using a fresh 24-byte nonce.
pub fn encrypt_with_key(
    key: &SecretBox<VaultKeyBytes>,
    plaintext: &[u8],
    aad: &[u8],
) -> AppResult<(Vec<u8>, [u8; NONCE_LEN])> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key.expose_secret().0));
    let nonce_bytes = generate_random_bytes::<NONCE_LEN>();
    let nonce = XNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| AppError::CryptoFailure)?;

    Ok((ciphertext, nonce_bytes))
}

/// Decrypts `ciphertext` with `XChaCha20-Poly1305` and verifies `aad`.
///
/// Returns `AppError::CorruptedVault` if the nonce length is invalid or tag verification fails.
pub fn decrypt_with_key(
    key: &SecretBox<VaultKeyBytes>,
    ciphertext: &[u8],
    nonce: &[u8],
    aad: &[u8],
) -> AppResult<Zeroizing<Vec<u8>>> {
    if nonce.len() != NONCE_LEN {
        return Err(AppError::CorruptedVault);
    }

    let cipher = XChaCha20Poly1305::new(Key::from_slice(&key.expose_secret().0));
    let xnonce = XNonce::from_slice(nonce);

    let plaintext = cipher
        .decrypt(
            xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| AppError::CorruptedVault)?;

    Ok(Zeroizing::new(plaintext))
}

/// Wraps (encrypts) `vault_key` using `master_key` with AAD bound to `format_version`,
/// `vault_id`, and entity `"vault_key"`.
pub fn wrap_vault_key(
    master_key: &SecretBox<VaultKeyBytes>,
    vault_key: &SecretBox<VaultKeyBytes>,
    format_version: u32,
    vault_id: &str,
) -> AppResult<(Vec<u8>, [u8; NONCE_LEN])> {
    let aad = build_aad(format_version, vault_id, VAULT_KEY_AAD_ENTITY);
    encrypt_with_key(master_key, &vault_key.expose_secret().0, &aad)
}

/// Unwraps (decrypts) `wrapped_vault_key` using `master_key` with AAD bound to `format_version`,
/// `vault_id`, and entity `"vault_key"`.
///
/// AEAD authentication failures map to `AppError::InvalidMasterPassword`.
pub fn unwrap_vault_key(
    master_key: &SecretBox<VaultKeyBytes>,
    wrapped_vault_key: &[u8],
    nonce: &[u8],
    format_version: u32,
    vault_id: &str,
) -> AppResult<SecretBox<VaultKeyBytes>> {
    if nonce.len() != NONCE_LEN {
        return Err(AppError::CorruptedVault);
    }

    let aad = build_aad(format_version, vault_id, VAULT_KEY_AAD_ENTITY);
    let plaintext = decrypt_with_key(master_key, wrapped_vault_key, nonce, &aad)
        .map_err(|_| AppError::InvalidMasterPassword)?;

    if plaintext.len() != VAULT_KEY_LEN {
        return Err(AppError::CorruptedVault);
    }

    let mut key = Box::new(VaultKeyBytes([0u8; VAULT_KEY_LEN]));
    key.0.copy_from_slice(&plaintext);
    Ok(SecretBox::new(key))
}

/// Evaluates password strength offline using `zxcvbn`.
///
/// Empty passwords safely return score `0` without invoking `zxcvbn`.
pub fn estimate_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            score: 0,
            warning: None,
            suggestions: vec!["Enter a password or passphrase.".to_string()],
            crack_time_display: "less than a second".to_string(),
        };
    }

    let entropy = zxcvbn::zxcvbn(password, &[]);
    let (warning, suggestions) = match entropy.feedback() {
        Some(fb) => (
            fb.warning().map(|w| w.to_string()),
            fb.suggestions().iter().map(|s| s.to_string()).collect(),
        ),
        None => (None, Vec::new()),
    };

    PasswordStrength {
        score: u8::from(entropy.score()),
        warning,
        suggestions,
        crack_time_display: entropy
            .crack_times()
            .offline_slow_hashing_1e4_per_second()
            .to_string(),
    }
}

/// Computes a 32-byte BLAKE3 digest.
pub fn hash_blake3(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// Compares two byte slices in constant time.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FORMAT_VERSION, KDF_SALT_LEN};

    #[test]
    fn kdf_params_default_matches_owasp() {
        let params = KdfParams::default();
        assert_eq!(params.memory_kib, 65_536);
        assert_eq!(params.iterations, 3);
        assert_eq!(params.parallelism, 4);
        assert!(params.validate().is_ok());
    }

    #[test]
    fn kdf_params_bounds_reject_weak_and_excessive_values() {
        let salt = generate_random_bytes::<KDF_SALT_LEN>();
        let min_valid = KdfParams {
            memory_kib: MIN_ARGON2_MEMORY_KIB,
            iterations: MIN_ARGON2_ITERATIONS,
            parallelism: MIN_ARGON2_PARALLELISM,
        };
        let max_valid = KdfParams {
            memory_kib: MAX_ARGON2_MEMORY_KIB,
            iterations: MAX_ARGON2_ITERATIONS,
            parallelism: MAX_ARGON2_PARALLELISM,
        };
        assert!(min_valid.validate().is_ok());
        assert!(max_valid.validate().is_ok());

        for bad in [
            KdfParams {
                memory_kib: 8,
                iterations: 3,
                parallelism: 4,
            },
            KdfParams {
                memory_kib: u32::MAX,
                iterations: 3,
                parallelism: 4,
            },
            KdfParams {
                memory_kib: 65_536,
                iterations: 0,
                parallelism: 4,
            },
            KdfParams {
                memory_kib: 65_536,
                iterations: u32::MAX,
                parallelism: 4,
            },
            KdfParams {
                memory_kib: 65_536,
                iterations: 3,
                parallelism: 0,
            },
            KdfParams {
                memory_kib: 65_536,
                iterations: 3,
                parallelism: u32::MAX,
            },
        ] {
            assert!(matches!(bad.validate(), Err(AppError::InvalidInput { .. })));
            assert!(matches!(
                derive_master_key("test-password", &salt, &bad),
                Err(AppError::InvalidInput { .. })
            ));
        }
    }

    #[test]
    fn aad_framing_is_length_prefixed_and_unambiguous() {
        let a = build_aad(1, "ab", "c");
        let b = build_aad(1, "a", "bc");
        assert_ne!(a, b);
        assert_eq!(&a[..4], &1u32.to_be_bytes());
        assert_eq!(&a[4..8], &2u32.to_be_bytes());
        assert_eq!(&a[8..10], b"ab");
        assert_eq!(&a[10..14], &1u32.to_be_bytes());
        assert_eq!(&a[14..15], b"c");
    }

    #[test]
    fn encrypt_decrypt_round_trip_and_aad_binding() {
        let key = generate_vault_key();
        let aad = build_aad(FORMAT_VERSION, "vault-1", "item-1");
        let (ct, nonce) = encrypt_with_key(&key, b"top-secret-payload", &aad).expect("encrypt");

        let pt = decrypt_with_key(&key, &ct, &nonce, &aad).expect("decrypt");
        assert_eq!(pt.as_slice(), b"top-secret-payload");

        let wrong_aad = build_aad(FORMAT_VERSION, "vault-1", "item-2");
        assert!(matches!(
            decrypt_with_key(&key, &ct, &nonce, &wrong_aad),
            Err(AppError::CorruptedVault)
        ));

        let cross_vault_aad = build_aad(FORMAT_VERSION, "vault-2", "item-1");
        assert!(matches!(
            decrypt_with_key(&key, &ct, &nonce, &cross_vault_aad),
            Err(AppError::CorruptedVault)
        ));

        assert!(matches!(
            decrypt_with_key(&key, &ct, &nonce[..12], &aad),
            Err(AppError::CorruptedVault)
        ));
    }

    #[test]
    fn derive_wrap_and_unwrap_with_owasp_argon2id() {
        let salt = generate_random_bytes::<KDF_SALT_LEN>();
        let params = KdfParams::default();
        let master = derive_master_key("correct horse battery staple", &salt, &params)
            .expect("derive master key");
        let vault_key = generate_vault_key();

        let (wrapped, nonce) =
            wrap_vault_key(&master, &vault_key, FORMAT_VERSION, "vault-abc").expect("wrap");
        let unwrapped = unwrap_vault_key(&master, &wrapped, &nonce, FORMAT_VERSION, "vault-abc")
            .expect("unwrap");

        assert!(constant_time_eq(
            &vault_key.expose_secret().0,
            &unwrapped.expose_secret().0
        ));

        let wrong_master = derive_master_key("wrong password", &salt, &params).expect("derive");
        assert!(matches!(
            unwrap_vault_key(&wrong_master, &wrapped, &nonce, FORMAT_VERSION, "vault-abc"),
            Err(AppError::InvalidMasterPassword)
        ));
    }

    #[test]
    fn estimate_strength_handles_empty_weak_and_strong() {
        let empty = estimate_strength("");
        assert_eq!(empty.score, 0);
        assert!(!empty.crack_time_display.is_empty());

        let weak = estimate_strength("password123");
        assert!(weak.score <= 1);

        let strong = estimate_strength("correct-horse-92-staple-battery-orbit!");
        assert!(strong.score >= 3);
    }

    #[test]
    fn blake3_and_constant_time_eq_behave_correctly() {
        let h1 = hash_blake3(b"zerovault");
        let h2 = hash_blake3(b"zerovault");
        let h3 = hash_blake3(b"zerovau1t");
        assert!(constant_time_eq(&h1, &h2));
        assert!(!constant_time_eq(&h1, &h3));
        assert!(!constant_time_eq(&h1[..16], &h1));
    }
}
