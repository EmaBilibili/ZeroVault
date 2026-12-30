//! Encrypted portable backup export and restore (`.zvbackup` format).
//!
//! Envelope layout (JSON):
//! `{ magic: "ZVBK", formatVersion: 1, kdfMemoryKib, kdfIterations, kdfParallelism,
//!    kdfSaltHex, nonceHex, ciphertextBase64 }`
//!
//! Encrypted inner payload (XChaCha20-Poly1305, AAD `b"zerovault-backup-v1"`):
//! `{ formatVersion: 1, exportedAt, checksumBlake3, folders, items }`

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{FORMAT_VERSION, KDF_SALT_LEN, MIN_PASSWORD_LENGTH, NONCE_LEN};
use crate::error::{AppError, AppResult};
use crate::models::{Folder, VaultItemDetail};
use crate::services::crypto::{
    constant_time_eq, decrypt_with_key, derive_master_key, encrypt_with_key, generate_random_bytes,
    hash_blake3, KdfParams,
};
use crate::services::db;

pub const BACKUP_MAGIC: &str = "ZVBK";
pub const BACKUP_AAD: &[u8] = b"zerovault-backup-v1";
const MAX_BACKUP_FILE_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupEnvelope {
    magic: String,
    format_version: u32,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    kdf_salt_hex: String,
    nonce_hex: String,
    ciphertext_base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BackupChecksumInput<'a> {
    format_version: u32,
    exported_at: i64,
    folders: &'a [Folder],
    items: &'a [VaultItemDetail],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BackupPayload {
    format_version: u32,
    exported_at: i64,
    checksum_blake3: String,
    folders: Vec<Folder>,
    items: Vec<VaultItemDetail>,
}

fn validate_backup_password(password: &str) -> AppResult<()> {
    if password.chars().count() < MIN_PASSWORD_LENGTH {
        return Err(AppError::BackupError {
            message: format!("Backup password must be at least {MIN_PASSWORD_LENGTH} characters"),
        });
    }
    Ok(())
}

fn compute_payload_checksum(
    format_version: u32,
    exported_at: i64,
    folders: &[Folder],
    items: &[VaultItemDetail],
) -> AppResult<[u8; 32]> {
    let canonical = Zeroizing::new(
        serde_json::to_vec(&BackupChecksumInput {
            format_version,
            exported_at,
            folders,
            items,
        })
        .map_err(|_| AppError::SerializationError)?,
    );
    Ok(hash_blake3(&canonical))
}

fn write_restricted_file(dest_path: &Path, bytes: &[u8]) -> AppResult<()> {
    let parent = match dest_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;

    let tmp_path = parent.join(format!(".zvbackup.{}.tmp", Uuid::new_v4()));
    let write_res = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|_| AppError::IoError)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = file.metadata() {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = file.set_permissions(perms);
            }
        }

        file.write_all(bytes).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        drop(file);
        fs::rename(&tmp_path, dest_path).map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

/// Exports `folders` and `items` to a portable Argon2id + XChaCha20-Poly1305 `.zvbackup` file.
pub fn export_encrypted_backup(
    dest_path: &Path,
    backup_password: &str,
    folders: &[Folder],
    items: &[VaultItemDetail],
) -> AppResult<()> {
    validate_backup_password(backup_password)?;

    let kdf_params = KdfParams::default();
    let salt = generate_random_bytes::<KDF_SALT_LEN>();
    let key = derive_master_key(backup_password, &salt, &kdf_params)?;

    let exported_at = Utc::now().timestamp();
    let checksum = compute_payload_checksum(FORMAT_VERSION, exported_at, folders, items)?;
    let payload = BackupPayload {
        format_version: FORMAT_VERSION,
        exported_at,
        checksum_blake3: encode_hex(&checksum),
        folders: folders.to_vec(),
        items: items.to_vec(),
    };

    let plaintext =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| AppError::SerializationError)?);
    let (ciphertext, nonce) = encrypt_with_key(&key, &plaintext, BACKUP_AAD)?;

    let envelope = BackupEnvelope {
        magic: BACKUP_MAGIC.to_string(),
        format_version: FORMAT_VERSION,
        kdf_memory_kib: kdf_params.memory_kib,
        kdf_iterations: kdf_params.iterations,
        kdf_parallelism: kdf_params.parallelism,
        kdf_salt_hex: encode_hex(&salt),
        nonce_hex: encode_hex(&nonce),
        ciphertext_base64: encode_base64(&ciphertext),
    };

    let encoded = serde_json::to_vec_pretty(&envelope).map_err(|_| AppError::SerializationError)?;
    write_restricted_file(dest_path, &encoded)
}

/// Verifies an encrypted `.zvbackup` file and restores it into a fresh encrypted vault at `dest_path`.
pub fn restore_encrypted_backup(
    src_path: &Path,
    backup_password: &str,
    dest_path: &Path,
) -> AppResult<()> {
    validate_backup_password(backup_password)?;

    if !src_path.exists() {
        return Err(AppError::BackupError {
            message: "Backup file was not found".to_string(),
        });
    }
    if dest_path.exists() {
        return Err(AppError::VaultAlreadyExists);
    }

    let file = File::open(src_path).map_err(|_| AppError::BackupError {
        message: "Failed to read backup file".to_string(),
    })?;
    let mut raw_bytes = Vec::new();
    file.take(MAX_BACKUP_FILE_BYTES + 1)
        .read_to_end(&mut raw_bytes)
        .map_err(|_| AppError::BackupError {
            message: "Failed to read backup file".to_string(),
        })?;
    if raw_bytes.len() as u64 > MAX_BACKUP_FILE_BYTES {
        return Err(AppError::BackupError {
            message: "Backup file exceeds maximum allowed size of 64 MiB".to_string(),
        });
    }
    let raw = String::from_utf8(raw_bytes).map_err(|_| AppError::BackupError {
        message: "Invalid backup file encoding".to_string(),
    })?;
    let envelope: BackupEnvelope =
        serde_json::from_str(&raw).map_err(|_| AppError::BackupError {
            message: "Invalid backup file format".to_string(),
        })?;

    if envelope.magic != BACKUP_MAGIC {
        return Err(AppError::BackupError {
            message: "Invalid backup magic header".to_string(),
        });
    }
    if envelope.format_version != FORMAT_VERSION {
        return Err(AppError::BackupError {
            message: "Unsupported backup format version".to_string(),
        });
    }
    let kdf_params = KdfParams {
        memory_kib: envelope.kdf_memory_kib,
        iterations: envelope.kdf_iterations,
        parallelism: envelope.kdf_parallelism,
    };
    kdf_params.validate().map_err(|e| AppError::BackupError {
        message: format!("Invalid backup KDF parameters: {e}"),
    })?;

    let salt = decode_hex(&envelope.kdf_salt_hex).ok_or_else(|| AppError::BackupError {
        message: "Invalid backup salt encoding".to_string(),
    })?;
    let nonce = decode_hex(&envelope.nonce_hex).ok_or_else(|| AppError::BackupError {
        message: "Invalid backup nonce encoding".to_string(),
    })?;
    if salt.len() != KDF_SALT_LEN || nonce.len() != NONCE_LEN {
        return Err(AppError::BackupError {
            message: "Invalid backup cryptographic header size".to_string(),
        });
    }
    let ciphertext =
        decode_base64(&envelope.ciphertext_base64).ok_or_else(|| AppError::BackupError {
            message: "Invalid backup ciphertext encoding".to_string(),
        })?;

    let key = derive_master_key(backup_password, &salt, &kdf_params)?;
    let plaintext = decrypt_with_key(&key, &ciphertext, &nonce, BACKUP_AAD).map_err(|_| {
        AppError::BackupError {
            message: "Wrong backup password or tampered backup file".to_string(),
        }
    })?;

    let payload: BackupPayload =
        serde_json::from_slice(&plaintext).map_err(|_| AppError::BackupError {
            message: "Backup payload is corrupted".to_string(),
        })?;

    if payload.format_version != FORMAT_VERSION {
        return Err(AppError::BackupError {
            message: "Unsupported backup payload version".to_string(),
        });
    }

    let expected_checksum =
        decode_hex(&payload.checksum_blake3).ok_or_else(|| AppError::BackupError {
            message: "Invalid backup checksum encoding".to_string(),
        })?;
    let actual_checksum = compute_payload_checksum(
        payload.format_version,
        payload.exported_at,
        &payload.folders,
        &payload.items,
    )?;
    if !constant_time_eq(&expected_checksum, &actual_checksum) {
        return Err(AppError::BackupError {
            message: "Backup integrity checksum mismatch".to_string(),
        });
    }

    // Create destination vault using the backup password.
    let (meta, vault_key) = db::create_vault_db(dest_path, backup_password)?;

    let restore_res = (|| -> AppResult<()> {
        let mut conn = db::open_connection(dest_path)?;
        let tx = conn.transaction().map_err(|_| AppError::Database)?;

        for folder in &payload.folders {
            db::upsert_folder(
                &tx,
                &meta.vault_id,
                &vault_key,
                Some(&folder.id),
                &folder.name,
            )?;
            tx.execute(
                "UPDATE folders SET updated_at = ?1, deleted_at = ?2 WHERE id = ?3",
                params![folder.updated_at, folder.deleted_at, folder.id],
            )
            .map_err(|_| AppError::Database)?;
        }

        for item in &payload.items {
            db::upsert_item(
                &tx,
                &meta.vault_id,
                &vault_key,
                Some(&item.id),
                &item.payload,
            )?;
            tx.execute(
                "UPDATE items SET created_at = ?1, updated_at = ?2, deleted_at = ?3 WHERE id = ?4",
                params![item.created_at, item.updated_at, item.deleted_at, item.id],
            )
            .map_err(|_| AppError::Database)?;
        }

        tx.commit().map_err(|_| AppError::Database)?;
        Ok(())
    })();

    if let Err(err) = restore_res {
        let _ = fs::remove_file(dest_path);
        if let Some(name) = dest_path.file_name().and_then(|n| n.to_str()) {
            let parent = dest_path.parent().unwrap_or_else(|| Path::new("."));
            let _ = fs::remove_file(parent.join(format!("{name}-wal")));
            let _ = fs::remove_file(parent.join(format!("{name}-shm")));
        }
        return Err(err);
    }

    Ok(())
}

// --- Self-contained hex and Base64 helpers (no extra crate dependencies) ---

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return None;
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (idx, chunk) in clean.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == clean.len() / 4;
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return None;
            }
            let triple = (u32::from(v0) << 18) | (u32::from(v1) << 12);
            out.push((triple >> 16) as u8);
        } else if chunk[3] == b'=' {
            if !is_last {
                return None;
            }
            let v2 = b64_val(chunk[2])?;
            let triple = (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6);
            out.push((triple >> 16) as u8);
            out.push(((triple >> 8) & 0xff) as u8);
        } else {
            let v2 = b64_val(chunk[2])?;
            let v3 = b64_val(chunk[3])?;
            let triple = (u32::from(v0) << 18)
                | (u32::from(v1) << 12)
                | (u32::from(v2) << 6)
                | u32::from(v3);
            out.push((triple >> 16) as u8);
            out.push(((triple >> 8) & 0xff) as u8);
            out.push((triple & 0xff) as u8);
        }
    }

    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CustomField, ItemKind, TotpAlgorithm, TotpConfig, VaultItemPayload};
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_fixture() -> (Vec<Folder>, Vec<VaultItemDetail>) {
        let folder = Folder {
            id: "folder-work-1".to_string(),
            name: "Work".to_string(),
            updated_at: 1_700_000_010,
            deleted_at: None,
        };
        let item = VaultItemDetail {
            id: "item-login-1".to_string(),
            payload: VaultItemPayload {
                kind: ItemKind::Login,
                title: "GitHub".to_string(),
                favorite: true,
                folder_id: Some(folder.id.clone()),
                tags: vec!["dev".to_string()],
                notes: "2FA backup notes".to_string(),
                custom_fields: vec![CustomField {
                    id: "cf-1".to_string(),
                    label: "Tenant".to_string(),
                    value: "acme".to_string(),
                    hidden: false,
                }],
                username: Some("alice@example.com".to_string()),
                password: Some("Super!Backup#Pass99".to_string()),
                password_updated_at: Some(1_700_000_000),
                password_history: None,
                urls: Some(vec!["https://github.com".to_string()]),
                totp: Some(TotpConfig {
                    secret: "JBSWY3DPEHPK3PXP".to_string(),
                    algorithm: TotpAlgorithm::SHA1,
                    digits: 6,
                    period: 30,
                    issuer: Some("GitHub".to_string()),
                }),
                cardholder: None,
                card_number: None,
                exp_month: None,
                exp_year: None,
                cvv: None,
                pin: None,
                ..Default::default()
            },
            created_at: 1_700_000_001,
            updated_at: 1_700_000_020,
            deleted_at: None,
        };
        (vec![folder], vec![item])
    }

    #[test]
    fn hex_and_base64_round_trip() {
        let data = b"ZeroVault-portable-backup-bytes\x00\xff\x7f";
        assert_eq!(decode_hex(&encode_hex(data)).as_deref(), Some(&data[..]));
        assert_eq!(
            decode_base64(&encode_base64(data)).as_deref(),
            Some(&data[..])
        );
        assert!(decode_hex("abc").is_none());
        assert!(decode_hex("zz").is_none());
        assert!(decode_base64("abc").is_none());
        assert!(decode_base64("A=AA").is_none());
    }

    #[test]
    fn rejects_short_backup_password() {
        let dir = TempDir::new("zv-bk-short");
        let dest = dir.0.join("out.zvbackup");
        assert!(matches!(
            export_encrypted_backup(&dest, "short", &[], &[]),
            Err(AppError::BackupError { .. })
        ));
    }

    #[test]
    fn export_and_restore_round_trip_preserves_folders_and_items() {
        let dir = TempDir::new("zv-bk-rt");
        let backup_path = dir.0.join("nested").join("backup.zvbackup");
        let restored_db = dir.0.join("restored.vaultdb");
        let password = "Portable!Backup#Password2026";
        let (folders, items) = sample_fixture();

        export_encrypted_backup(&backup_path, password, &folders, &items).expect("export backup");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&backup_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Verify no plaintext secrets leaked into the .zvbackup envelope.
        let raw = fs::read_to_string(&backup_path).expect("read backup");
        assert!(raw.contains("\"ZVBK\""));
        assert!(!raw.contains("Super!Backup#Pass99"));
        assert!(!raw.contains("JBSWY3DPEHPK3PXP"));

        restore_encrypted_backup(&backup_path, password, &restored_db).expect("restore backup");

        let (meta, vault_key) = db::unlock_vault_db(&restored_db, password).expect("unlock");
        let conn = db::open_connection(&restored_db).expect("open conn");
        let restored_folders =
            db::list_folders(&conn, &meta.vault_id, &vault_key).expect("folders");
        let restored_items = db::load_all_items(&conn, &meta.vault_id, &vault_key).expect("items");

        assert_eq!(restored_folders, folders);
        assert_eq!(restored_items, items);
    }

    #[test]
    fn restore_rejects_wrong_password_tampered_byte_and_bad_magic() {
        let dir = TempDir::new("zv-bk-neg");
        let backup_path = dir.0.join("backup.zvbackup");
        let password = "Correct!Backup#Password1";
        let (folders, items) = sample_fixture();
        export_encrypted_backup(&backup_path, password, &folders, &items).expect("export");

        // Wrong password
        let dest_wrong = dir.0.join("wrong.vaultdb");
        assert!(matches!(
            restore_encrypted_backup(&backup_path, "Wrong!Backup#Password9", &dest_wrong),
            Err(AppError::BackupError { .. })
        ));
        assert!(!dest_wrong.exists());

        // Tampered ciphertext byte
        let raw = fs::read_to_string(&backup_path).expect("read");
        let mut env: BackupEnvelope = serde_json::from_str(&raw).expect("parse env");
        let mut ct = decode_base64(&env.ciphertext_base64).expect("decode ct");
        ct[0] ^= 0x01;
        env.ciphertext_base64 = encode_base64(&ct);
        let tampered_path = dir.0.join("tampered.zvbackup");
        fs::write(&tampered_path, serde_json::to_vec(&env).expect("ser")).expect("write tampered");
        let dest_tampered = dir.0.join("tampered.vaultdb");
        assert!(matches!(
            restore_encrypted_backup(&tampered_path, password, &dest_tampered),
            Err(AppError::BackupError { .. })
        ));
        assert!(!dest_tampered.exists());

        // Bad magic
        let mut bad_env: BackupEnvelope = serde_json::from_str(&raw).expect("parse env");
        bad_env.magic = "NOPE".to_string();
        let bad_magic_path = dir.0.join("badmagic.zvbackup");
        fs::write(&bad_magic_path, serde_json::to_vec(&bad_env).expect("ser"))
            .expect("write bad magic");
        let dest_magic = dir.0.join("badmagic.vaultdb");
        assert!(matches!(
            restore_encrypted_backup(&bad_magic_path, password, &dest_magic),
            Err(AppError::BackupError { .. })
        ));
        assert!(!dest_magic.exists());
    }

    #[test]
    fn restore_rejects_out_of_bounds_kdf_params_and_oversized_file() {
        let dir = TempDir::new("zv-bk-bounds");
        let backup_path = dir.0.join("backup.zvbackup");
        let password = "Correct!Backup#Password1";
        let (folders, items) = sample_fixture();
        export_encrypted_backup(&backup_path, password, &folders, &items).expect("export");
        let raw = fs::read_to_string(&backup_path).expect("read");

        for (mem, iter, par) in [
            (8u32, 3u32, 4u32),
            (u32::MAX, 3, 4),
            (65_536, 99, 4),
            (65_536, 3, 99),
        ] {
            let mut env: BackupEnvelope = serde_json::from_str(&raw).expect("parse");
            env.kdf_memory_kib = mem;
            env.kdf_iterations = iter;
            env.kdf_parallelism = par;
            let path = dir.0.join(format!("bad-{mem}-{iter}-{par}.zvbackup"));
            fs::write(&path, serde_json::to_vec(&env).expect("ser")).expect("write");
            let dest = dir.0.join(format!("dest-{mem}-{iter}-{par}.vaultdb"));
            assert!(matches!(
                restore_encrypted_backup(&path, password, &dest),
                Err(AppError::BackupError { .. })
            ));
            assert!(!dest.exists());
        }

        let oversized_path = dir.0.join("oversized.zvbackup");
        let f = File::create(&oversized_path).expect("create oversized");
        f.set_len(MAX_BACKUP_FILE_BYTES + 1).expect("set len");
        let dest_big = dir.0.join("big.vaultdb");
        assert!(matches!(
            restore_encrypted_backup(&oversized_path, password, &dest_big),
            Err(AppError::BackupError { .. })
        ));
        assert!(!dest_big.exists());
    }
}
