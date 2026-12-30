//! SQLite WAL storage layer with row-level `XChaCha20-Poly1305` encryption.
//!
//! Security invariants:
//! - No plaintext titles, usernames, passwords, card numbers, CVVs, notes, or folder
//!   names are ever written to disk.
//! - Connections are opened per operation and never stored in `AppState`.
//! - Every write generates a fresh 24-byte random nonce and binds `format_version || vault_id || entity_id` as AAD.

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{FORMAT_VERSION, KDF_ALGORITHM, KDF_SALT_LEN, NONCE_LEN};
use crate::error::{AppError, AppResult};
use crate::models::{
    AttachmentChunkRow, Folder, ItemKind, SyncEntityType, VaultItemDetail, VaultItemPayload,
    VaultItemSummary,
};
use crate::services::crypto::{
    build_aad, constant_time_eq, decrypt_with_key, derive_master_key, encrypt_with_key,
    generate_random_bytes, generate_vault_key, unwrap_vault_key, wrap_vault_key, KdfParams,
};
use crate::state::VaultKeyBytes;

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const NOTE_SUBTITLE_MAX_CHARS: usize = 60;

const SCHEMA_SQL: &str = "
CREATE TABLE vault_meta (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    format_version     INTEGER NOT NULL,
    vault_id           TEXT    NOT NULL,
    kdf_algorithm      TEXT    NOT NULL,
    kdf_memory_kib     INTEGER NOT NULL,
    kdf_iterations     INTEGER NOT NULL,
    kdf_parallelism    INTEGER NOT NULL,
    kdf_salt           BLOB    NOT NULL,
    wrapped_vault_key  BLOB    NOT NULL,
    wrapped_key_nonce  BLOB    NOT NULL,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL
);

CREATE TABLE items (
    id                 TEXT    PRIMARY KEY,
    encrypted_payload  BLOB    NOT NULL,
    nonce              BLOB    NOT NULL,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    deleted_at         INTEGER
);

CREATE TABLE folders (
    id                 TEXT    PRIMARY KEY,
    encrypted_name     BLOB    NOT NULL,
    nonce              BLOB    NOT NULL,
    updated_at         INTEGER NOT NULL,
    deleted_at         INTEGER
);
";

/// Metadata row stored in `vault_meta` (id = 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMetaRow {
    pub format_version: u32,
    pub vault_id: String,
    pub kdf_algorithm: String,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub kdf_parallelism: u32,
    pub kdf_salt: Vec<u8>,
    pub wrapped_vault_key: Vec<u8>,
    pub wrapped_key_nonce: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl VaultMetaRow {
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            memory_kib: self.kdf_memory_kib,
            iterations: self.kdf_iterations,
            parallelism: self.kdf_parallelism,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct FolderPayload {
    name: String,
}

fn now_unix() -> i64 {
    Utc::now().timestamp()
}

/// Runs `f` inside a SQLite `SAVEPOINT` so it is atomic both standalone and when
/// invoked inside an outer `rusqlite::Transaction`.
fn with_savepoint<T>(
    conn: &Connection,
    name: &str,
    f: impl FnOnce(&Connection) -> AppResult<T>,
) -> AppResult<T> {
    conn.execute_batch(&format!("SAVEPOINT {name};"))
        .map_err(|_| AppError::Database)?;
    match f(conn) {
        Ok(value) => {
            conn.execute_batch(&format!("RELEASE SAVEPOINT {name};"))
                .map_err(|_| AppError::Database)?;
            Ok(value)
        }
        Err(err) => {
            let _ = conn.execute_batch(&format!(
                "ROLLBACK TO SAVEPOINT {name}; RELEASE SAVEPOINT {name};"
            ));
            Err(err)
        }
    }
}

/// Metadata row stored in `sync_state` (id = 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStateRow {
    pub device_id: String,
    pub device_name: String,
    pub local_rev: i64,
    pub tls_cert_pem: Option<String>,
    pub tls_key_pem: Option<String>,
    pub tls_fingerprint: Option<String>,
    pub vault_id: Option<String>,
}

/// Stored metadata for a paired sync peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPeerRow {
    pub peer_id: String,
    pub name: String,
    pub address: String,
    pub tls_fingerprint: String,
    pub auth_token_hash: String,
    pub last_pulled_rev: i64,
    pub last_pushed_rev: i64,
    pub last_synced_at: Option<i64>,
}

/// Stored encrypted conflict record waiting for user resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConflictRow {
    pub id: String,
    pub entity_type: SyncEntityType,
    pub entity_id: String,
    pub remote_peer_id: String,
    pub remote_encrypted_payload: Vec<u8>,
    pub remote_nonce: Vec<u8>,
    pub remote_updated_at: i64,
    pub remote_deleted_at: Option<i64>,
    pub remote_rev: i64,
    pub remote_last_modified_by: String,
    pub detected_at: i64,
}

/// Raw encrypted entity row exchanged during delta sync without decrypting payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEncryptedRecord {
    pub entity_type: SyncEntityType,
    pub entity_id: String,
    pub encrypted_payload: Vec<u8>,
    pub nonce: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
    pub rev: i64,
    pub last_modified_by: String,
    pub base_rev: i64,
}

fn default_device_name() -> String {
    if let Ok(name) = std::env::var("HOSTNAME") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    #[cfg(unix)]
    if let Ok(name) = fs::read_to_string("/etc/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "ZeroVault Device".to_string()
}

fn table_exists(conn: &Connection, table: &str) -> AppResult<bool> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1 LIMIT 1",
            params![table],
            |row| row.get(0),
        )
        .optional()
        .map_err(|_| AppError::Database)?;
    Ok(exists.is_some())
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> AppResult<bool> {
    let pragma = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&pragma).map_err(|_| AppError::Database)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|_| AppError::Database)?;
    for name in rows {
        if name.map_err(|_| AppError::Database)? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn ensure_column(conn: &Connection, table: &str, column: &str, definition: &str) -> AppResult<()> {
    if !table_has_column(conn, table, column)? {
        let sql = format!("ALTER TABLE {table} ADD COLUMN {column} {definition}");
        conn.execute(&sql, []).map_err(|_| AppError::Database)?;
    }
    Ok(())
}

/// Idempotently migrates an open SQLite database to include delta sync columns,
/// tables (`sync_state`, `sync_peers`, `sync_conflicts`), indexes, and a seeded
/// `sync_state` row (`id = 1`).
///
/// Also creates `items` and `folders` if absent so headless zero-knowledge sync
/// databases share the exact same table layout without requiring `vault_meta`.
pub fn ensure_sync_schema(conn: &Connection) -> AppResult<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS items (
            id                 TEXT    PRIMARY KEY,
            encrypted_payload  BLOB    NOT NULL,
            nonce              BLOB    NOT NULL,
            created_at         INTEGER NOT NULL,
            updated_at         INTEGER NOT NULL,
            deleted_at         INTEGER
        );

        CREATE TABLE IF NOT EXISTS folders (
            id                 TEXT    PRIMARY KEY,
            encrypted_name     BLOB    NOT NULL,
            nonce              BLOB    NOT NULL,
            updated_at         INTEGER NOT NULL,
            deleted_at         INTEGER
        );

        CREATE TABLE IF NOT EXISTS sync_state (
            id               INTEGER PRIMARY KEY CHECK (id = 1),
            device_id        TEXT    NOT NULL,
            device_name      TEXT    NOT NULL,
            local_rev        INTEGER NOT NULL DEFAULT 0,
            tls_cert_pem     TEXT,
            tls_key_pem      TEXT,
            tls_fingerprint  TEXT,
            vault_id         TEXT
        );

        CREATE TABLE IF NOT EXISTS sync_peers (
            peer_id          TEXT    PRIMARY KEY,
            name             TEXT    NOT NULL,
            address          TEXT    NOT NULL,
            tls_fingerprint  TEXT    NOT NULL,
            auth_token_hash  TEXT    NOT NULL,
            last_pulled_rev  INTEGER NOT NULL DEFAULT 0,
            last_pushed_rev  INTEGER NOT NULL DEFAULT 0,
            last_synced_at   INTEGER
        );

        CREATE TABLE IF NOT EXISTS sync_conflicts (
            id                       TEXT    PRIMARY KEY,
            entity_type              TEXT    NOT NULL,
            entity_id                TEXT    NOT NULL,
            remote_peer_id           TEXT    NOT NULL,
            remote_encrypted_payload BLOB    NOT NULL,
            remote_nonce             BLOB    NOT NULL,
            remote_updated_at        INTEGER NOT NULL,
            remote_deleted_at        INTEGER,
            remote_rev               INTEGER NOT NULL,
            remote_last_modified_by  TEXT    NOT NULL,
            detected_at              INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS attachment_chunks (
            chunk_hash               TEXT    PRIMARY KEY,
            encrypted_chunk          BLOB    NOT NULL,
            nonce                    BLOB    NOT NULL,
            size_bytes               INTEGER NOT NULL,
            created_at               INTEGER NOT NULL
        );",
    )
    .map_err(|_| AppError::Database)?;

    for table in ["items", "folders"] {
        ensure_column(conn, table, "rev", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(conn, table, "last_modified_by", "TEXT NOT NULL DEFAULT ''")?;
        ensure_column(conn, table, "base_rev", "INTEGER NOT NULL DEFAULT 0")?;
    }
    ensure_column(conn, "sync_state", "vault_id", "TEXT")?;

    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_items_rev ON items(rev);
         CREATE INDEX IF NOT EXISTS idx_folders_rev ON folders(rev);",
    )
    .map_err(|_| AppError::Database)?;

    let device_id = Uuid::new_v4().to_string();
    let device_name = default_device_name();
    conn.execute(
        "INSERT OR IGNORE INTO sync_state (id, device_id, device_name, local_rev)
         VALUES (1, ?1, ?2, 0)",
        params![device_id, device_name],
    )
    .map_err(|_| AppError::Database)?;

    Ok(())
}

/// Opens a SQLite connection configured with WAL mode, foreign keys, NORMAL synchronous mode,
/// and a 5-second busy timeout. Automatically runs [`ensure_sync_schema`] when opening an
/// existing vault database (i.e. when `vault_meta` exists).
pub fn open_connection(path: &Path) -> AppResult<Connection> {
    let conn = Connection::open(path).map_err(|_| AppError::Database)?;
    conn.busy_timeout(BUSY_TIMEOUT)
        .map_err(|_| AppError::Database)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;",
    )
    .map_err(|_| AppError::Database)?;
    if table_exists(&conn, "vault_meta")? {
        ensure_sync_schema(&conn)?;
    }
    Ok(conn)
}

/// Creates a new encrypted vault database file at `path`, generating a fresh random `VaultKey`
/// wrapped with a `MasterKey` derived via OWASP Argon2id parameters.
pub fn create_vault_db(
    path: &Path,
    master_password: &str,
) -> AppResult<(VaultMetaRow, SecretBox<VaultKeyBytes>)> {
    if path.exists() {
        return Err(AppError::VaultAlreadyExists);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;
        }
    }

    // Perform key derivation and wrapping before creating the file on disk.
    let vault_id = Uuid::new_v4().to_string();
    let kdf_params = KdfParams::default();
    let salt = generate_random_bytes::<KDF_SALT_LEN>();
    let master_key = derive_master_key(master_password, &salt, &kdf_params)?;
    let vault_key = generate_vault_key();
    let (wrapped_vault_key, wrapped_key_nonce) =
        wrap_vault_key(&master_key, &vault_key, FORMAT_VERSION, &vault_id)?;
    let timestamp = now_unix();

    let meta = VaultMetaRow {
        format_version: FORMAT_VERSION,
        vault_id,
        kdf_algorithm: KDF_ALGORITHM.to_string(),
        kdf_memory_kib: kdf_params.memory_kib,
        kdf_iterations: kdf_params.iterations,
        kdf_parallelism: kdf_params.parallelism,
        kdf_salt: salt.to_vec(),
        wrapped_vault_key,
        wrapped_key_nonce: wrapped_key_nonce.to_vec(),
        created_at: timestamp,
        updated_at: timestamp,
    };

    // Atomically reserve the path to prevent overwriting an existing file.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| match err.kind() {
            ErrorKind::AlreadyExists => AppError::VaultAlreadyExists,
            _ => AppError::IoError,
        })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = file.metadata() {
            let mut perms = metadata.permissions();
            perms.set_mode(0o600);
            let _ = file.set_permissions(perms);
        }
    }
    drop(file);

    let init_result = (|| -> AppResult<()> {
        let mut conn = open_connection(path)?;
        let tx = conn.transaction().map_err(|_| AppError::Database)?;
        tx.execute_batch(SCHEMA_SQL)
            .map_err(|_| AppError::Database)?;
        tx.execute(
            "INSERT INTO vault_meta (
                id, format_version, vault_id, kdf_algorithm,
                kdf_memory_kib, kdf_iterations, kdf_parallelism,
                kdf_salt, wrapped_vault_key, wrapped_key_nonce,
                created_at, updated_at
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                meta.format_version,
                meta.vault_id,
                meta.kdf_algorithm,
                meta.kdf_memory_kib,
                meta.kdf_iterations,
                meta.kdf_parallelism,
                meta.kdf_salt,
                meta.wrapped_vault_key,
                meta.wrapped_key_nonce,
                meta.created_at,
                meta.updated_at,
            ],
        )
        .map_err(|_| AppError::Database)?;
        ensure_sync_schema(&tx)?;
        tx.commit().map_err(|_| AppError::Database)?;
        Ok(())
    })();

    if let Err(err) = init_result {
        let _ = fs::remove_file(path);
        return Err(err);
    }

    Ok((meta, vault_key))
}

fn validate_vault_meta(meta: &VaultMetaRow) -> AppResult<()> {
    if meta.format_version != FORMAT_VERSION
        || meta.kdf_algorithm != KDF_ALGORITHM
        || meta.kdf_salt.len() != KDF_SALT_LEN
        || meta.wrapped_key_nonce.len() != NONCE_LEN
        || meta.wrapped_vault_key.is_empty()
        || meta.kdf_params().validate().is_err()
        || meta.vault_id.trim().is_empty()
    {
        return Err(AppError::CorruptedVault);
    }
    Ok(())
}

fn remove_sqlite_files(path: &Path) {
    let _ = fs::remove_file(path);
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let _ = fs::remove_file(parent.join(format!("{name}-wal")));
        let _ = fs::remove_file(parent.join(format!("{name}-shm")));
    }
}

/// Creates a new vault database at `path` from bootstrap metadata and raw encrypted records
/// inside a single atomic transaction, setting `base_rev = rev` on every record and
/// `sync_state.local_rev` to the maximum `rev` in `records` (or `0` when empty).
pub fn create_vault_from_bootstrap(
    path: &Path,
    meta: &VaultMetaRow,
    records: &[RawEncryptedRecord],
) -> AppResult<()> {
    validate_vault_meta(meta)?;

    for record in records {
        if record.entity_id.trim().is_empty() || record.nonce.len() != NONCE_LEN || record.rev < 0 {
            return Err(AppError::InvalidInput {
                message: "Invalid bootstrap sync record".to_string(),
            });
        }
    }

    if path.exists() {
        return Err(AppError::VaultAlreadyExists);
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;
        }
    }

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| match err.kind() {
            ErrorKind::AlreadyExists => AppError::VaultAlreadyExists,
            _ => AppError::IoError,
        })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = file.metadata() {
            let mut perms = metadata.permissions();
            perms.set_mode(0o600);
            let _ = file.set_permissions(perms);
        }
    }
    drop(file);

    let init_result = (|| -> AppResult<()> {
        let mut conn = open_connection(path)?;
        let tx = conn.transaction().map_err(|_| AppError::Database)?;
        tx.execute_batch(SCHEMA_SQL)
            .map_err(|_| AppError::Database)?;
        tx.execute(
            "INSERT INTO vault_meta (
                id, format_version, vault_id, kdf_algorithm,
                kdf_memory_kib, kdf_iterations, kdf_parallelism,
                kdf_salt, wrapped_vault_key, wrapped_key_nonce,
                created_at, updated_at
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                meta.format_version,
                meta.vault_id,
                meta.kdf_algorithm,
                meta.kdf_memory_kib,
                meta.kdf_iterations,
                meta.kdf_parallelism,
                meta.kdf_salt,
                meta.wrapped_vault_key,
                meta.wrapped_key_nonce,
                meta.created_at,
                meta.updated_at,
            ],
        )
        .map_err(|_| AppError::Database)?;

        ensure_sync_schema(&tx)?;

        for record in records {
            match record.entity_type {
                SyncEntityType::Item => {
                    tx.execute(
                        "INSERT INTO items (
                             id, encrypted_payload, nonce, created_at, updated_at, deleted_at,
                             rev, last_modified_by, base_rev
                         )
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                         ON CONFLICT(id) DO UPDATE SET
                             encrypted_payload = excluded.encrypted_payload,
                             nonce = excluded.nonce,
                             created_at = excluded.created_at,
                             updated_at = excluded.updated_at,
                             deleted_at = excluded.deleted_at,
                             rev = excluded.rev,
                             last_modified_by = excluded.last_modified_by,
                             base_rev = excluded.base_rev",
                        params![
                            record.entity_id,
                            record.encrypted_payload,
                            record.nonce,
                            record.created_at,
                            record.updated_at,
                            record.deleted_at,
                            record.rev,
                            record.last_modified_by,
                            record.rev,
                        ],
                    )
                    .map_err(|_| AppError::Database)?;
                }
                SyncEntityType::Folder => {
                    tx.execute(
                        "INSERT INTO folders (
                             id, encrypted_name, nonce, updated_at, deleted_at,
                             rev, last_modified_by, base_rev
                         )
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                         ON CONFLICT(id) DO UPDATE SET
                             encrypted_name = excluded.encrypted_name,
                             nonce = excluded.nonce,
                             updated_at = excluded.updated_at,
                             deleted_at = excluded.deleted_at,
                             rev = excluded.rev,
                             last_modified_by = excluded.last_modified_by,
                             base_rev = excluded.base_rev",
                        params![
                            record.entity_id,
                            record.encrypted_payload,
                            record.nonce,
                            record.updated_at,
                            record.deleted_at,
                            record.rev,
                            record.last_modified_by,
                            record.rev,
                        ],
                    )
                    .map_err(|_| AppError::Database)?;
                }
            }
        }

        let max_rev = records.iter().map(|r| r.rev).max().unwrap_or(0).max(0);
        tx.execute(
            "UPDATE sync_state SET local_rev = ?1 WHERE id = 1",
            params![max_rev],
        )
        .map_err(|_| AppError::Database)?;

        tx.commit().map_err(|_| AppError::Database)?;
        Ok(())
    })();

    if let Err(err) = init_result {
        remove_sqlite_files(path);
        return Err(err);
    }

    Ok(())
}

/// Loads and validates `vault_meta` from an open vault connection.
pub fn load_vault_meta(conn: &Connection) -> AppResult<VaultMetaRow> {
    let meta = conn
        .query_row(
            "SELECT
                format_version, vault_id, kdf_algorithm,
                kdf_memory_kib, kdf_iterations, kdf_parallelism,
                kdf_salt, wrapped_vault_key, wrapped_key_nonce,
                created_at, updated_at
             FROM vault_meta
             WHERE id = 1",
            [],
            |row| {
                Ok(VaultMetaRow {
                    format_version: row.get(0)?,
                    vault_id: row.get(1)?,
                    kdf_algorithm: row.get(2)?,
                    kdf_memory_kib: row.get(3)?,
                    kdf_iterations: row.get(4)?,
                    kdf_parallelism: row.get(5)?,
                    kdf_salt: row.get(6)?,
                    wrapped_vault_key: row.get(7)?,
                    wrapped_key_nonce: row.get(8)?,
                    created_at: row.get(9)?,
                    updated_at: row.get(10)?,
                })
            },
        )
        .map_err(|_| AppError::CorruptedVault)?;

    if meta.format_version != FORMAT_VERSION
        || meta.kdf_algorithm != KDF_ALGORITHM
        || meta.kdf_salt.len() != KDF_SALT_LEN
        || meta.wrapped_key_nonce.len() != NONCE_LEN
        || meta.kdf_params().validate().is_err()
        || meta.vault_id.is_empty()
    {
        return Err(AppError::CorruptedVault);
    }

    Ok(meta)
}

/// Opens an existing vault database and unwraps its `VaultKey` using `master_password`.
pub fn unlock_vault_db(
    path: &Path,
    master_password: &str,
) -> AppResult<(VaultMetaRow, SecretBox<VaultKeyBytes>)> {
    if !path.exists() {
        return Err(AppError::VaultNotFound);
    }

    let conn = open_connection(path)?;
    let meta = load_vault_meta(&conn)?;
    let master_key = derive_master_key(master_password, &meta.kdf_salt, &meta.kdf_params())?;
    let vault_key = unwrap_vault_key(
        &master_key,
        &meta.wrapped_vault_key,
        &meta.wrapped_key_nonce,
        meta.format_version,
        &meta.vault_id,
    )?;

    Ok((meta, vault_key))
}

/// Re-wraps the existing `VaultKey` under a new `MasterKey` derived from `new_password`
/// with a fresh 32-byte salt and OWASP Argon2id parameters, without touching `items` or `folders`.
pub fn rekey_vault_db(
    path: &Path,
    current_password: &str,
    new_password: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
) -> AppResult<()> {
    if !path.exists() {
        return Err(AppError::VaultNotFound);
    }

    let mut conn = open_connection(path)?;
    let meta = load_vault_meta(&conn)?;

    // Verify current password before modifying vault_meta.
    let current_master_key =
        derive_master_key(current_password, &meta.kdf_salt, &meta.kdf_params())?;
    let verified_key = unwrap_vault_key(
        &current_master_key,
        &meta.wrapped_vault_key,
        &meta.wrapped_key_nonce,
        meta.format_version,
        &meta.vault_id,
    )?;
    if !constant_time_eq(
        &verified_key.expose_secret().0,
        &vault_key.expose_secret().0,
    ) {
        return Err(AppError::CorruptedVault);
    }

    let new_params = KdfParams::default();
    let new_salt = generate_random_bytes::<KDF_SALT_LEN>();
    let new_master_key = derive_master_key(new_password, &new_salt, &new_params)?;
    let (new_wrapped_key, new_wrapped_nonce) = wrap_vault_key(
        &new_master_key,
        vault_key,
        meta.format_version,
        &meta.vault_id,
    )?;
    let updated_at = now_unix();

    let tx = conn.transaction().map_err(|_| AppError::Database)?;
    let changed = tx
        .execute(
            "UPDATE vault_meta
             SET kdf_algorithm = ?1,
                 kdf_memory_kib = ?2,
                 kdf_iterations = ?3,
                 kdf_parallelism = ?4,
                 kdf_salt = ?5,
                 wrapped_vault_key = ?6,
                 wrapped_key_nonce = ?7,
                 updated_at = ?8
             WHERE id = 1",
            params![
                KDF_ALGORITHM,
                new_params.memory_kib,
                new_params.iterations,
                new_params.parallelism,
                new_salt.as_slice(),
                new_wrapped_key,
                new_wrapped_nonce.as_slice(),
                updated_at,
            ],
        )
        .map_err(|_| AppError::Database)?;

    if changed != 1 {
        return Err(AppError::CorruptedVault);
    }

    tx.commit().map_err(|_| AppError::Database)?;
    Ok(())
}

fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn join_pair(first: Option<&str>, second: Option<&str>) -> Option<String> {
    match (first, second) {
        (Some(a), Some(b)) => Some(format!("{a} · {b}")),
        (Some(a), None) => Some(a.to_string()),
        (None, Some(b)) => Some(b.to_string()),
        (None, None) => None,
    }
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn last_day_of_month(year: i32, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Derives an ISO `YYYY-MM-DD` expiration date (last day of the month) from card `exp_month` and
/// `exp_year` (accepting both 2-digit years like `"27"` and 4-digit years like `"2028"`).
fn derive_card_expiry(exp_month: Option<&str>, exp_year: Option<&str>) -> Option<String> {
    let month_str = non_empty_trimmed(exp_month)?;
    let year_str = non_empty_trimmed(exp_year)?;

    let month: u32 = month_str.parse().ok()?;
    let raw_year: i32 = year_str.parse().ok()?;
    let year = if (0..=99).contains(&raw_year) && year_str.len() <= 2 {
        2000 + raw_year
    } else if (1900..=9999).contains(&raw_year) {
        raw_year
    } else {
        return None;
    };

    let day = last_day_of_month(year, month)?;
    Some(format!("{year:04}-{month:02}-{day:02}"))
}

/// Builds a lightweight summary safe for list views and in-memory indexing.
///
/// Never exposes passwords, CVVs, PINs, TOTP secrets, Wi-Fi passwords, license keys,
/// or SSH private keys/passphrases.
pub fn summarize_item(
    id: &str,
    payload: &VaultItemPayload,
    updated_at: i64,
    deleted_at: Option<i64>,
) -> VaultItemSummary {
    let subtitle = match payload.kind {
        ItemKind::Login => non_empty_trimmed(payload.username.as_deref()).map(ToOwned::to_owned),
        ItemKind::Card => {
            let digits: String = payload
                .card_number
                .as_deref()
                .unwrap_or_default()
                .chars()
                .filter(|c| c.is_ascii_digit())
                .collect();
            if digits.len() >= 4 {
                Some(format!("•••• {}", &digits[digits.len() - 4..]))
            } else {
                non_empty_trimmed(payload.cardholder.as_deref()).map(ToOwned::to_owned)
            }
        }
        ItemKind::Note => payload
            .notes
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(truncate_subtitle),
        ItemKind::Identity => non_empty_trimmed(payload.email.as_deref())
            .or_else(|| non_empty_trimmed(payload.full_name.as_deref()))
            .map(ToOwned::to_owned),
        ItemKind::Wifi => {
            let ssid = non_empty_trimmed(payload.wifi_ssid.as_deref());
            let security = non_empty_trimmed(payload.wifi_security.as_deref());
            ssid.and_then(|s| join_pair(Some(s), security))
        }
        ItemKind::License => non_empty_trimmed(payload.product_name.as_deref())
            .or_else(|| non_empty_trimmed(payload.licensed_to.as_deref()))
            .map(ToOwned::to_owned),
        ItemKind::SshKey => join_pair(
            non_empty_trimmed(payload.ssh_key_type.as_deref()),
            non_empty_trimmed(payload.ssh_fingerprint.as_deref()),
        ),
    };

    let expires_at = non_empty_trimmed(payload.expires_at.as_deref())
        .map(ToOwned::to_owned)
        .or_else(|| {
            if payload.kind == ItemKind::Card {
                derive_card_expiry(payload.exp_month.as_deref(), payload.exp_year.as_deref())
            } else {
                None
            }
        });

    let has_totp = payload
        .totp
        .as_ref()
        .is_some_and(|t| !t.secret.trim().is_empty());

    let primary_url = payload
        .urls
        .as_ref()
        .and_then(|urls| urls.iter().map(|u| u.trim()).find(|u| !u.is_empty()))
        .map(ToOwned::to_owned);

    let passkey_count = payload.passkeys.as_ref().map_or(0, Vec::len);
    let attachment_count = payload.attachments.as_ref().map_or(0, Vec::len);

    VaultItemSummary {
        id: id.to_string(),
        kind: payload.kind,
        title: payload.title.clone(),
        subtitle,
        favorite: payload.favorite,
        folder_id: payload.folder_id.clone(),
        tags: payload.tags.clone(),
        has_totp,
        primary_url,
        expires_at,
        passkey_count,
        attachment_count,
        updated_at,
        deleted_at,
    }
}

fn truncate_subtitle(line: &str) -> String {
    if line.chars().count() <= NOTE_SUBTITLE_MAX_CHARS {
        return line.to_string();
    }
    let mut out: String = line.chars().take(NOTE_SUBTITLE_MAX_CHARS - 1).collect();
    out.push('…');
    out
}

fn encrypt_item_payload(
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    item_id: &str,
    payload: &VaultItemPayload,
) -> AppResult<(Vec<u8>, [u8; NONCE_LEN])> {
    let plaintext =
        Zeroizing::new(serde_json::to_vec(payload).map_err(|_| AppError::SerializationError)?);
    let aad = build_aad(FORMAT_VERSION, vault_id, item_id);
    encrypt_with_key(vault_key, &plaintext, &aad)
}

fn decrypt_item_payload(
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    item_id: &str,
    ciphertext: &[u8],
    nonce: &[u8],
) -> AppResult<VaultItemPayload> {
    let aad = build_aad(FORMAT_VERSION, vault_id, item_id);
    let plaintext = decrypt_with_key(vault_key, ciphertext, nonce, &aad)?;
    serde_json::from_slice(&plaintext).map_err(|_| AppError::CorruptedVault)
}

fn encrypt_folder_name(
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    folder_id: &str,
    name: &str,
) -> AppResult<(Vec<u8>, [u8; NONCE_LEN])> {
    let payload = FolderPayload {
        name: name.to_string(),
    };
    let plaintext =
        Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| AppError::SerializationError)?);
    let aad = build_aad(FORMAT_VERSION, vault_id, folder_id);
    encrypt_with_key(vault_key, &plaintext, &aad)
}

fn decrypt_folder_name(
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    folder_id: &str,
    ciphertext: &[u8],
    nonce: &[u8],
) -> AppResult<String> {
    let aad = build_aad(FORMAT_VERSION, vault_id, folder_id);
    let plaintext = decrypt_with_key(vault_key, ciphertext, nonce, &aad)?;
    let parsed: FolderPayload =
        serde_json::from_slice(&plaintext).map_err(|_| AppError::CorruptedVault)?;
    Ok(parsed.name)
}

/// Inserts or updates an encrypted item using a fresh 24-byte nonce on every write.
pub fn upsert_item(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    id: Option<&str>,
    payload: &VaultItemPayload,
) -> AppResult<VaultItemDetail> {
    let item_id = match id {
        Some(existing) if !existing.trim().is_empty() => existing.to_string(),
        Some(_) => {
            return Err(AppError::InvalidInput {
                message: "Item ID cannot be empty".to_string(),
            })
        }
        None => Uuid::new_v4().to_string(),
    };

    let (ciphertext, nonce) = encrypt_item_payload(vault_id, vault_key, &item_id, payload)?;
    let now = now_unix();

    let (created_at, deleted_at): (i64, Option<i64>) =
        with_savepoint(conn, "zv_upsert_item", |c| {
            let (rev, device_id) = bump_local_rev(c)?;
            c.query_row(
                "INSERT INTO items (
                 id, encrypted_payload, nonce, created_at, updated_at, deleted_at,
                 rev, last_modified_by, base_rev
             )
             VALUES (?1, ?2, ?3, ?4, ?4, NULL, ?5, ?6, 0)
             ON CONFLICT(id) DO UPDATE SET
                 encrypted_payload = excluded.encrypted_payload,
                 nonce = excluded.nonce,
                 updated_at = excluded.updated_at,
                 rev = excluded.rev,
                 last_modified_by = excluded.last_modified_by
             RETURNING created_at, deleted_at",
                params![item_id, ciphertext, nonce.as_slice(), now, rev, device_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|_| AppError::Database)
        })?;

    Ok(VaultItemDetail {
        id: item_id,
        payload: payload.clone(),
        created_at,
        updated_at: now,
        deleted_at,
    })
}

/// Fetches and decrypts a single item by ID.
pub fn get_item_detail(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    id: &str,
) -> AppResult<VaultItemDetail> {
    let row = conn
        .query_row(
            "SELECT id, encrypted_payload, nonce, created_at, updated_at, deleted_at
             FROM items
             WHERE id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|_| AppError::Database)?;

    let (item_id, ciphertext, nonce, created_at, updated_at, deleted_at) =
        row.ok_or(AppError::ItemNotFound)?;

    let payload = decrypt_item_payload(vault_id, vault_key, &item_id, &ciphertext, &nonce)?;

    Ok(VaultItemDetail {
        id: item_id,
        payload,
        created_at,
        updated_at,
        deleted_at,
    })
}

/// Loads and decrypts all items (active and trashed) from the vault.
pub fn load_all_items(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
) -> AppResult<Vec<VaultItemDetail>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, encrypted_payload, nonce, created_at, updated_at, deleted_at
             FROM items
             ORDER BY updated_at DESC, id ASC",
        )
        .map_err(|_| AppError::Database)?;

    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<i64>>(5)?,
            ))
        })
        .map_err(|_| AppError::Database)?;

    let mut items = Vec::new();
    for row in rows {
        let (item_id, ciphertext, nonce, created_at, updated_at, deleted_at) =
            row.map_err(|_| AppError::Database)?;
        let payload = decrypt_item_payload(vault_id, vault_key, &item_id, &ciphertext, &nonce)?;
        items.push(VaultItemDetail {
            id: item_id,
            payload,
            created_at,
            updated_at,
            deleted_at,
        });
    }

    Ok(items)
}

/// Moves an item to the trash (soft delete).
pub fn trash_item(conn: &Connection, id: &str) -> AppResult<()> {
    let now = now_unix();
    with_savepoint(conn, "zv_trash_item", |c| {
        let (rev, device_id) = bump_local_rev(c)?;
        let changed = c
            .execute(
                "UPDATE items
                 SET deleted_at = ?1, updated_at = ?1, rev = ?2, last_modified_by = ?3
                 WHERE id = ?4",
                params![now, rev, device_id, id],
            )
            .map_err(|_| AppError::Database)?;
        if changed == 0 {
            return Err(AppError::ItemNotFound);
        }
        Ok(())
    })
}

/// Restores a trashed item back to active status.
pub fn restore_item(conn: &Connection, id: &str) -> AppResult<()> {
    let now = now_unix();
    with_savepoint(conn, "zv_restore_item", |c| {
        let (rev, device_id) = bump_local_rev(c)?;
        let changed = c
            .execute(
                "UPDATE items
                 SET deleted_at = NULL, updated_at = ?1, rev = ?2, last_modified_by = ?3
                 WHERE id = ?4",
                params![now, rev, device_id, id],
            )
            .map_err(|_| AppError::Database)?;
        if changed == 0 {
            return Err(AppError::ItemNotFound);
        }
        Ok(())
    })
}

/// Permanently deletes a single item row from SQLite.
pub fn delete_item_forever(conn: &Connection, id: &str) -> AppResult<()> {
    let changed = conn
        .execute("DELETE FROM items WHERE id = ?1", params![id])
        .map_err(|_| AppError::Database)?;
    if changed == 0 {
        return Err(AppError::ItemNotFound);
    }
    Ok(())
}

/// Permanently removes all trashed items and returns the number of deleted rows.
pub fn empty_trash(conn: &Connection) -> AppResult<usize> {
    let deleted = conn
        .execute("DELETE FROM items WHERE deleted_at IS NOT NULL", [])
        .map_err(|_| AppError::Database)?;
    Ok(deleted)
}

/// Inserts a batch of items atomically within a single SQLite transaction.
pub fn batch_insert_items(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    items: &[VaultItemPayload],
) -> AppResult<usize> {
    if items.is_empty() {
        return Ok(0);
    }

    let now = now_unix();
    with_savepoint(conn, "zv_batch_insert", |c| {
        let mut inserted = 0usize;
        let mut stmt = c
            .prepare(
                "INSERT INTO items (
                     id, encrypted_payload, nonce, created_at, updated_at, deleted_at,
                     rev, last_modified_by, base_rev
                 )
                 VALUES (?1, ?2, ?3, ?4, ?4, NULL, ?5, ?6, 0)",
            )
            .map_err(|_| AppError::Database)?;

        for payload in items {
            let item_id = Uuid::new_v4().to_string();
            let (ciphertext, nonce) = encrypt_item_payload(vault_id, vault_key, &item_id, payload)?;
            let (rev, device_id) = bump_local_rev(c)?;
            stmt.execute(params![
                item_id,
                ciphertext,
                nonce.as_slice(),
                now,
                rev,
                device_id
            ])
            .map_err(|_| AppError::Database)?;
            inserted += 1;
        }
        Ok(inserted)
    })
}

/// Lists and decrypts all active (non-deleted) folders.
pub fn list_folders(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
) -> AppResult<Vec<Folder>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, encrypted_name, nonce, updated_at, deleted_at
             FROM folders
             WHERE deleted_at IS NULL
             ORDER BY updated_at ASC, id ASC",
        )
        .map_err(|_| AppError::Database)?;

    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<i64>>(4)?,
            ))
        })
        .map_err(|_| AppError::Database)?;

    let mut folders = Vec::new();
    for row in rows {
        let (folder_id, ciphertext, nonce, updated_at, deleted_at) =
            row.map_err(|_| AppError::Database)?;
        let name = decrypt_folder_name(vault_id, vault_key, &folder_id, &ciphertext, &nonce)?;
        folders.push(Folder {
            id: folder_id,
            name,
            updated_at,
            deleted_at,
        });
    }

    folders.sort_by_key(|f| f.name.to_lowercase());
    Ok(folders)
}

/// Creates or updates an encrypted folder with a fresh 24-byte nonce.
pub fn upsert_folder(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    id: Option<&str>,
    name: &str,
) -> AppResult<Folder> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Folder name cannot be empty".to_string(),
        });
    }

    let folder_id = match id {
        Some(existing) if !existing.trim().is_empty() => existing.to_string(),
        Some(_) => {
            return Err(AppError::InvalidInput {
                message: "Folder ID cannot be empty".to_string(),
            })
        }
        None => Uuid::new_v4().to_string(),
    };

    let (ciphertext, nonce) = encrypt_folder_name(vault_id, vault_key, &folder_id, trimmed)?;
    let now = now_unix();

    let deleted_at: Option<i64> = with_savepoint(conn, "zv_upsert_folder", |c| {
        let (rev, device_id) = bump_local_rev(c)?;
        c.query_row(
            "INSERT INTO folders (
                 id, encrypted_name, nonce, updated_at, deleted_at,
                 rev, last_modified_by, base_rev
             )
             VALUES (?1, ?2, ?3, ?4, NULL, ?5, ?6, 0)
             ON CONFLICT(id) DO UPDATE SET
                 encrypted_name = excluded.encrypted_name,
                 nonce = excluded.nonce,
                 updated_at = excluded.updated_at,
                 rev = excluded.rev,
                 last_modified_by = excluded.last_modified_by
             RETURNING deleted_at",
            params![folder_id, ciphertext, nonce.as_slice(), now, rev, device_id],
            |row| row.get(0),
        )
        .map_err(|_| AppError::Database)
    })?;

    Ok(Folder {
        id: folder_id,
        name: trimmed.to_string(),
        updated_at: now,
        deleted_at,
    })
}

/// Soft-deletes a folder and clears `folder_id` on every item referencing it in a single
/// atomic SQLite transaction.
pub fn delete_folder(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    id: &str,
) -> AppResult<()> {
    let now = now_unix();
    with_savepoint(conn, "zv_delete_folder", |tx| {
        let (folder_rev, device_id) = bump_local_rev(tx)?;
        let changed = tx
            .execute(
                "UPDATE folders
                 SET deleted_at = ?1, updated_at = ?1, rev = ?2, last_modified_by = ?3
                 WHERE id = ?4 AND deleted_at IS NULL",
                params![now, folder_rev, device_id, id],
            )
            .map_err(|_| AppError::Database)?;
        if changed == 0 {
            return Err(AppError::FolderNotFound);
        }

        let existing_rows: Vec<(String, Vec<u8>, Vec<u8>)> = {
            let mut stmt = tx
                .prepare("SELECT id, encrypted_payload, nonce FROM items")
                .map_err(|_| AppError::Database)?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(|_| AppError::Database)?;

            let mut out = Vec::new();
            for row in rows {
                out.push(row.map_err(|_| AppError::Database)?);
            }
            out
        };

        for (item_id, ciphertext, nonce) in existing_rows {
            let mut payload =
                decrypt_item_payload(vault_id, vault_key, &item_id, &ciphertext, &nonce)?;
            if payload.folder_id.as_deref() == Some(id) {
                payload.folder_id = None;
                let (new_ct, new_nonce) =
                    encrypt_item_payload(vault_id, vault_key, &item_id, &payload)?;
                let (item_rev, item_device) = bump_local_rev(tx)?;
                tx.execute(
                    "UPDATE items
                     SET encrypted_payload = ?1, nonce = ?2, updated_at = ?3,
                         rev = ?4, last_modified_by = ?5
                     WHERE id = ?6",
                    params![
                        new_ct,
                        new_nonce.as_slice(),
                        now,
                        item_rev,
                        item_device,
                        item_id
                    ],
                )
                .map_err(|_| AppError::Database)?;
            }
        }

        Ok(())
    })
}

/// Returns the local `sync_state` row, initializing the schema and seeding defaults if absent.
pub fn get_or_init_sync_state(conn: &Connection) -> AppResult<SyncStateRow> {
    ensure_sync_schema(conn)?;
    conn.query_row(
        "SELECT device_id, device_name, local_rev, tls_cert_pem, tls_key_pem, tls_fingerprint, vault_id
         FROM sync_state
         WHERE id = 1",
        [],
        |row| {
            Ok(SyncStateRow {
                device_id: row.get(0)?,
                device_name: row.get(1)?,
                local_rev: row.get(2)?,
                tls_cert_pem: row.get(3)?,
                tls_key_pem: row.get(4)?,
                tls_fingerprint: row.get(5)?,
                vault_id: row.get(6)?,
            })
        },
    )
    .map_err(|_| AppError::Database)
}

/// Stores the self-signed TLS certificate, private key PEM, and SHA-256 fingerprint.
pub fn save_tls_identity(
    conn: &Connection,
    cert_pem: &str,
    key_pem: &str,
    fingerprint: &str,
) -> AppResult<()> {
    let changed = conn
        .execute(
            "UPDATE sync_state
             SET tls_cert_pem = ?1, tls_key_pem = ?2, tls_fingerprint = ?3
             WHERE id = 1",
            params![cert_pem, key_pem, fingerprint],
        )
        .map_err(|_| AppError::Database)?;
    if changed != 1 {
        return Err(AppError::Database);
    }
    Ok(())
}

/// Stores the bound `vault_id` in `sync_state` for a zero-knowledge headless sync database.
/// Returns `AppError::VaultIdMismatch` if a different non-empty `vault_id` is already bound.
pub fn set_sync_vault_id(conn: &Connection, vault_id: &str) -> AppResult<()> {
    let trimmed = vault_id.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Vault ID cannot be empty".to_string(),
        });
    }
    let existing: Option<String> = conn
        .query_row("SELECT vault_id FROM sync_state WHERE id = 1", [], |row| {
            row.get(0)
        })
        .map_err(|_| AppError::Database)?;
    if let Some(current) = existing.as_deref().filter(|s| !s.trim().is_empty()) {
        if current != trimmed {
            return Err(AppError::VaultIdMismatch);
        }
        return Ok(());
    }
    conn.execute(
        "UPDATE sync_state SET vault_id = ?1 WHERE id = 1",
        params![trimmed],
    )
    .map_err(|_| AppError::Database)?;
    Ok(())
}

/// Atomically increments `sync_state.local_rev` and returns `(new_rev, device_id)`.
pub fn bump_local_rev(conn: &Connection) -> AppResult<(i64, String)> {
    conn.query_row(
        "UPDATE sync_state
         SET local_rev = local_rev + 1
         WHERE id = 1
         RETURNING local_rev, device_id",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )
    .map_err(|_| AppError::Database)
}

/// Lists all raw encrypted item and folder records with `rev > since_rev`, ordered ascending.
pub fn list_raw_records_since(
    conn: &Connection,
    since_rev: i64,
) -> AppResult<Vec<RawEncryptedRecord>> {
    let mut records = Vec::new();

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, encrypted_payload, nonce, created_at, updated_at, deleted_at,
                        rev, last_modified_by, base_rev
                 FROM items
                 WHERE rev > ?1
                 ORDER BY rev ASC, id ASC",
            )
            .map_err(|_| AppError::Database)?;
        let rows = stmt
            .query_map(params![since_rev], |row| {
                Ok(RawEncryptedRecord {
                    entity_type: SyncEntityType::Item,
                    entity_id: row.get(0)?,
                    encrypted_payload: row.get(1)?,
                    nonce: row.get(2)?,
                    created_at: row.get(3)?,
                    updated_at: row.get(4)?,
                    deleted_at: row.get(5)?,
                    rev: row.get(6)?,
                    last_modified_by: row.get(7)?,
                    base_rev: row.get(8)?,
                })
            })
            .map_err(|_| AppError::Database)?;
        for row in rows {
            records.push(row.map_err(|_| AppError::Database)?);
        }
    }

    {
        let mut stmt = conn
            .prepare(
                "SELECT id, encrypted_name, nonce, updated_at, deleted_at,
                        rev, last_modified_by, base_rev
                 FROM folders
                 WHERE rev > ?1
                 ORDER BY rev ASC, id ASC",
            )
            .map_err(|_| AppError::Database)?;
        let rows = stmt
            .query_map(params![since_rev], |row| {
                let updated_at: i64 = row.get(3)?;
                Ok(RawEncryptedRecord {
                    entity_type: SyncEntityType::Folder,
                    entity_id: row.get(0)?,
                    encrypted_payload: row.get(1)?,
                    nonce: row.get(2)?,
                    created_at: updated_at,
                    updated_at,
                    deleted_at: row.get(4)?,
                    rev: row.get(5)?,
                    last_modified_by: row.get(6)?,
                    base_rev: row.get(7)?,
                })
            })
            .map_err(|_| AppError::Database)?;
        for row in rows {
            records.push(row.map_err(|_| AppError::Database)?);
        }
    }

    records.sort_by(|a, b| {
        a.rev
            .cmp(&b.rev)
            .then_with(|| a.entity_type.cmp(&b.entity_type))
            .then_with(|| a.entity_id.cmp(&b.entity_id))
    });
    Ok(records)
}

/// Fetches a single raw encrypted record by entity type and ID.
pub fn get_raw_record(
    conn: &Connection,
    entity_type: SyncEntityType,
    entity_id: &str,
) -> AppResult<Option<RawEncryptedRecord>> {
    match entity_type {
        SyncEntityType::Item => conn
            .query_row(
                "SELECT id, encrypted_payload, nonce, created_at, updated_at, deleted_at,
                        rev, last_modified_by, base_rev
                 FROM items
                 WHERE id = ?1",
                params![entity_id],
                |row| {
                    Ok(RawEncryptedRecord {
                        entity_type: SyncEntityType::Item,
                        entity_id: row.get(0)?,
                        encrypted_payload: row.get(1)?,
                        nonce: row.get(2)?,
                        created_at: row.get(3)?,
                        updated_at: row.get(4)?,
                        deleted_at: row.get(5)?,
                        rev: row.get(6)?,
                        last_modified_by: row.get(7)?,
                        base_rev: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(|_| AppError::Database),
        SyncEntityType::Folder => conn
            .query_row(
                "SELECT id, encrypted_name, nonce, updated_at, deleted_at,
                        rev, last_modified_by, base_rev
                 FROM folders
                 WHERE id = ?1",
                params![entity_id],
                |row| {
                    let updated_at: i64 = row.get(3)?;
                    Ok(RawEncryptedRecord {
                        entity_type: SyncEntityType::Folder,
                        entity_id: row.get(0)?,
                        encrypted_payload: row.get(1)?,
                        nonce: row.get(2)?,
                        created_at: updated_at,
                        updated_at,
                        deleted_at: row.get(4)?,
                        rev: row.get(5)?,
                        last_modified_by: row.get(6)?,
                        base_rev: row.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(|_| AppError::Database),
    }
}

/// Applies an incoming encrypted record using a freshly allocated local monotonic `rev`
/// while preserving `record.last_modified_by` and storing the provided `base_rev`.
/// Returns the newly assigned local `rev`.
pub fn apply_raw_record(
    conn: &Connection,
    record: &RawEncryptedRecord,
    base_rev: i64,
) -> AppResult<i64> {
    with_savepoint(conn, "zv_apply_raw_record", |tx| {
        let (new_rev, _) = bump_local_rev(tx)?;

        match record.entity_type {
            SyncEntityType::Item => {
                tx.execute(
                    "INSERT INTO items (
                         id, encrypted_payload, nonce, created_at, updated_at, deleted_at,
                         rev, last_modified_by, base_rev
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                     ON CONFLICT(id) DO UPDATE SET
                         encrypted_payload = excluded.encrypted_payload,
                         nonce = excluded.nonce,
                         created_at = MIN(items.created_at, excluded.created_at),
                         updated_at = excluded.updated_at,
                         deleted_at = excluded.deleted_at,
                         rev = excluded.rev,
                         last_modified_by = excluded.last_modified_by,
                         base_rev = excluded.base_rev",
                    params![
                        record.entity_id,
                        record.encrypted_payload,
                        record.nonce,
                        record.created_at,
                        record.updated_at,
                        record.deleted_at,
                        new_rev,
                        record.last_modified_by,
                        base_rev,
                    ],
                )
                .map_err(|_| AppError::Database)?;
            }
            SyncEntityType::Folder => {
                tx.execute(
                    "INSERT INTO folders (
                         id, encrypted_name, nonce, updated_at, deleted_at,
                         rev, last_modified_by, base_rev
                     )
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(id) DO UPDATE SET
                         encrypted_name = excluded.encrypted_name,
                         nonce = excluded.nonce,
                         updated_at = excluded.updated_at,
                         deleted_at = excluded.deleted_at,
                         rev = excluded.rev,
                         last_modified_by = excluded.last_modified_by,
                         base_rev = excluded.base_rev",
                    params![
                        record.entity_id,
                        record.encrypted_payload,
                        record.nonce,
                        record.updated_at,
                        record.deleted_at,
                        new_rev,
                        record.last_modified_by,
                        base_rev,
                    ],
                )
                .map_err(|_| AppError::Database)?;
            }
        }

        Ok(new_rev)
    })
}

/// Marks all items and folders with `rev <= up_to_rev` as synced by setting `base_rev = rev`.
pub fn mark_all_synced_base_rev(conn: &Connection, up_to_rev: i64) -> AppResult<()> {
    with_savepoint(conn, "zv_mark_synced", |tx| {
        tx.execute(
            "UPDATE items SET base_rev = rev WHERE rev <= ?1 AND base_rev < rev",
            params![up_to_rev],
        )
        .map_err(|_| AppError::Database)?;
        tx.execute(
            "UPDATE folders SET base_rev = rev WHERE rev <= ?1 AND base_rev < rev",
            params![up_to_rev],
        )
        .map_err(|_| AppError::Database)?;
        Ok(())
    })
}

/// Lists all paired sync peers ordered by name and peer ID.
pub fn list_sync_peers(conn: &Connection) -> AppResult<Vec<SyncPeerRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT peer_id, name, address, tls_fingerprint, auth_token_hash,
                    last_pulled_rev, last_pushed_rev, last_synced_at
             FROM sync_peers
             ORDER BY name ASC, peer_id ASC",
        )
        .map_err(|_| AppError::Database)?;
    let rows = stmt
        .query_map([], |row| {
            Ok(SyncPeerRow {
                peer_id: row.get(0)?,
                name: row.get(1)?,
                address: row.get(2)?,
                tls_fingerprint: row.get(3)?,
                auth_token_hash: row.get(4)?,
                last_pulled_rev: row.get(5)?,
                last_pushed_rev: row.get(6)?,
                last_synced_at: row.get(7)?,
            })
        })
        .map_err(|_| AppError::Database)?;
    let mut peers = Vec::new();
    for row in rows {
        peers.push(row.map_err(|_| AppError::Database)?);
    }
    Ok(peers)
}

/// Fetches a single paired sync peer by ID.
pub fn get_sync_peer(conn: &Connection, peer_id: &str) -> AppResult<Option<SyncPeerRow>> {
    conn.query_row(
        "SELECT peer_id, name, address, tls_fingerprint, auth_token_hash,
                last_pulled_rev, last_pushed_rev, last_synced_at
         FROM sync_peers
         WHERE peer_id = ?1",
        params![peer_id],
        |row| {
            Ok(SyncPeerRow {
                peer_id: row.get(0)?,
                name: row.get(1)?,
                address: row.get(2)?,
                tls_fingerprint: row.get(3)?,
                auth_token_hash: row.get(4)?,
                last_pulled_rev: row.get(5)?,
                last_pushed_rev: row.get(6)?,
                last_synced_at: row.get(7)?,
            })
        },
    )
    .optional()
    .map_err(|_| AppError::Database)
}

/// Inserts or updates a paired sync peer record.
pub fn upsert_sync_peer(conn: &Connection, peer: &SyncPeerRow) -> AppResult<()> {
    conn.execute(
        "INSERT INTO sync_peers (
             peer_id, name, address, tls_fingerprint, auth_token_hash,
             last_pulled_rev, last_pushed_rev, last_synced_at
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(peer_id) DO UPDATE SET
             name = excluded.name,
             address = excluded.address,
             tls_fingerprint = excluded.tls_fingerprint,
             auth_token_hash = excluded.auth_token_hash,
             last_pulled_rev = excluded.last_pulled_rev,
             last_pushed_rev = excluded.last_pushed_rev,
             last_synced_at = excluded.last_synced_at",
        params![
            peer.peer_id,
            peer.name,
            peer.address,
            peer.tls_fingerprint,
            peer.auth_token_hash,
            peer.last_pulled_rev,
            peer.last_pushed_rev,
            peer.last_synced_at,
        ],
    )
    .map_err(|_| AppError::Database)?;
    Ok(())
}

/// Removes a paired sync peer by ID. Returns `true` if a row was deleted.
pub fn remove_sync_peer(conn: &Connection, peer_id: &str) -> AppResult<bool> {
    let deleted = conn
        .execute(
            "DELETE FROM sync_peers WHERE peer_id = ?1",
            params![peer_id],
        )
        .map_err(|_| AppError::Database)?;
    Ok(deleted > 0)
}

/// Updates pull/push revision cursors and `last_synced_at` for an existing peer.
pub fn update_peer_cursors(
    conn: &Connection,
    peer_id: &str,
    last_pulled_rev: i64,
    last_pushed_rev: i64,
    last_synced_at: i64,
) -> AppResult<()> {
    let changed = conn
        .execute(
            "UPDATE sync_peers
             SET last_pulled_rev = ?1, last_pushed_rev = ?2, last_synced_at = ?3
             WHERE peer_id = ?4",
            params![last_pulled_rev, last_pushed_rev, last_synced_at, peer_id],
        )
        .map_err(|_| AppError::Database)?;
    if changed == 0 {
        return Err(AppError::SyncError {
            message: "Sync peer not found".to_string(),
        });
    }
    Ok(())
}

/// Inserts or replaces an encrypted sync conflict record.
pub fn insert_sync_conflict(conn: &Connection, conflict: &SyncConflictRow) -> AppResult<()> {
    conn.execute(
        "INSERT OR REPLACE INTO sync_conflicts (
             id, entity_type, entity_id, remote_peer_id,
             remote_encrypted_payload, remote_nonce, remote_updated_at,
             remote_deleted_at, remote_rev, remote_last_modified_by, detected_at
         )
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            conflict.id,
            conflict.entity_type.as_str(),
            conflict.entity_id,
            conflict.remote_peer_id,
            conflict.remote_encrypted_payload,
            conflict.remote_nonce,
            conflict.remote_updated_at,
            conflict.remote_deleted_at,
            conflict.remote_rev,
            conflict.remote_last_modified_by,
            conflict.detected_at,
        ],
    )
    .map_err(|_| AppError::Database)?;
    Ok(())
}

/// Lists all unresolved sync conflicts ordered by detection time ascending.
pub fn list_sync_conflicts(conn: &Connection) -> AppResult<Vec<SyncConflictRow>> {
    let mut stmt = conn
        .prepare(
            "SELECT id, entity_type, entity_id, remote_peer_id,
                    remote_encrypted_payload, remote_nonce, remote_updated_at,
                    remote_deleted_at, remote_rev, remote_last_modified_by, detected_at
             FROM sync_conflicts
             ORDER BY detected_at ASC, id ASC",
        )
        .map_err(|_| AppError::Database)?;
    let rows = stmt
        .query_map([], |row| {
            let entity_type_raw: String = row.get(1)?;
            Ok((
                row.get::<_, String>(0)?,
                entity_type_raw,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, Option<i64>>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, i64>(10)?,
            ))
        })
        .map_err(|_| AppError::Database)?;
    let mut conflicts = Vec::new();
    for row in rows {
        let (
            id,
            entity_type_raw,
            entity_id,
            remote_peer_id,
            remote_encrypted_payload,
            remote_nonce,
            remote_updated_at,
            remote_deleted_at,
            remote_rev,
            remote_last_modified_by,
            detected_at,
        ) = row.map_err(|_| AppError::Database)?;
        let entity_type =
            SyncEntityType::from_db_str(&entity_type_raw).ok_or(AppError::CorruptedVault)?;
        conflicts.push(SyncConflictRow {
            id,
            entity_type,
            entity_id,
            remote_peer_id,
            remote_encrypted_payload,
            remote_nonce,
            remote_updated_at,
            remote_deleted_at,
            remote_rev,
            remote_last_modified_by,
            detected_at,
        });
    }
    Ok(conflicts)
}

/// Fetches a single unresolved sync conflict by ID.
pub fn get_sync_conflict(conn: &Connection, id: &str) -> AppResult<Option<SyncConflictRow>> {
    let row = conn
        .query_row(
            "SELECT id, entity_type, entity_id, remote_peer_id,
                    remote_encrypted_payload, remote_nonce, remote_updated_at,
                    remote_deleted_at, remote_rev, remote_last_modified_by, detected_at
             FROM sync_conflicts
             WHERE id = ?1",
            params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, i64>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, i64>(10)?,
                ))
            },
        )
        .optional()
        .map_err(|_| AppError::Database)?;

    let Some((
        id,
        entity_type_raw,
        entity_id,
        remote_peer_id,
        remote_encrypted_payload,
        remote_nonce,
        remote_updated_at,
        remote_deleted_at,
        remote_rev,
        remote_last_modified_by,
        detected_at,
    )) = row
    else {
        return Ok(None);
    };

    let entity_type =
        SyncEntityType::from_db_str(&entity_type_raw).ok_or(AppError::CorruptedVault)?;
    Ok(Some(SyncConflictRow {
        id,
        entity_type,
        entity_id,
        remote_peer_id,
        remote_encrypted_payload,
        remote_nonce,
        remote_updated_at,
        remote_deleted_at,
        remote_rev,
        remote_last_modified_by,
        detected_at,
    }))
}

/// Deletes a resolved sync conflict by ID, returning `AppError::ConflictNotFound` if absent.
pub fn delete_sync_conflict(conn: &Connection, id: &str) -> AppResult<()> {
    let deleted = conn
        .execute("DELETE FROM sync_conflicts WHERE id = ?1", params![id])
        .map_err(|_| AppError::Database)?;
    if deleted == 0 {
        return Err(AppError::ConflictNotFound);
    }
    Ok(())
}

/// Creates or opens a zero-knowledge headless sync database without `vault_meta`.
///
/// The resulting SQLite file stores only encrypted item/folder blobs, sync cursors,
/// peer records, TLS identity, and an optional bound `vault_id` inside `sync_state`,
/// so it can never impersonate a locally decryptable vault. Returns this node's `device_id`.
pub fn create_headless_sync_db(path: &Path, vault_id: Option<&str>) -> AppResult<String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;
        }
    }

    let existed = path.exists();
    let conn = open_connection(path)?;

    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = fs::metadata(path) {
            let mut perms = metadata.permissions();
            perms.set_mode(0o600);
            let _ = fs::set_permissions(path, perms);
        }
    }
    let _ = existed;

    let state = get_or_init_sync_state(&conn)?;
    if let Some(vid) = vault_id.map(str::trim).filter(|s| !s.is_empty()) {
        set_sync_vault_id(&conn, vid)?;
    }
    Ok(state.device_id)
}

/// Inserts a content-addressed encrypted attachment chunk if its hash is not already stored.
pub fn put_attachment_chunk(conn: &Connection, chunk: &AttachmentChunkRow) -> AppResult<()> {
    if chunk.chunk_hash.trim().is_empty() {
        return Err(AppError::InvalidInput {
            message: "Attachment chunk hash cannot be empty".to_string(),
        });
    }
    let size_bytes = i64::try_from(chunk.size_bytes).map_err(|_| AppError::InvalidInput {
        message: "Attachment chunk size exceeds supported bounds".to_string(),
    })?;
    conn.execute(
        "INSERT OR IGNORE INTO attachment_chunks (
            chunk_hash, encrypted_chunk, nonce, size_bytes, created_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            chunk.chunk_hash,
            chunk.encrypted_chunk,
            chunk.nonce,
            size_bytes,
            chunk.created_at,
        ],
    )
    .map_err(|_| AppError::Database)?;
    Ok(())
}

/// Loads an encrypted attachment chunk by its content hash, returning `None` if absent.
pub fn get_attachment_chunk(
    conn: &Connection,
    chunk_hash: &str,
) -> AppResult<Option<AttachmentChunkRow>> {
    let row = conn
        .query_row(
            "SELECT chunk_hash, encrypted_chunk, nonce, size_bytes, created_at
             FROM attachment_chunks
             WHERE chunk_hash = ?1",
            params![chunk_hash],
            |r| {
                let raw_size: i64 = r.get(3)?;
                Ok(AttachmentChunkRow {
                    chunk_hash: r.get(0)?,
                    encrypted_chunk: r.get(1)?,
                    nonce: r.get(2)?,
                    size_bytes: usize::try_from(raw_size).unwrap_or(0),
                    created_at: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(|_| AppError::Database)?;
    Ok(row)
}

/// Returns `true` if `attachment_chunks` already contains a chunk with `chunk_hash`.
pub fn has_attachment_chunk(conn: &Connection, chunk_hash: &str) -> AppResult<bool> {
    let exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM attachment_chunks WHERE chunk_hash = ?1 LIMIT 1",
            params![chunk_hash],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| AppError::Database)?;
    Ok(exists.is_some())
}

/// Lists all content hashes currently stored in `attachment_chunks`.
pub fn list_attachment_chunk_hashes(conn: &Connection) -> AppResult<Vec<String>> {
    let mut stmt = conn
        .prepare("SELECT chunk_hash FROM attachment_chunks ORDER BY chunk_hash ASC")
        .map_err(|_| AppError::Database)?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|_| AppError::Database)?;
    let mut hashes = Vec::new();
    for hash in rows {
        hashes.push(hash.map_err(|_| AppError::Database)?);
    }
    Ok(hashes)
}

/// Deletes every chunk whose hash is not present in `referenced_hashes` and returns the count removed.
pub fn delete_orphan_attachment_chunks(
    conn: &Connection,
    referenced_hashes: &HashSet<String>,
) -> AppResult<usize> {
    with_savepoint(conn, "sp_delete_orphan_chunks", |tx_conn| {
        let all_hashes = list_attachment_chunk_hashes(tx_conn)?;
        let mut deleted = 0usize;
        for hash in all_hashes {
            if !referenced_hashes.contains(&hash) {
                let changed = tx_conn
                    .execute(
                        "DELETE FROM attachment_chunks WHERE chunk_hash = ?1",
                        params![hash],
                    )
                    .map_err(|_| AppError::Database)?;
                deleted += changed;
            }
        }
        Ok(deleted)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{CustomField, PasswordHistoryEntry, TotpAlgorithm, TotpConfig};
    use std::path::PathBuf;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("{}-{}", prefix, Uuid::new_v4()));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self { path: dir }
        }

        fn db_path(&self) -> PathBuf {
            self.path.join("vault.db")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_login(folder_id: Option<String>) -> VaultItemPayload {
        VaultItemPayload {
            kind: ItemKind::Login,
            title: "SuperSecretGitHubTitle".to_string(),
            favorite: true,
            folder_id,
            tags: vec!["dev".to_string()],
            notes: "RecoveryNoteToken999".to_string(),
            custom_fields: vec![CustomField {
                id: "cf-1".to_string(),
                label: "PIN".to_string(),
                value: "HiddenFieldValue888".to_string(),
                hidden: true,
            }],
            username: Some("alice.secret@example.org".to_string()),
            password: Some("UltraS3cr3t!LoginPwd42".to_string()),
            password_updated_at: Some(1_700_000_000),
            password_history: Some(vec![PasswordHistoryEntry {
                password: "PreviousSecretPassword1!".to_string(),
                changed_at: 1_690_000_000,
            }]),
            urls: Some(vec!["https://github.com/login".to_string()]),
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
        }
    }

    fn sample_card(folder_id: Option<String>) -> VaultItemPayload {
        VaultItemPayload {
            kind: ItemKind::Card,
            title: "PlatinumBankCardTitle".to_string(),
            favorite: false,
            folder_id,
            tags: vec!["finance".to_string()],
            notes: String::new(),
            custom_fields: vec![],
            username: None,
            password: None,
            password_updated_at: None,
            password_history: None,
            urls: None,
            totp: None,
            cardholder: Some("Alice Cardholder".to_string()),
            card_number: Some("4532 0151 1283 0366".to_string()),
            exp_month: Some("12".to_string()),
            exp_year: Some("2030".to_string()),
            cvv: Some("987".to_string()),
            pin: Some("4321".to_string()),
            ..Default::default()
        }
    }

    fn sample_note(folder_id: Option<String>) -> VaultItemPayload {
        let long_line = "FirstLineOfSecretNote".repeat(5);
        VaultItemPayload {
            kind: ItemKind::Note,
            title: "PrivateSafeNoteTitle".to_string(),
            favorite: false,
            folder_id,
            tags: vec![],
            notes: format!("{long_line}\nSecond line should not be in subtitle"),
            custom_fields: vec![],
            username: None,
            password: None,
            password_updated_at: None,
            password_history: None,
            urls: None,
            totp: None,
            cardholder: None,
            card_number: None,
            exp_month: None,
            exp_year: None,
            cvv: None,
            pin: None,
            ..Default::default()
        }
    }

    #[test]
    fn create_unlock_and_reject_wrong_password_with_owasp_params() {
        let dir = TempDir::new("zv-create-unlock");
        let db_path = dir.db_path();

        let (created_meta, created_key) =
            create_vault_db(&db_path, "Master!Correct#2026").expect("create vault");
        assert_eq!(created_meta.format_version, FORMAT_VERSION);
        assert_eq!(created_meta.kdf_algorithm, "argon2id");
        assert_eq!(created_meta.kdf_memory_kib, 65_536);
        assert_eq!(created_meta.kdf_iterations, 3);
        assert_eq!(created_meta.kdf_parallelism, 4);

        // Creating again at the same path must fail.
        assert!(matches!(
            create_vault_db(&db_path, "Master!Correct#2026"),
            Err(AppError::VaultAlreadyExists)
        ));

        // Unlocking missing file returns VaultNotFound.
        assert!(matches!(
            unlock_vault_db(&dir.path.join("missing.db"), "pw"),
            Err(AppError::VaultNotFound)
        ));

        // Unlocking with the correct password yields the exact same VaultKey.
        let (unlocked_meta, unlocked_key) =
            unlock_vault_db(&db_path, "Master!Correct#2026").expect("unlock vault");
        assert_eq!(unlocked_meta.vault_id, created_meta.vault_id);
        assert!(constant_time_eq(
            &created_key.expose_secret().0,
            &unlocked_key.expose_secret().0
        ));

        // Wrong password returns InvalidMasterPassword.
        assert!(matches!(
            unlock_vault_db(&db_path, "Wrong!Password#2026"),
            Err(AppError::InvalidMasterPassword)
        ));
    }

    #[test]
    fn one_byte_tampering_returns_corrupted_vault() {
        let dir = TempDir::new("zv-tamper");
        let db_path = dir.db_path();
        let (meta, key) = create_vault_db(&db_path, "Master!Tamper#1").expect("create vault");
        let conn = open_connection(&db_path).expect("open conn");

        let item = upsert_item(&conn, &meta.vault_id, &key, None, &sample_login(None))
            .expect("insert item");

        let mut ct: Vec<u8> = conn
            .query_row(
                "SELECT encrypted_payload FROM items WHERE id = ?1",
                params![item.id],
                |r| r.get(0),
            )
            .expect("read ciphertext");
        let mid = ct.len() / 2;
        ct[mid] ^= 0x01;
        conn.execute(
            "UPDATE items SET encrypted_payload = ?1 WHERE id = ?2",
            params![ct, item.id],
        )
        .expect("tamper row");

        assert!(matches!(
            get_item_detail(&conn, &meta.vault_id, &key, &item.id),
            Err(AppError::CorruptedVault)
        ));
        assert!(matches!(
            load_all_items(&conn, &meta.vault_id, &key),
            Err(AppError::CorruptedVault)
        ));
    }

    #[test]
    fn row_transplantation_fails_aad_check() {
        let dir = TempDir::new("zv-transplant");
        let db_path = dir.db_path();
        let (meta, key) = create_vault_db(&db_path, "Master!Transplant#1").expect("create vault");
        let conn = open_connection(&db_path).expect("open conn");

        let item_a = upsert_item(&conn, &meta.vault_id, &key, None, &sample_login(None))
            .expect("insert item A");
        let item_b = upsert_item(&conn, &meta.vault_id, &key, None, &sample_card(None))
            .expect("insert item B");

        let (ct_a, nonce_a): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT encrypted_payload, nonce FROM items WHERE id = ?1",
                params![item_a.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("read item A blob");

        conn.execute(
            "UPDATE items SET encrypted_payload = ?1, nonce = ?2 WHERE id = ?3",
            params![ct_a, nonce_a, item_b.id],
        )
        .expect("transplant blob onto B");

        assert!(matches!(
            get_item_detail(&conn, &meta.vault_id, &key, &item_b.id),
            Err(AppError::CorruptedVault)
        ));
    }

    #[test]
    fn cross_vault_aad_mismatch_fails_decryption() {
        let dir = TempDir::new("zv-cross-vault");
        let db_a = dir.path.join("a.db");
        let db_b = dir.path.join("b.db");

        let (meta_a, key_a) = create_vault_db(&db_a, "VaultAPassword!1").expect("create A");
        let (meta_b, _key_b) = create_vault_db(&db_b, "VaultBPassword!1").expect("create B");
        let conn_a = open_connection(&db_a).expect("open A");

        let item = upsert_item(&conn_a, &meta_a.vault_id, &key_a, None, &sample_login(None))
            .expect("insert A");

        // Attempting to decrypt vault A's row using vault B's vault_id must fail even with key_a.
        assert!(matches!(
            get_item_detail(&conn_a, &meta_b.vault_id, &key_a, &item.id),
            Err(AppError::CorruptedVault)
        ));
    }

    #[test]
    fn rekey_preserves_all_items_and_folders() {
        let dir = TempDir::new("zv-rekey");
        let db_path = dir.db_path();
        let old_pw = "OldMasterPassword!2026";
        let new_pw = "NewMasterPassword!2027";

        let (meta, vault_key) = create_vault_db(&db_path, old_pw).expect("create vault");
        let conn = open_connection(&db_path).expect("open conn");

        let folder = upsert_folder(&conn, &meta.vault_id, &vault_key, None, "WorkAccounts")
            .expect("create folder");
        let item = upsert_item(
            &conn,
            &meta.vault_id,
            &vault_key,
            None,
            &sample_login(Some(folder.id.clone())),
        )
        .expect("create item");
        drop(conn);

        // Wrong current password must fail rekey.
        assert!(matches!(
            rekey_vault_db(&db_path, "WrongCurrentPassword!", new_pw, &vault_key),
            Err(AppError::InvalidMasterPassword)
        ));

        rekey_vault_db(&db_path, old_pw, new_pw, &vault_key).expect("rekey vault");

        // Old password must now be rejected.
        assert!(matches!(
            unlock_vault_db(&db_path, old_pw),
            Err(AppError::InvalidMasterPassword)
        ));

        // New password unlocks with same vault_id and vault_key, preserving all rows.
        let (rekeyed_meta, rekeyed_key) = unlock_vault_db(&db_path, new_pw).expect("unlock new");
        assert_eq!(rekeyed_meta.vault_id, meta.vault_id);
        assert_ne!(rekeyed_meta.kdf_salt, meta.kdf_salt);
        assert_ne!(rekeyed_meta.wrapped_key_nonce, meta.wrapped_key_nonce);
        assert!(constant_time_eq(
            &rekeyed_key.expose_secret().0,
            &vault_key.expose_secret().0
        ));

        let conn = open_connection(&db_path).expect("reopen conn");
        let items = load_all_items(&conn, &rekeyed_meta.vault_id, &rekeyed_key).expect("items");
        let folders = list_folders(&conn, &rekeyed_meta.vault_id, &rekeyed_key).expect("folders");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, item.id);
        assert_eq!(items[0].payload, item.payload);
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].name, "WorkAccounts");
    }

    #[test]
    fn consecutive_upserts_generate_distinct_nonces() {
        let dir = TempDir::new("zv-nonces");
        let db_path = dir.db_path();
        let (meta, key) = create_vault_db(&db_path, "NonceTestPassword!1").expect("create vault");
        let conn = open_connection(&db_path).expect("open conn");

        let mut payload = sample_login(None);
        let first = upsert_item(&conn, &meta.vault_id, &key, None, &payload).expect("first upsert");
        let nonce_1: Vec<u8> = conn
            .query_row(
                "SELECT nonce FROM items WHERE id = ?1",
                params![first.id],
                |r| r.get(0),
            )
            .expect("nonce 1");

        payload.title = "UpdatedTitle".to_string();
        upsert_item(&conn, &meta.vault_id, &key, Some(&first.id), &payload).expect("second upsert");
        let nonce_2: Vec<u8> = conn
            .query_row(
                "SELECT nonce FROM items WHERE id = ?1",
                params![first.id],
                |r| r.get(0),
            )
            .expect("nonce 2");

        assert_eq!(nonce_1.len(), NONCE_LEN);
        assert_eq!(nonce_2.len(), NONCE_LEN);
        assert_ne!(nonce_1, nonce_2);
    }

    #[test]
    fn raw_db_bytes_contain_zero_plaintext_secrets() {
        let dir = TempDir::new("zv-no-plaintext");
        let db_path = dir.db_path();
        let (meta, key) = create_vault_db(&db_path, "ZeroPlaintext!2026").expect("create vault");
        let conn = open_connection(&db_path).expect("open conn");

        let folder = upsert_folder(&conn, &meta.vault_id, &key, None, "UltraSecretFolderName")
            .expect("insert folder");
        upsert_item(
            &conn,
            &meta.vault_id,
            &key,
            None,
            &sample_login(Some(folder.id.clone())),
        )
        .expect("insert login");
        upsert_item(
            &conn,
            &meta.vault_id,
            &key,
            None,
            &sample_card(Some(folder.id.clone())),
        )
        .expect("insert card");
        upsert_item(&conn, &meta.vault_id, &key, None, &sample_note(None)).expect("insert note");

        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint");
        drop(conn);

        let mut combined_bytes = fs::read(&db_path).expect("read vault.db");
        for suffix in ["-wal", "-shm"] {
            let sidecar = dir.path.join(format!("vault.db{suffix}"));
            if sidecar.exists() {
                combined_bytes.extend(fs::read(sidecar).expect("read sidecar"));
            }
        }

        let forbidden = [
            "SuperSecretGitHubTitle",
            "alice.secret@example.org",
            "UltraS3cr3t!LoginPwd42",
            "PreviousSecretPassword1!",
            "JBSWY3DPEHPK3PXP",
            "RecoveryNoteToken999",
            "HiddenFieldValue888",
            "PlatinumBankCardTitle",
            "Alice Cardholder",
            "4532 0151 1283 0366",
            // Match short numeric secrets with their JSON keys to avoid random
            // 3-4 char hex collisions in UUID v4 strings or ciphertext bytes.
            "\"cvv\":\"987\"",
            "\"pin\":\"4321\"",
            "\"cvv\"",
            "\"pin\"",
            "PrivateSafeNoteTitle",
            "FirstLineOfSecretNote",
            "UltraSecretFolderName",
            "ZeroPlaintext!2026",
        ];

        for needle in forbidden {
            let found = combined_bytes
                .windows(needle.len())
                .any(|w| w == needle.as_bytes());
            assert!(!found, "Plaintext leaked to disk in vault.db: {needle:?}");
        }
    }

    #[test]
    fn summarize_item_masks_card_and_truncates_note_without_leaking_secrets() {
        let login = sample_login(None);
        let login_sum = summarize_item("id-1", &login, 100, None);
        assert_eq!(
            login_sum.subtitle.as_deref(),
            Some("alice.secret@example.org")
        );
        assert!(login_sum.has_totp);
        assert_eq!(
            login_sum.primary_url.as_deref(),
            Some("https://github.com/login")
        );

        let card = sample_card(None);
        let card_sum = summarize_item("id-2", &card, 101, None);
        assert_eq!(card_sum.subtitle.as_deref(), Some("•••• 0366"));

        let note = sample_note(None);
        let note_sum = summarize_item("id-3", &note, 102, None);
        let note_sub = note_sum.subtitle.expect("note subtitle");
        assert!(note_sub.chars().count() <= NOTE_SUBTITLE_MAX_CHARS);
        assert!(!note_sub.contains("Second line"));
    }

    #[test]
    fn trash_restore_batch_insert_and_delete_folder_clear_references() {
        let dir = TempDir::new("zv-crud");
        let db_path = dir.db_path();
        let (meta, key) = create_vault_db(&db_path, "CrudTestPassword!1").expect("create vault");
        let conn = open_connection(&db_path).expect("open conn");

        let folder =
            upsert_folder(&conn, &meta.vault_id, &key, None, "Finance").expect("create folder");
        let batch = vec![
            sample_login(Some(folder.id.clone())),
            sample_card(Some(folder.id.clone())),
            sample_note(None),
        ];
        let count = batch_insert_items(&conn, &meta.vault_id, &key, &batch).expect("batch insert");
        assert_eq!(count, 3);

        let all = load_all_items(&conn, &meta.vault_id, &key).expect("load all");
        assert_eq!(all.len(), 3);

        // Delete folder: folder is soft-deleted and items pointing to it have folder_id cleared.
        delete_folder(&conn, &meta.vault_id, &key, &folder.id).expect("delete folder");
        assert!(list_folders(&conn, &meta.vault_id, &key)
            .expect("list folders")
            .is_empty());
        assert!(matches!(
            delete_folder(&conn, &meta.vault_id, &key, &folder.id),
            Err(AppError::FolderNotFound)
        ));

        let after_del = load_all_items(&conn, &meta.vault_id, &key).expect("load after del");
        assert!(after_del.iter().all(|i| i.payload.folder_id.is_none()));

        // Trash, restore, re-trash, empty_trash, and delete_forever.
        let id0 = &after_del[0].id;
        let id1 = &after_del[1].id;
        trash_item(&conn, id0).expect("trash");
        assert!(get_item_detail(&conn, &meta.vault_id, &key, id0)
            .expect("get trashed")
            .deleted_at
            .is_some());

        restore_item(&conn, id0).expect("restore");
        assert!(get_item_detail(&conn, &meta.vault_id, &key, id0)
            .expect("get restored")
            .deleted_at
            .is_none());

        trash_item(&conn, id0).expect("trash again");
        assert_eq!(empty_trash(&conn).expect("empty trash"), 1);
        assert!(matches!(
            get_item_detail(&conn, &meta.vault_id, &key, id0),
            Err(AppError::ItemNotFound)
        ));

        delete_item_forever(&conn, id1).expect("delete forever");
        assert_eq!(
            load_all_items(&conn, &meta.vault_id, &key)
                .expect("remaining")
                .len(),
            1
        );
    }

    #[test]
    fn v01_payload_json_deserializes_backward_compatibly() {
        let v01_json = r#"{
            "kind": "login",
            "title": "Legacy GitHub",
            "favorite": false,
            "folderId": null,
            "tags": ["dev"],
            "notes": "",
            "customFields": [],
            "username": "legacy@example.com",
            "password": "LegacyPassword!1",
            "urls": ["https://github.com"]
        }"#;

        let decoded: VaultItemPayload =
            serde_json::from_str(v01_json).expect("deserialize v0.1 payload");
        assert_eq!(decoded.kind, ItemKind::Login);
        assert_eq!(decoded.username.as_deref(), Some("legacy@example.com"));
        assert!(decoded.auto_type_sequence.is_none());
        assert!(decoded.expires_at.is_none());
        assert!(decoded.full_name.is_none());
        assert!(decoded.wifi_ssid.is_none());
        assert!(decoded.license_key.is_none());
        assert!(decoded.ssh_private_key.is_none());

        let reencoded = serde_json::to_value(&decoded).expect("reencode");
        assert!(reencoded.get("wifiSsid").is_none());
        assert!(reencoded.get("sshPrivateKey").is_none());
        assert!(reencoded.get("licenseKey").is_none());
    }

    #[test]
    fn v01_settings_json_deserializes_with_v02_defaults() {
        use crate::config::{DEFAULT_QUICK_ACCESS_SHORTCUT, DEFAULT_QUICK_UNLOCK_MAX_DAYS};
        use crate::models::AppSettings;

        let v01_settings = r#"{
            "recentVaultPath": "/home/alice/personal.vaultdb",
            "autoLockMinutes": 10,
            "lockOnMinimize": true,
            "clipboardClearSeconds": 30,
            "passwordHistoryLimit": 15
        }"#;

        let decoded: AppSettings =
            serde_json::from_str(v01_settings).expect("deserialize v0.1 settings");
        assert_eq!(
            decoded.recent_vault_path.as_deref(),
            Some("/home/alice/personal.vaultdb")
        );
        assert_eq!(decoded.auto_lock_minutes, 10);
        assert!(decoded.lock_on_minimize);
        assert_eq!(decoded.clipboard_clear_seconds, 30);
        assert_eq!(decoded.password_history_limit, 15);
        assert_eq!(decoded.quick_access_shortcut, DEFAULT_QUICK_ACCESS_SHORTCUT);
        assert!(!decoded.quick_unlock_enabled);
        assert_eq!(decoded.quick_unlock_max_days, DEFAULT_QUICK_UNLOCK_MAX_DAYS);
        assert!(decoded.vault_profiles.is_empty());
    }

    #[test]
    fn summarize_new_templates_never_leaks_secrets() {
        let identity = VaultItemPayload {
            kind: ItemKind::Identity,
            title: "My ID".to_string(),
            full_name: Some("Alice Doe".to_string()),
            document_id: Some("DOC-SECRET-999".to_string()),
            email: Some("alice@example.org".to_string()),
            ..Default::default()
        };
        let id_sum = summarize_item("id-1", &identity, 1, None);
        assert_eq!(id_sum.subtitle.as_deref(), Some("alice@example.org"));
        let id_json = serde_json::to_string(&id_sum).expect("serialize");
        assert!(!id_json.contains("DOC-SECRET-999"));

        let identity_no_email = VaultItemPayload {
            email: Some("   ".to_string()),
            ..identity
        };
        assert_eq!(
            summarize_item("id-1b", &identity_no_email, 1, None)
                .subtitle
                .as_deref(),
            Some("Alice Doe")
        );

        let wifi = VaultItemPayload {
            kind: ItemKind::Wifi,
            title: "Home WiFi".to_string(),
            wifi_ssid: Some("Casa5G".to_string()),
            wifi_password: Some("SuperWifiSecret!42".to_string()),
            wifi_security: Some("WPA3".to_string()),
            wifi_hidden: Some(false),
            ..Default::default()
        };
        let wifi_sum = summarize_item("id-2", &wifi, 2, None);
        assert_eq!(wifi_sum.subtitle.as_deref(), Some("Casa5G · WPA3"));
        assert!(!serde_json::to_string(&wifi_sum)
            .expect("serialize")
            .contains("SuperWifiSecret!42"));

        let wifi_no_sec = VaultItemPayload {
            wifi_security: None,
            ..wifi
        };
        assert_eq!(
            summarize_item("id-2b", &wifi_no_sec, 2, None)
                .subtitle
                .as_deref(),
            Some("Casa5G")
        );

        let license = VaultItemPayload {
            kind: ItemKind::License,
            title: "Pro App".to_string(),
            product_name: Some("Sublime Studio".to_string()),
            license_key: Some("XXXX-SECRET-KEY-9999".to_string()),
            licensed_to: Some("Alice".to_string()),
            expires_at: Some("2027-05-01".to_string()),
            ..Default::default()
        };
        let lic_sum = summarize_item("id-3", &license, 3, None);
        assert_eq!(lic_sum.subtitle.as_deref(), Some("Sublime Studio"));
        assert_eq!(lic_sum.expires_at.as_deref(), Some("2027-05-01"));
        assert!(!serde_json::to_string(&lic_sum)
            .expect("serialize")
            .contains("XXXX-SECRET-KEY-9999"));

        let lic_fallback = VaultItemPayload {
            product_name: None,
            ..license
        };
        assert_eq!(
            summarize_item("id-3b", &lic_fallback, 3, None)
                .subtitle
                .as_deref(),
            Some("Alice")
        );

        let ssh = VaultItemPayload {
            kind: ItemKind::SshKey,
            title: "Prod Server".to_string(),
            ssh_key_type: Some("ed25519".to_string()),
            ssh_fingerprint: Some("SHA256:abcdef123456".to_string()),
            ssh_private_key: Some("BEGIN OPENSSH PRIVATE KEY SECRET".to_string()),
            ssh_passphrase: Some("SshPassphraseSecret!".to_string()),
            ..Default::default()
        };
        let ssh_sum = summarize_item("id-4", &ssh, 4, None);
        assert_eq!(
            ssh_sum.subtitle.as_deref(),
            Some("ed25519 · SHA256:abcdef123456")
        );
        let ssh_json = serde_json::to_string(&ssh_sum).expect("serialize");
        assert!(!ssh_json.contains("BEGIN OPENSSH PRIVATE KEY SECRET"));
        assert!(!ssh_json.contains("SshPassphraseSecret!"));

        let ssh_type_only = VaultItemPayload {
            ssh_fingerprint: None,
            ..ssh.clone()
        };
        assert_eq!(
            summarize_item("id-4b", &ssh_type_only, 4, None)
                .subtitle
                .as_deref(),
            Some("ed25519")
        );

        let ssh_fp_only = VaultItemPayload {
            ssh_key_type: None,
            ..ssh
        };
        assert_eq!(
            summarize_item("id-4c", &ssh_fp_only, 4, None)
                .subtitle
                .as_deref(),
            Some("SHA256:abcdef123456")
        );
    }

    #[test]
    fn card_expiry_derivation_handles_two_digit_years_and_leap_years() {
        assert_eq!(
            derive_card_expiry(Some("02"), Some("2028")),
            Some("2028-02-29".to_string())
        );
        assert_eq!(
            derive_card_expiry(Some("2"), Some("28")),
            Some("2028-02-29".to_string())
        );
        assert_eq!(
            derive_card_expiry(Some("02"), Some("2027")),
            Some("2027-02-28".to_string())
        );
        assert_eq!(
            derive_card_expiry(Some("02"), Some("27")),
            Some("2027-02-28".to_string())
        );
        assert_eq!(
            derive_card_expiry(Some("02"), Some("2100")),
            Some("2100-02-28".to_string())
        );
        assert_eq!(
            derive_card_expiry(Some("04"), Some("2027")),
            Some("2027-04-30".to_string())
        );
        assert_eq!(
            derive_card_expiry(Some("12"), Some("2030")),
            Some("2030-12-31".to_string())
        );
        assert_eq!(derive_card_expiry(Some("13"), Some("2027")), None);
        assert_eq!(derive_card_expiry(Some("00"), Some("2027")), None);
        assert_eq!(derive_card_expiry(Some("02"), Some("abc")), None);

        // summarize_item uses explicit expires_at over card derivation when present.
        let mut card = sample_card(None);
        assert_eq!(
            summarize_item("c-1", &card, 1, None).expires_at.as_deref(),
            Some("2030-12-31")
        );
        card.expires_at = Some("2029-06-15".to_string());
        assert_eq!(
            summarize_item("c-2", &card, 1, None).expires_at.as_deref(),
            Some("2029-06-15")
        );
    }

    #[test]
    fn legacy_v01_db_migrates_cleanly_preserving_items_and_seeding_sync_state() {
        let dir = TempDir::new("zv-legacy-migrate");
        let db_path = dir.db_path();

        let vault_id = Uuid::new_v4().to_string();
        let salt = generate_random_bytes::<KDF_SALT_LEN>();
        let kdf = KdfParams::default();
        let master_key = derive_master_key("LegacyPass!2026", &salt, &kdf).expect("derive");
        let vault_key = generate_vault_key();
        let (wrapped, wrapped_nonce) =
            wrap_vault_key(&master_key, &vault_key, FORMAT_VERSION, &vault_id).expect("wrap");

        let item_id = Uuid::new_v4().to_string();
        let payload = sample_login(None);
        let (ct, nonce) =
            encrypt_item_payload(&vault_id, &vault_key, &item_id, &payload).expect("encrypt");

        // Build a raw v0.1 database without rev, last_modified_by, base_rev, or sync_* tables.
        {
            let conn = Connection::open(&db_path).expect("raw open");
            conn.execute_batch(SCHEMA_SQL).expect("legacy schema");
            conn.execute(
                "INSERT INTO vault_meta (
                    id, format_version, vault_id, kdf_algorithm,
                    kdf_memory_kib, kdf_iterations, kdf_parallelism,
                    kdf_salt, wrapped_vault_key, wrapped_key_nonce,
                    created_at, updated_at
                ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 100, 100)",
                params![
                    FORMAT_VERSION,
                    vault_id,
                    KDF_ALGORITHM,
                    kdf.memory_kib,
                    kdf.iterations,
                    kdf.parallelism,
                    salt.as_slice(),
                    wrapped,
                    wrapped_nonce.as_slice(),
                ],
            )
            .expect("insert meta");
            conn.execute(
                "INSERT INTO items (id, encrypted_payload, nonce, created_at, updated_at, deleted_at)
                 VALUES (?1, ?2, ?3, 100, 100, NULL)",
                params![item_id, ct, nonce.as_slice()],
            )
            .expect("insert legacy item");
        }

        // Opening via open_connection must auto-migrate cleanly.
        let conn = open_connection(&db_path).expect("open migrated");
        assert!(table_has_column(&conn, "items", "rev").expect("items.rev"));
        assert!(table_has_column(&conn, "items", "last_modified_by").expect("items.lmb"));
        assert!(table_has_column(&conn, "items", "base_rev").expect("items.base_rev"));
        assert!(table_has_column(&conn, "folders", "rev").expect("folders.rev"));
        assert!(table_has_column(&conn, "folders", "last_modified_by").expect("folders.lmb"));
        assert!(table_has_column(&conn, "folders", "base_rev").expect("folders.base_rev"));
        assert!(table_exists(&conn, "sync_state").expect("sync_state"));
        assert!(table_exists(&conn, "sync_peers").expect("sync_peers"));
        assert!(table_exists(&conn, "sync_conflicts").expect("sync_conflicts"));
        assert!(table_exists(&conn, "attachment_chunks").expect("attachment_chunks"));

        let state = get_or_init_sync_state(&conn).expect("sync state");
        assert!(!state.device_id.is_empty());
        assert!(!state.device_name.is_empty());
        assert_eq!(state.local_rev, 0);

        // Calling ensure_sync_schema again must be idempotent and preserve device_id.
        ensure_sync_schema(&conn).expect("idempotent re-migrate");
        assert_eq!(
            get_or_init_sync_state(&conn).expect("re-read").device_id,
            state.device_id
        );

        let items = load_all_items(&conn, &vault_id, &vault_key).expect("load legacy items");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, item_id);
        assert_eq!(items[0].payload, payload);

        let raw = get_raw_record(&conn, SyncEntityType::Item, &item_id)
            .expect("raw query")
            .expect("raw exists");
        assert_eq!(raw.rev, 0);
        assert_eq!(raw.base_rev, 0);
        assert_eq!(raw.last_modified_by, "");
    }

    #[test]
    fn local_rev_increments_monotonically_on_local_writes() {
        let dir = TempDir::new("zv-local-rev");
        let db_path = dir.db_path();
        let (meta, key) = create_vault_db(&db_path, "RevTest!2026").expect("create vault");
        let conn = open_connection(&db_path).expect("open conn");

        let state0 = get_or_init_sync_state(&conn).expect("state0");
        assert_eq!(state0.local_rev, 0);

        let folder =
            upsert_folder(&conn, &meta.vault_id, &key, None, "Work").expect("upsert folder");
        let r_folder = get_raw_record(&conn, SyncEntityType::Folder, &folder.id)
            .expect("raw folder")
            .expect("folder exists");
        assert_eq!(r_folder.rev, 1);
        assert_eq!(r_folder.last_modified_by, state0.device_id);

        let item = upsert_item(
            &conn,
            &meta.vault_id,
            &key,
            None,
            &sample_login(Some(folder.id.clone())),
        )
        .expect("upsert item");
        let r_item = get_raw_record(&conn, SyncEntityType::Item, &item.id)
            .expect("raw item")
            .expect("item exists");
        assert_eq!(r_item.rev, 2);
        assert_eq!(r_item.last_modified_by, state0.device_id);

        let batch = vec![sample_card(None), sample_note(None)];
        assert_eq!(
            batch_insert_items(&conn, &meta.vault_id, &key, &batch).expect("batch"),
            2
        );
        assert_eq!(get_or_init_sync_state(&conn).expect("rev").local_rev, 4);

        // Missing item must not bump local_rev.
        assert!(matches!(
            trash_item(&conn, "missing"),
            Err(AppError::ItemNotFound)
        ));
        assert!(matches!(
            restore_item(&conn, "missing"),
            Err(AppError::ItemNotFound)
        ));
        assert_eq!(get_or_init_sync_state(&conn).expect("rev").local_rev, 4);

        trash_item(&conn, &item.id).expect("trash");
        assert_eq!(get_or_init_sync_state(&conn).expect("rev").local_rev, 5);
        restore_item(&conn, &item.id).expect("restore");
        assert_eq!(get_or_init_sync_state(&conn).expect("rev").local_rev, 6);

        // delete_folder bumps both the folder and every item referencing it.
        delete_folder(&conn, &meta.vault_id, &key, &folder.id).expect("delete folder");
        let r_folder_del = get_raw_record(&conn, SyncEntityType::Folder, &folder.id)
            .expect("raw folder del")
            .expect("exists");
        let r_item_unlinked = get_raw_record(&conn, SyncEntityType::Item, &item.id)
            .expect("raw item unlinked")
            .expect("exists");
        assert_eq!(r_folder_del.rev, 7);
        assert_eq!(r_item_unlinked.rev, 8);
        assert_eq!(get_or_init_sync_state(&conn).expect("rev").local_rev, 8);

        let deltas = list_raw_records_since(&conn, 4).expect("deltas since 4");
        assert_eq!(deltas.len(), 2);
        assert_eq!(deltas[0].rev, 7);
        assert_eq!(deltas[1].rev, 8);
    }

    #[test]
    fn headless_sync_db_round_trips_raw_encrypted_rows_without_password() {
        let dir = TempDir::new("zv-headless");
        let headless_path = dir.path.join("nested").join("headless.syncdb");
        let vault_id = Uuid::new_v4().to_string();

        let device_id =
            create_headless_sync_db(&headless_path, Some(&vault_id)).expect("create headless");
        assert!(!device_id.is_empty());

        let conn = open_connection(&headless_path).expect("open headless");
        assert!(!table_exists(&conn, "vault_meta").expect("no vault_meta"));
        assert_eq!(
            get_or_init_sync_state(&conn)
                .expect("state")
                .vault_id
                .as_deref(),
            Some(vault_id.as_str())
        );

        // Binding a different vault_id must fail with VaultIdMismatch.
        assert!(matches!(
            create_headless_sync_db(&headless_path, Some("other-vault-id")),
            Err(AppError::VaultIdMismatch)
        ));

        save_tls_identity(&conn, "CERT-PEM", "KEY-PEM", "SHA256:AABB").expect("save tls identity");
        let state = get_or_init_sync_state(&conn).expect("state after tls");
        assert_eq!(state.tls_fingerprint.as_deref(), Some("SHA256:AABB"));

        let item_rec = RawEncryptedRecord {
            entity_type: SyncEntityType::Item,
            entity_id: "item-1".to_string(),
            encrypted_payload: vec![1, 2, 3, 4, 5],
            nonce: vec![9; NONCE_LEN],
            created_at: 1_700_000_000,
            updated_at: 1_700_000_050,
            deleted_at: None,
            rev: 10,
            last_modified_by: "phone-1".to_string(),
            base_rev: 0,
        };
        let assigned_item_rev =
            apply_raw_record(&conn, &item_rec, 1).expect("apply item raw record");
        assert_eq!(assigned_item_rev, 1);

        let folder_rec = RawEncryptedRecord {
            entity_type: SyncEntityType::Folder,
            entity_id: "folder-1".to_string(),
            encrypted_payload: vec![6, 7, 8],
            nonce: vec![8; NONCE_LEN],
            created_at: 1_700_000_060,
            updated_at: 1_700_000_060,
            deleted_at: Some(1_700_000_070),
            rev: 11,
            last_modified_by: "laptop-1".to_string(),
            base_rev: 0,
        };
        let assigned_folder_rev =
            apply_raw_record(&conn, &folder_rec, 0).expect("apply folder raw record");
        assert_eq!(assigned_folder_rev, 2);

        let pulled = list_raw_records_since(&conn, 0).expect("pull all");
        assert_eq!(pulled.len(), 2);
        assert_eq!(pulled[0].entity_type, SyncEntityType::Item);
        assert_eq!(pulled[0].encrypted_payload, vec![1, 2, 3, 4, 5]);
        assert_eq!(pulled[0].last_modified_by, "phone-1");
        assert_eq!(pulled[0].base_rev, 1);
        assert_eq!(pulled[1].entity_type, SyncEntityType::Folder);
        assert_eq!(pulled[1].deleted_at, Some(1_700_000_070));
        assert_eq!(pulled[1].base_rev, 0);

        mark_all_synced_base_rev(&conn, 2).expect("mark synced");
        let after_mark = get_raw_record(&conn, SyncEntityType::Folder, "folder-1")
            .expect("get folder")
            .expect("exists");
        assert_eq!(after_mark.base_rev, 2);

        // Peer and conflict round-trips
        let peer = SyncPeerRow {
            peer_id: "peer-1".to_string(),
            name: "Pixel".to_string(),
            address: "192.168.1.50:8443".to_string(),
            tls_fingerprint: "SHA256:1122".to_string(),
            auth_token_hash: "hash-abc".to_string(),
            last_pulled_rev: 0,
            last_pushed_rev: 0,
            last_synced_at: None,
        };
        upsert_sync_peer(&conn, &peer).expect("upsert peer");
        assert_eq!(list_sync_peers(&conn).expect("list peers").len(), 1);
        update_peer_cursors(&conn, "peer-1", 5, 7, 1_700_000_200).expect("update cursors");
        let fetched_peer = get_sync_peer(&conn, "peer-1")
            .expect("get peer")
            .expect("peer exists");
        assert_eq!(fetched_peer.last_pulled_rev, 5);
        assert_eq!(fetched_peer.last_pushed_rev, 7);
        assert_eq!(fetched_peer.last_synced_at, Some(1_700_000_200));
        assert!(remove_sync_peer(&conn, "peer-1").expect("remove peer"));
        assert!(!remove_sync_peer(&conn, "peer-1").expect("remove missing"));

        let conflict = SyncConflictRow {
            id: "conf-1".to_string(),
            entity_type: SyncEntityType::Item,
            entity_id: "item-1".to_string(),
            remote_peer_id: "peer-1".to_string(),
            remote_encrypted_payload: vec![10, 20, 30],
            remote_nonce: vec![7; NONCE_LEN],
            remote_updated_at: 1_700_000_300,
            remote_deleted_at: None,
            remote_rev: 9,
            remote_last_modified_by: "peer-1".to_string(),
            detected_at: 1_700_000_310,
        };
        insert_sync_conflict(&conn, &conflict).expect("insert conflict");
        assert_eq!(list_sync_conflicts(&conn).expect("list conflicts").len(), 1);
        assert_eq!(
            get_sync_conflict(&conn, "conf-1")
                .expect("get conflict")
                .expect("exists"),
            conflict
        );
        delete_sync_conflict(&conn, "conf-1").expect("delete conflict");
        assert!(matches!(
            delete_sync_conflict(&conn, "conf-1"),
            Err(AppError::ConflictNotFound)
        ));
    }

    #[test]
    fn v01_settings_json_deserializes_with_v03_sync_defaults() {
        use crate::config::DEFAULT_SYNC_PORT;
        use crate::models::AppSettings;

        let v01_settings = r#"{
            "recentVaultPath": "/home/alice/personal.vaultdb",
            "autoLockMinutes": 10,
            "lockOnMinimize": true,
            "clipboardClearSeconds": 30,
            "passwordHistoryLimit": 15
        }"#;
        let decoded: AppSettings =
            serde_json::from_str(v01_settings).expect("deserialize v0.1 settings");
        assert_eq!(decoded.sync_port, DEFAULT_SYNC_PORT);
        assert!(!decoded.sync_folder.enabled);
        assert!(decoded.sync_folder.folder_path.is_none());
        assert!(decoded.sync_folder.webdav_url.is_none());
        assert!(decoded.sync_folder.webdav_username.is_none());
        assert!(!decoded.breach_check_enabled);
        assert_eq!(
            decoded.attachment_max_mb,
            crate::config::DEFAULT_ATTACHMENT_MAX_MB
        );
    }

    #[test]
    fn v01_db_migrates_attachment_chunks_and_cleans_orphans() {
        let dir = TempDir::new("zv-v05-chunks");
        let db_path = dir.db_path();

        let vault_id = Uuid::new_v4().to_string();
        let salt = generate_random_bytes::<KDF_SALT_LEN>();
        let kdf = KdfParams::default();
        let master_key = derive_master_key("ChunkPass!2026", &salt, &kdf).expect("derive");
        let vault_key = generate_vault_key();
        let (wrapped, wrapped_nonce) =
            wrap_vault_key(&master_key, &vault_key, FORMAT_VERSION, &vault_id).expect("wrap");

        // Build a raw v0.1 database without attachment_chunks.
        {
            let conn = Connection::open(&db_path).expect("raw open");
            conn.execute_batch(SCHEMA_SQL).expect("legacy schema");
            conn.execute(
                "INSERT INTO vault_meta (
                    id, format_version, vault_id, kdf_algorithm,
                    kdf_memory_kib, kdf_iterations, kdf_parallelism,
                    kdf_salt, wrapped_vault_key, wrapped_key_nonce,
                    created_at, updated_at
                ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 100, 100)",
                params![
                    FORMAT_VERSION,
                    vault_id,
                    KDF_ALGORITHM,
                    kdf.memory_kib,
                    kdf.iterations,
                    kdf.parallelism,
                    salt.as_slice(),
                    wrapped,
                    wrapped_nonce.as_slice(),
                ],
            )
            .expect("insert meta");
        }

        let conn = open_connection(&db_path).expect("open migrated");
        assert!(table_exists(&conn, "attachment_chunks").expect("attachment_chunks table"));

        let chunk_a = AttachmentChunkRow {
            chunk_hash: "aaa111".to_string(),
            encrypted_chunk: vec![1, 2, 3, 4],
            nonce: vec![11; NONCE_LEN],
            size_bytes: 4,
            created_at: 1_700_000_001,
        };
        let chunk_b = AttachmentChunkRow {
            chunk_hash: "bbb222".to_string(),
            encrypted_chunk: vec![5, 6, 7],
            nonce: vec![22; NONCE_LEN],
            size_bytes: 3,
            created_at: 1_700_000_002,
        };

        assert!(!has_attachment_chunk(&conn, "aaa111").expect("has before put"));
        put_attachment_chunk(&conn, &chunk_a).expect("put chunk_a");
        put_attachment_chunk(&conn, &chunk_b).expect("put chunk_b");
        assert!(has_attachment_chunk(&conn, "aaa111").expect("has after put"));
        assert!(has_attachment_chunk(&conn, "bbb222").expect("has chunk_b"));

        // Deduplicated re-insert preserves original row.
        let dup_a = AttachmentChunkRow {
            encrypted_chunk: vec![9, 9, 9],
            ..chunk_a.clone()
        };
        put_attachment_chunk(&conn, &dup_a).expect("dedup put");
        assert_eq!(
            get_attachment_chunk(&conn, "aaa111").expect("get chunk_a"),
            Some(chunk_a.clone())
        );
        assert_eq!(
            get_attachment_chunk(&conn, "missing").expect("get missing"),
            None
        );
        assert_eq!(
            list_attachment_chunk_hashes(&conn).expect("list hashes"),
            vec!["aaa111".to_string(), "bbb222".to_string()]
        );

        let mut referenced = HashSet::new();
        referenced.insert("aaa111".to_string());
        let deleted = delete_orphan_attachment_chunks(&conn, &referenced).expect("delete orphans");
        assert_eq!(deleted, 1);
        assert!(has_attachment_chunk(&conn, "aaa111").expect("keep referenced"));
        assert!(!has_attachment_chunk(&conn, "bbb222").expect("remove orphan"));
    }

    #[test]
    fn summarize_item_counts_passkeys_and_attachments() {
        use crate::models::{AttachmentMeta, PasskeyAlgorithm, PasskeyCredential};

        let mut payload = sample_login(None);
        payload.passkeys = Some(vec![PasskeyCredential {
            id: "pk-1".to_string(),
            credential_id_b64url: "cred-1".to_string(),
            rp_id: "example.com".to_string(),
            rp_name: "Example".to_string(),
            user_id_b64url: "uid-1".to_string(),
            user_name: "alice".to_string(),
            user_display_name: "Alice".to_string(),
            algorithm: PasskeyAlgorithm::Es256,
            private_key_pkcs8_b64url: "secret-pkcs8".to_string(),
            public_key_spki_b64url: "pub-spki".to_string(),
            sign_count: 1,
            created_at: 1_700_000_000,
            last_used_at: None,
        }]);
        payload.attachments = Some(vec![
            AttachmentMeta {
                id: "att-1".to_string(),
                file_name: "keys.pdf".to_string(),
                mime_type: "application/pdf".to_string(),
                size_bytes: 128,
                sha256_hex: "00".repeat(32),
                chunk_hashes: vec!["aaa111".to_string()],
                chunk_size: crate::config::ATTACHMENT_CHUNK_SIZE,
                created_at: 1_700_000_000,
            },
            AttachmentMeta {
                id: "att-2".to_string(),
                file_name: "id.png".to_string(),
                mime_type: "image/png".to_string(),
                size_bytes: 256,
                sha256_hex: "11".repeat(32),
                chunk_hashes: vec!["bbb222".to_string()],
                chunk_size: crate::config::ATTACHMENT_CHUNK_SIZE,
                created_at: 1_700_000_001,
            },
        ]);

        let summary = summarize_item("item-v05", &payload, 1_700_000_100, None);
        assert_eq!(summary.passkey_count, 1);
        assert_eq!(summary.attachment_count, 2);
        // Debug format on PasskeyCredential must never leak private_key_pkcs8_b64url.
        let dbg_out = format!("{:?}", payload.passkeys.as_ref().unwrap()[0]);
        assert!(!dbg_out.contains("secret-pkcs8"));
        assert!(dbg_out.contains("[REDACTED]"));
    }

    #[test]
    fn create_vault_from_bootstrap_persists_meta_records_and_local_rev() {
        let dir = TempDir::new("zv-bootstrap-db");
        let src_path = dir.path.join("source.vaultdb");
        let dst_path = dir.path.join("cloned.vaultdb");

        let (src_meta, src_key) =
            create_vault_db(&src_path, "BootstrapDbPass!2026").expect("create source vault");
        let src_conn = open_connection(&src_path).expect("open source");
        let folder = upsert_folder(&src_conn, &src_meta.vault_id, &src_key, None, "Work")
            .expect("create folder");
        let item = upsert_item(
            &src_conn,
            &src_meta.vault_id,
            &src_key,
            None,
            &sample_login(Some(folder.id.clone())),
        )
        .expect("create item");

        let raw_records = list_raw_records_since(&src_conn, -1).expect("list raw records");
        let expected_max_rev = raw_records.iter().map(|r| r.rev).max().unwrap_or(0);
        drop(src_conn);

        create_vault_from_bootstrap(&dst_path, &src_meta, &raw_records)
            .expect("create bootstrap db");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dst_path)
                .expect("dst metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let (dst_meta, dst_key) =
            unlock_vault_db(&dst_path, "BootstrapDbPass!2026").expect("unlock cloned vault");
        assert_eq!(dst_meta, src_meta);

        let dst_conn = open_connection(&dst_path).expect("open cloned");
        let sync_state = get_or_init_sync_state(&dst_conn).expect("sync_state");
        assert_eq!(sync_state.local_rev, expected_max_rev);

        let cloned_raw = list_raw_records_since(&dst_conn, -1).expect("list cloned raw");
        assert_eq!(cloned_raw.len(), raw_records.len());
        for rec in &cloned_raw {
            assert_eq!(rec.base_rev, rec.rev);
        }

        let cloned_folders =
            list_folders(&dst_conn, &dst_meta.vault_id, &dst_key).expect("list folders");
        assert_eq!(cloned_folders.len(), 1);
        assert_eq!(cloned_folders[0].id, folder.id);
        assert_eq!(cloned_folders[0].name, "Work");

        let cloned_items =
            load_all_items(&dst_conn, &dst_meta.vault_id, &dst_key).expect("load items");
        assert_eq!(cloned_items.len(), 1);
        assert_eq!(cloned_items[0].id, item.id);
        assert_eq!(cloned_items[0].payload.title, item.payload.title);
    }

    #[test]
    fn vault_meta_and_bootstrap_reject_out_of_bounds_kdf_params() {
        let dir = TempDir::new("zv-kdf-bounds-db");
        let db_path = dir.path.join("valid.vaultdb");
        let (valid_meta, _) = create_vault_db(&db_path, "ValidDbPass!2026").expect("create");

        for (mem, iter, par) in [
            (8u32, 3u32, 4u32),
            (u32::MAX, 3, 4),
            (65_536, 0, 4),
            (65_536, 33, 4),
            (65_536, 3, 0),
            (65_536, 3, 17),
        ] {
            let mut bad_meta = valid_meta.clone();
            bad_meta.kdf_memory_kib = mem;
            bad_meta.kdf_iterations = iter;
            bad_meta.kdf_parallelism = par;
            let dst = dir.path.join(format!("bad-{mem}-{iter}-{par}.vaultdb"));
            assert!(matches!(
                create_vault_from_bootstrap(&dst, &bad_meta, &[]),
                Err(AppError::CorruptedVault)
            ));
            assert!(!dst.exists());
        }

        let conn = open_connection(&db_path).expect("open");
        conn.execute("UPDATE vault_meta SET kdf_memory_kib = 8 WHERE id = 1", [])
            .expect("tamper kdf");
        assert!(matches!(
            load_vault_meta(&conn),
            Err(AppError::CorruptedVault)
        ));
    }
}
