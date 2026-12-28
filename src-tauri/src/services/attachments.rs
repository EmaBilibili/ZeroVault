//! Chunked encrypted file attachment service (`v0.5`).
//!
//! Security invariants:
//! - Files are split into 256 KiB (`ATTACHMENT_CHUNK_SIZE`) chunks, content-addressed by
//!   lowercase 64-hex `BLAKE3` digest, and deduplicated in `attachment_chunks`.
//! - Each unique chunk is encrypted with `XChaCha20-Poly1305`, a fresh 24-byte random nonce,
//!   and canonical length-prefixed AAD bound to `format_version || vault_id || "chunk:<hash>"`.
//! - Full plaintext SHA-256 and per-chunk BLAKE3 digests are verified on read.
//! - Temporary previews live in a `0o700` runtime directory with `0o600` file permissions
//!   and are zero-overwritten + synced before unlinking.
//! - No `println!`, `eprintln!`, or `dbg!`; errors never contain file contents or keys.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use rusqlite::Connection;
use secrecy::SecretBox;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::{ATTACHMENT_CHUNK_SIZE, FORMAT_VERSION};
use crate::error::{AppError, AppResult};
use crate::models::{AttachmentChunkRow, AttachmentMeta, VaultItemDetail};
use crate::services::crypto::{
    build_aad, constant_time_eq, decrypt_with_key, encrypt_with_key, generate_random_bytes,
};
use crate::services::db;
use crate::state::VaultKeyBytes;

const MAX_FILE_NAME_CHARS: usize = 120;
const SHRED_BUFFER_LEN: usize = 64 * 1024;
const PREVIEW_RANDOM_PREFIX_BYTES: usize = 12;

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Infers a MIME type strictly offline from a file name extension.
pub fn infer_mime_type(file_name: &str) -> String {
    let ext = Path::new(file_name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());

    let mime = match ext.as_deref() {
        Some("pdf") => "application/pdf",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("txt") => "text/plain",
        Some("md") => "text/markdown",
        Some("json") => "application/json",
        Some("csv") => "text/csv",
        Some("zip") => "application/zip",
        Some("ovpn") => "application/x-openvpn-profile",
        Some("pem" | "key") => "application/x-pem-file",
        Some("pub") => "text/plain",
        Some("crt") => "application/x-x509-ca-cert",
        _ => "application/octet-stream",
    };

    mime.to_string()
}

/// Strips path separators, parent-directory traversals (`..`), and control characters,
/// returning a safe basename bounded to 120 characters.
pub fn sanitize_file_name(raw: &str) -> String {
    let basename = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .collect::<String>();

    let mut cleaned = basename.replace("..", "");
    cleaned = cleaned
        .trim()
        .trim_matches(|c: char| c == '.' || c.is_whitespace())
        .to_string();

    // Collapse any lingering disallowed separator/control characters.
    cleaned.retain(|c| c != '/' && c != '\\' && !c.is_control());

    if cleaned.is_empty() {
        return "attachment".to_string();
    }

    if cleaned.chars().count() <= MAX_FILE_NAME_CHARS {
        return cleaned;
    }

    // Preserve a short extension when truncating long names.
    if let Some(dot_idx) = cleaned.rfind('.') {
        let ext = &cleaned[dot_idx..];
        let ext_chars = ext.chars().count();
        if (2..=16).contains(&ext_chars) && ext_chars < MAX_FILE_NAME_CHARS {
            let keep = MAX_FILE_NAME_CHARS - ext_chars;
            let stem: String = cleaned[..dot_idx].chars().take(keep).collect();
            let stem = stem.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
            if !stem.is_empty() {
                return format!("{stem}{ext}");
            }
        }
    }

    cleaned.chars().take(MAX_FILE_NAME_CHARS).collect()
}

/// Collects every `chunk_hash` referenced by attachments across the provided vault items.
pub fn collect_referenced_chunk_hashes(items: &[VaultItemDetail]) -> HashSet<String> {
    let mut hashes = HashSet::new();
    for item in items {
        if let Some(attachments) = &item.payload.attachments {
            for meta in attachments {
                for hash in &meta.chunk_hashes {
                    hashes.insert(hash.clone());
                }
            }
        }
    }
    hashes
}

/// Reads up to `buf.len()` bytes from `reader`, returning the actual number of bytes filled.
/// Returns `0` only on clean EOF.
fn read_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> AppResult<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(AppError::IoError),
        }
    }
    Ok(total)
}

/// Splits `source_path` into 256 KiB encrypted, deduplicated chunks stored in `attachment_chunks`
/// and returns its [`AttachmentMeta`] for embedding inside an encrypted vault item payload.
pub fn attach_file_to_vault(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    source_path: &Path,
    max_mb: u64,
) -> AppResult<AttachmentMeta> {
    let metadata = fs::metadata(source_path).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => AppError::AttachmentNotFound,
        _ => AppError::IoError,
    })?;
    if !metadata.is_file() {
        return Err(AppError::InvalidInput {
            message: "Attachment path must be a regular file".to_string(),
        });
    }

    let max_bytes = max_mb.saturating_mul(1024 * 1024);
    if metadata.len() > max_bytes {
        return Err(AppError::AttachmentTooLarge { max_mb });
    }

    let raw_name = source_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("attachment");
    let file_name = sanitize_file_name(raw_name);
    let mime_type = infer_mime_type(&file_name);

    let mut file = File::open(source_path).map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => AppError::AttachmentNotFound,
        _ => AppError::IoError,
    })?;

    let mut buffer = Zeroizing::new(vec![0u8; ATTACHMENT_CHUNK_SIZE]);
    let mut sha256_hasher = Sha256::new();
    let mut chunk_hashes = Vec::new();
    let mut total_bytes = 0u64;
    let now = Utc::now().timestamp();

    loop {
        let read_len = read_chunk(&mut file, &mut buffer)?;
        if read_len == 0 {
            break;
        }

        total_bytes = total_bytes
            .checked_add(read_len as u64)
            .ok_or(AppError::AttachmentTooLarge { max_mb })?;
        if total_bytes > max_bytes {
            return Err(AppError::AttachmentTooLarge { max_mb });
        }

        let plain_chunk = &buffer[..read_len];
        sha256_hasher.update(plain_chunk);

        let chunk_hash = blake3::hash(plain_chunk).to_hex().to_string();
        if !db::has_attachment_chunk(conn, &chunk_hash)? {
            let aad = build_aad(FORMAT_VERSION, vault_id, &format!("chunk:{chunk_hash}"));
            let (encrypted_chunk, nonce) = encrypt_with_key(vault_key, plain_chunk, &aad)?;
            let row = AttachmentChunkRow {
                chunk_hash: chunk_hash.clone(),
                encrypted_chunk,
                nonce: nonce.to_vec(),
                size_bytes: read_len,
                created_at: now,
            };
            db::put_attachment_chunk(conn, &row)?;
        }

        chunk_hashes.push(chunk_hash);
    }

    let sha256_hex = hex_encode_lower(&sha256_hasher.finalize());

    Ok(AttachmentMeta {
        id: Uuid::new_v4().to_string(),
        file_name,
        mime_type,
        size_bytes: total_bytes,
        sha256_hex,
        chunk_hashes,
        chunk_size: ATTACHMENT_CHUNK_SIZE,
        created_at: now,
    })
}

/// Reassembles, decrypts, and authenticates all chunks referenced by `meta`,
/// verifying AAD, Poly1305 tag, per-chunk BLAKE3 digest, total size, and final SHA-256.
pub fn read_attachment_bytes(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    meta: &AttachmentMeta,
) -> AppResult<Zeroizing<Vec<u8>>> {
    let expected_len = usize::try_from(meta.size_bytes).map_err(|_| AppError::CorruptedVault)?;
    let mut output = Zeroizing::new(Vec::with_capacity(expected_len));
    let mut sha256_hasher = Sha256::new();

    for chunk_hash in &meta.chunk_hashes {
        let normalized_hash = chunk_hash.to_ascii_lowercase();
        let row =
            db::get_attachment_chunk(conn, &normalized_hash)?.ok_or(AppError::CorruptedVault)?;

        let aad = build_aad(
            FORMAT_VERSION,
            vault_id,
            &format!("chunk:{normalized_hash}"),
        );
        let plain_chunk = decrypt_with_key(vault_key, &row.encrypted_chunk, &row.nonce, &aad)?;

        let actual_chunk_hash = blake3::hash(&plain_chunk).to_hex().to_string();
        if !constant_time_eq(actual_chunk_hash.as_bytes(), normalized_hash.as_bytes()) {
            return Err(AppError::CorruptedVault);
        }

        sha256_hasher.update(&plain_chunk);
        output.extend_from_slice(&plain_chunk);
    }

    if output.len() as u64 != meta.size_bytes {
        return Err(AppError::CorruptedVault);
    }

    let actual_sha256 = hex_encode_lower(&sha256_hasher.finalize());
    let expected_sha256 = meta.sha256_hex.to_ascii_lowercase();
    if !constant_time_eq(actual_sha256.as_bytes(), expected_sha256.as_bytes()) {
        return Err(AppError::CorruptedVault);
    }

    Ok(output)
}

fn open_private_new_file(path: &Path) -> AppResult<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let file = opts.open(path).map_err(|_| AppError::IoError)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = file
            .metadata()
            .map_err(|_| AppError::IoError)?
            .permissions();
        perms.set_mode(0o600);
        file.set_permissions(perms).map_err(|_| AppError::IoError)?;
    }

    Ok(file)
}

/// Decrypts and atomically writes an attachment to `dest_path` with `0o600` permissions on Unix.
pub fn export_attachment_to_path(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    meta: &AttachmentMeta,
    dest_path: &Path,
) -> AppResult<()> {
    let bytes = read_attachment_bytes(conn, vault_id, vault_key, meta)?;

    let parent = match dest_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;

    let tmp_name = format!(
        ".zerovault-export-{}.tmp",
        hex_encode_lower(&generate_random_bytes::<12>())
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> AppResult<()> {
        let mut file = open_private_new_file(&tmp_path)?;
        file.write_all(&bytes).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        shred_temp_file(&tmp_path);
        return Err(err);
    }

    if fs::rename(&tmp_path, dest_path).is_err() {
        shred_temp_file(&tmp_path);
        return Err(AppError::IoError);
    }

    Ok(())
}

#[cfg(unix)]
fn current_uid_label() -> String {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = fs::metadata("/proc/self") {
        return meta.uid().to_string();
    }
    if let Ok(uid) = std::env::var("UID") {
        let trimmed = uid.trim();
        if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
            return trimmed.to_string();
        }
    }
    "user".to_string()
}

#[cfg(unix)]
fn ensure_private_dir(path: &Path) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;

    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(AppError::IoError);
        }
    } else {
        fs::create_dir_all(path).map_err(|_| AppError::IoError)?;
    }

    let mut perms = fs::metadata(path)
        .map_err(|_| AppError::IoError)?
        .permissions();
    perms.set_mode(0o700);
    fs::set_permissions(path, perms).map_err(|_| AppError::IoError)?;
    Ok(())
}

fn resolve_preview_dir() -> AppResult<PathBuf> {
    #[cfg(unix)]
    {
        let root = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty() && p.is_absolute())
            .map(|dir| dir.join("zerovault"))
            .unwrap_or_else(|| {
                PathBuf::from("/tmp").join(format!("zerovault-{}", current_uid_label()))
            });

        ensure_private_dir(&root)?;
        let preview = root.join("preview");
        ensure_private_dir(&preview)?;
        Ok(preview)
    }

    #[cfg(not(unix))]
    {
        let preview = std::env::temp_dir().join("zerovault").join("preview");
        fs::create_dir_all(&preview).map_err(|_| AppError::IoError)?;
        Ok(preview)
    }
}

/// Writes decrypted preview bytes to an isolated runtime directory (`0o700`) with a
/// random-prefixed sanitized file name and `0o600` file permissions on Unix.
pub fn write_secure_temp_preview(bytes: &[u8], file_name: &str) -> AppResult<PathBuf> {
    let dir = resolve_preview_dir()?;
    let safe_name = sanitize_file_name(file_name);
    let prefix = hex_encode_lower(&generate_random_bytes::<PREVIEW_RANDOM_PREFIX_BYTES>());
    let preview_path = dir.join(format!("{prefix}_{safe_name}"));

    let write_res = (|| -> AppResult<()> {
        let mut file = open_private_new_file(&preview_path)?;
        file.write_all(bytes).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        shred_temp_file(&preview_path);
        return Err(err);
    }

    Ok(preview_path)
}

/// Overwrites a temporary file's full length with zeros (64 KiB buffer), fsyncs it,
/// and removes it from disk. Refuses to follow symlinks.
pub fn shred_temp_file(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };

    if meta.file_type().is_symlink() {
        let _ = fs::remove_file(path);
        return;
    }

    if meta.is_file() {
        if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
            let mut remaining = meta.len();
            let zeros = [0u8; SHRED_BUFFER_LEN];
            while remaining > 0 {
                let to_write = remaining.min(SHRED_BUFFER_LEN as u64) as usize;
                if file.write_all(&zeros[..to_write]).is_err() {
                    break;
                }
                remaining -= to_write as u64;
            }
            let _ = file.flush();
            let _ = file.sync_all();
        }
        let _ = fs::remove_file(path);
    }
}

/// Deletes every chunk in `attachment_chunks` no longer referenced by any item in `all_items`.
pub fn cleanup_orphan_chunks(conn: &Connection, all_items: &[VaultItemDetail]) -> AppResult<usize> {
    let referenced = collect_referenced_chunk_hashes(all_items);
    db::delete_orphan_attachment_chunks(conn, &referenced)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ItemKind, VaultItemPayload};
    use rusqlite::params;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_item_with_attachments(id: &str, attachments: Vec<AttachmentMeta>) -> VaultItemDetail {
        VaultItemDetail {
            id: id.to_string(),
            payload: VaultItemPayload {
                kind: ItemKind::Note,
                title: format!("Item {id}"),
                attachments: Some(attachments),
                ..Default::default()
            },
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        }
    }

    fn count_chunks(conn: &Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM attachment_chunks", [], |r| r.get(0))
            .expect("count chunks")
    }

    #[test]
    fn sanitize_file_name_and_infer_mime_type_handle_edge_cases() {
        assert_eq!(sanitize_file_name("../../etc/passwd"), "passwd");
        assert_eq!(
            sanitize_file_name("C:\\Users\\Alice\\..\\secret\x00.pdf"),
            "secret.pdf"
        );
        assert_eq!(sanitize_file_name("..."), "attachment");

        let long_name = format!("{}.ovpn", "a".repeat(160));
        let sanitized = sanitize_file_name(&long_name);
        assert!(sanitized.chars().count() <= MAX_FILE_NAME_CHARS);
        assert!(sanitized.ends_with(".ovpn"));

        assert_eq!(infer_mime_type("doc.PDF"), "application/pdf");
        assert_eq!(infer_mime_type("photo.jpg"), "image/jpeg");
        assert_eq!(infer_mime_type("photo.JPEG"), "image/jpeg");
        assert_eq!(infer_mime_type("vpn.ovpn"), "application/x-openvpn-profile");
        assert_eq!(infer_mime_type("cert.crt"), "application/x-x509-ca-cert");
        assert_eq!(infer_mime_type("id.pub"), "text/plain");
        assert_eq!(infer_mime_type("data.bin"), "application/octet-stream");
    }

    #[test]
    fn multi_chunk_attach_read_and_export_are_bit_exact() {
        let dir = TempDir::new("zv-att-multi");
        let db_path = dir.path.join("vault.vaultdb");
        let (meta_row, key) = db::create_vault_db(&db_path, "AttachTest!2026").expect("create");
        let conn = db::open_connection(&db_path).expect("open");

        // 320 KiB (> 256 KiB => 2 chunks) deterministic pseudo-random payload.
        let payload: Vec<u8> = (0..(320 * 1024))
            .map(|i| ((i * 31 + 17) % 251) as u8)
            .collect();
        let src_path = dir.path.join("backup.pdf");
        fs::write(&src_path, &payload).expect("write source");

        let att = attach_file_to_vault(&conn, &meta_row.vault_id, &key, &src_path, 5)
            .expect("attach file");
        assert_eq!(att.chunk_hashes.len(), 2);
        assert_eq!(att.chunk_size, ATTACHMENT_CHUNK_SIZE);
        assert_eq!(att.size_bytes, payload.len() as u64);
        assert_eq!(att.mime_type, "application/pdf");
        assert_eq!(count_chunks(&conn), 2);

        let restored =
            read_attachment_bytes(&conn, &meta_row.vault_id, &key, &att).expect("read attachment");
        assert_eq!(restored.as_slice(), payload.as_slice());

        let export_path = dir.path.join("nested").join("exported.pdf");
        export_attachment_to_path(&conn, &meta_row.vault_id, &key, &att, &export_path)
            .expect("export");
        assert_eq!(fs::read(&export_path).expect("read exported"), payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&export_path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn duplicate_file_attach_deduplicates_all_chunks() {
        let dir = TempDir::new("zv-att-dedup");
        let db_path = dir.path.join("vault.vaultdb");
        let (meta_row, key) = db::create_vault_db(&db_path, "DedupTest!2026").expect("create");
        let conn = db::open_connection(&db_path).expect("open");

        let payload = vec![0x42u8; 300 * 1024];
        let src_a = dir.path.join("first.txt");
        let src_b = dir.path.join("copy.txt");
        fs::write(&src_a, &payload).expect("write A");
        fs::write(&src_b, &payload).expect("write B");

        let att_a =
            attach_file_to_vault(&conn, &meta_row.vault_id, &key, &src_a, 5).expect("attach first");
        let chunks_after_first = count_chunks(&conn);
        assert_eq!(chunks_after_first, 2);

        let att_b = attach_file_to_vault(&conn, &meta_row.vault_id, &key, &src_b, 5)
            .expect("attach second");
        let chunks_after_second = count_chunks(&conn);
        assert_eq!(chunks_after_second, chunks_after_first);
        assert_eq!(att_a.chunk_hashes, att_b.chunk_hashes);
        assert_eq!(att_a.sha256_hex, att_b.sha256_hex);
    }

    #[test]
    fn oversized_file_is_rejected_with_attachment_too_large() {
        let dir = TempDir::new("zv-att-size");
        let db_path = dir.path.join("vault.vaultdb");
        let (meta_row, key) = db::create_vault_db(&db_path, "SizeTest!2026").expect("create");
        let conn = db::open_connection(&db_path).expect("open");

        // 1 MiB + 1 byte exceeds max_mb = 1.
        let oversized = vec![0xABu8; 1024 * 1024 + 1];
        let src = dir.path.join("big.zip");
        fs::write(&src, &oversized).expect("write big");

        let err = attach_file_to_vault(&conn, &meta_row.vault_id, &key, &src, 1)
            .expect_err("must reject oversized file");
        assert!(matches!(err, AppError::AttachmentTooLarge { max_mb: 1 }));
        assert_eq!(count_chunks(&conn), 0);
    }

    #[test]
    fn one_byte_chunk_tampering_returns_corrupted_vault() {
        let dir = TempDir::new("zv-att-tamper");
        let db_path = dir.path.join("vault.vaultdb");
        let (meta_row, key) = db::create_vault_db(&db_path, "TamperTest!2026").expect("create");
        let conn = db::open_connection(&db_path).expect("open");

        let src = dir.path.join("secret.key");
        fs::write(&src, b"PRIVATE KEY MATERIAL 12345").expect("write key");

        let att =
            attach_file_to_vault(&conn, &meta_row.vault_id, &key, &src, 5).expect("attach key");
        let hash = &att.chunk_hashes[0];

        let mut ct: Vec<u8> = conn
            .query_row(
                "SELECT encrypted_chunk FROM attachment_chunks WHERE chunk_hash = ?1",
                params![hash],
                |r| r.get(0),
            )
            .expect("read chunk ciphertext");
        let mid = ct.len() / 2;
        ct[mid] ^= 0x01;
        conn.execute(
            "UPDATE attachment_chunks SET encrypted_chunk = ?1 WHERE chunk_hash = ?2",
            params![ct, hash],
        )
        .expect("tamper chunk");

        let err = read_attachment_bytes(&conn, &meta_row.vault_id, &key, &att)
            .expect_err("must detect tampering");
        assert!(matches!(err, AppError::CorruptedVault));
    }

    #[test]
    fn orphan_cleanup_removes_unreferenced_chunks_only() {
        let dir = TempDir::new("zv-att-gc");
        let db_path = dir.path.join("vault.vaultdb");
        let (meta_row, key) = db::create_vault_db(&db_path, "GcTest!2026").expect("create");
        let conn = db::open_connection(&db_path).expect("open");

        let keep_src = dir.path.join("keep.txt");
        let drop_src = dir.path.join("drop.txt");
        fs::write(&keep_src, b"keep this attachment").expect("write keep");
        fs::write(&drop_src, b"drop this attachment").expect("write drop");

        let keep_meta =
            attach_file_to_vault(&conn, &meta_row.vault_id, &key, &keep_src, 5).expect("keep");
        let drop_meta =
            attach_file_to_vault(&conn, &meta_row.vault_id, &key, &drop_src, 5).expect("drop");
        assert_eq!(count_chunks(&conn), 2);

        let items = vec![make_item_with_attachments(
            "item-1",
            vec![keep_meta.clone()],
        )];
        let deleted = cleanup_orphan_chunks(&conn, &items).expect("cleanup");
        assert_eq!(deleted, 1);
        assert!(db::has_attachment_chunk(&conn, &keep_meta.chunk_hashes[0]).expect("has keep"));
        assert!(!db::has_attachment_chunk(&conn, &drop_meta.chunk_hashes[0]).expect("has drop"));
    }

    #[test]
    fn secure_temp_preview_uses_0600_and_shred_removes_file() {
        let data = vec![0x5Au8; 100 * 1024];
        let preview_path =
            write_secure_temp_preview(&data, "../../evil/preview.png").expect("write preview");
        assert!(preview_path.exists());
        assert_eq!(fs::read(&preview_path).expect("read preview"), data);

        let name = preview_path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("preview name");
        assert!(name.ends_with("_preview.png"));
        assert!(!name.contains(".."));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = fs::metadata(&preview_path)
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600);

            let dir_mode = fs::metadata(preview_path.parent().expect("preview dir"))
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
        }

        shred_temp_file(&preview_path);
        assert!(!preview_path.exists());

        // Shredding a non-existent path must be a safe no-op.
        shred_temp_file(&preview_path);
    }
}
