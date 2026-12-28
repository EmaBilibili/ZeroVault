//! Chunked encrypted file attachment models (`v0.5`).

use serde::{Deserialize, Serialize};

/// Metadata stored inside an item's encrypted vault payload; file bytes live in `attachment_chunks`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentMeta {
    pub id: String,
    pub file_name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub chunk_hashes: Vec<String>,
    pub chunk_size: usize,
    pub created_at: i64,
}

/// Content-addressed encrypted chunk row persisted in `attachment_chunks`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentChunkRow {
    pub chunk_hash: String,
    pub encrypted_chunk: Vec<u8>,
    pub nonce: Vec<u8>,
    pub size_bytes: usize,
    pub created_at: i64,
}
