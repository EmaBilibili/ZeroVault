use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AuditItemRef {
    pub id: String,
    pub title: String,
    pub username: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ReusedPasswordGroup {
    pub count: usize,
    pub items: Vec<AuditItemRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PasswordAuditReport {
    pub score: u8,
    pub total_logins: usize,
    pub weak: Vec<AuditItemRef>,
    pub reused: Vec<ReusedPasswordGroup>,
    pub old: Vec<AuditItemRef>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenCsv,
    BrowserCsv,
    #[serde(rename = "onePassword1Pux")]
    OnePassword1Pux,
    #[serde(rename = "onePasswordCsv")]
    OnePasswordCsv,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub format: ImportFormat,
    pub total_count: usize,
    pub duplicate_count: usize,
    pub sample_titles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub imported_count: usize,
    pub skipped_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BreachedItemRef {
    pub id: String,
    pub title: String,
    pub username: Option<String>,
    pub breach_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BreachCheckReport {
    pub checked_logins: usize,
    pub breached: Vec<BreachedItemRef>,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ExportFormat {
    Json,
    Csv,
}
