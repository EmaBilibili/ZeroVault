use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;
use uuid::Uuid;
use zip::ZipArchive;

use crate::config::DEFAULT_TOTP_PERIOD_SECS;
use crate::error::{AppError, AppResult};
use crate::models::{
    CustomField, ExportFormat, ImportFormat, ImportPreview, ItemKind, PasswordHistoryEntry,
    TotpAlgorithm, TotpConfig, VaultItemDetail, VaultItemPayload, VaultItemSummary,
};

const MAX_PREVIEW_TITLES: usize = 10;
const MAX_1PUX_DATA_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB decompressed cap
const MAX_IMPORT_TEXT_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB text import cap
const BITWARDEN_CSV_HEADERS: [&str; 11] = [
    "folder",
    "favorite",
    "type",
    "name",
    "notes",
    "fields",
    "reprompt",
    "login_uri",
    "login_username",
    "login_password",
    "login_totp",
];

// Card field labels used when round-tripping cards through Bitwarden-compatible CSV `fields`.
const CSV_CARD_HOLDER_LABEL: &str = "cardholder";
const CSV_CARD_NUMBER_LABEL: &str = "number";
const CSV_CARD_EXP_MONTH_LABEL: &str = "exp_month";
const CSV_CARD_EXP_YEAR_LABEL: &str = "exp_year";
const CSV_CARD_CVV_LABEL: &str = "cvv";
const CSV_CARD_PIN_LABEL: &str = "pin";

// --- Bitwarden JSON wire structs ---

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenExport {
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    items: Vec<BitwardenItem>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenItem {
    #[serde(rename = "type", default)]
    item_type: u8,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    favorite: Option<bool>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    fields: Option<Vec<BitwardenField>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    login: Option<BitwardenLogin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    card: Option<BitwardenCard>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenField {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(rename = "type", default)]
    field_type: Option<u8>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenLogin {
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    uris: Option<Vec<BitwardenUri>>,
    #[serde(default)]
    totp: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenUri {
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct BitwardenCard {
    #[serde(default)]
    cardholder_name: Option<String>,
    #[serde(default)]
    number: Option<String>,
    #[serde(default)]
    exp_month: Option<String>,
    #[serde(default)]
    exp_year: Option<String>,
    #[serde(default)]
    code: Option<String>,
    /// Optional extension field preserved on ZeroVault JSON round-trip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pin: Option<String>,
}

// --- 1Password .1pux wire structs ---

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordExport {
    #[serde(default)]
    accounts: Vec<OnePasswordAccount>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordAccount {
    #[serde(default)]
    vaults: Vec<OnePasswordVault>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordVault {
    #[serde(default)]
    items: Vec<OnePasswordItem>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordItem {
    #[serde(default)]
    category_uuid: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    trashed: Option<bool>,
    #[serde(default)]
    fav_index: Option<i64>,
    #[serde(default)]
    overview: Option<OnePasswordOverview>,
    #[serde(default)]
    details: Option<OnePasswordDetails>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct OnePasswordOverview {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    urls: Vec<OnePasswordUrl>,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordUrl {
    #[serde(default)]
    url: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct OnePasswordDetails {
    #[serde(default)]
    login_fields: Vec<OnePasswordLoginField>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    password_history: Vec<OnePasswordPasswordHistory>,
    #[serde(default)]
    notes_plain: Option<String>,
    #[serde(default)]
    sections: Vec<OnePasswordSection>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordLoginField {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    designation: Option<String>,
    #[serde(default)]
    field_type: Option<String>,
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordPasswordHistory {
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    time: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordSection {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    fields: Vec<OnePasswordSectionField>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OnePasswordSectionField {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    value: Option<Value>,
}

// --- Public API ---

/// Parses an import file into normalized [`VaultItemPayload`] entries.
pub fn parse_import_file(format: ImportFormat, path: &Path) -> AppResult<Vec<VaultItemPayload>> {
    // Route binary ZIP `.1pux` archives before reading as UTF-8 text.
    if format == ImportFormat::OnePassword1Pux {
        return parse_one_password_1pux_file(path);
    }

    let file = File::open(path).map_err(|_| AppError::ImportError {
        message: "Failed to read import file".to_string(),
    })?;
    let mut bytes = Vec::new();
    file.take(MAX_IMPORT_TEXT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| AppError::ImportError {
            message: "Failed to read import file".to_string(),
        })?;
    if bytes.len() as u64 > MAX_IMPORT_TEXT_BYTES {
        return Err(AppError::ImportError {
            message: "Import file exceeds 64 MiB limit".to_string(),
        });
    }
    let raw = String::from_utf8(bytes).map_err(|_| AppError::ImportError {
        message: "Import file is not valid UTF-8".to_string(),
    })?;
    let content = raw.strip_prefix('\u{feff}').unwrap_or(&raw);

    match format {
        ImportFormat::BitwardenJson => parse_bitwarden_json(content),
        ImportFormat::BitwardenCsv => parse_bitwarden_csv(content),
        ImportFormat::BrowserCsv => parse_browser_csv(content),
        ImportFormat::OnePasswordCsv => parse_one_password_csv(content),
        ImportFormat::OnePassword1Pux => unreachable!("handled before UTF-8 read"),
    }
}

/// Returns a boolean vector aligned with `candidates`, marking items that match
/// an active item in `existing` by normalized `(kind, title, username/primary URL)`.
pub fn detect_duplicates(
    candidates: &[VaultItemPayload],
    existing: &[VaultItemSummary],
) -> Vec<bool> {
    let active_existing: Vec<&VaultItemSummary> = existing
        .iter()
        .filter(|item| item.deleted_at.is_none())
        .collect();

    candidates
        .iter()
        .map(|cand| active_existing.iter().any(|ex| is_duplicate_pair(cand, ex)))
        .collect()
}

/// Parses an import file and summarizes total count, duplicate count, and sample titles.
pub fn build_preview(
    format: ImportFormat,
    path: &Path,
    existing: &[VaultItemSummary],
) -> AppResult<ImportPreview> {
    let items = parse_import_file(format, path)?;
    let dupes = detect_duplicates(&items, existing);
    let duplicate_count = dupes.iter().filter(|&&is_dup| is_dup).count();
    let sample_titles = items
        .iter()
        .take(MAX_PREVIEW_TITLES)
        .map(|item| item.title.clone())
        .collect();

    Ok(ImportPreview {
        format,
        total_count: items.len(),
        duplicate_count,
        sample_titles,
    })
}

/// Exports vault items to plaintext JSON (Bitwarden-compatible) or Bitwarden-compatible CSV.
///
/// Creates parent directories if they do not exist. On Unix, restricts file mode to `0o600`.
pub fn export_items_to_plaintext(
    format: ExportFormat,
    dest_path: &Path,
    items: &[VaultItemDetail],
) -> AppResult<()> {
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|_| AppError::IoError)?;
        }
    }

    let bytes = match format {
        ExportFormat::Json => encode_bitwarden_json(items)?,
        ExportFormat::Csv => encode_bitwarden_csv(items)?,
    };

    write_restricted_file(dest_path, &bytes)
}

// --- Parsers ---

fn parse_bitwarden_json(content: &str) -> AppResult<Vec<VaultItemPayload>> {
    let export: BitwardenExport =
        serde_json::from_str(content).map_err(|_| AppError::ImportError {
            message: "Invalid Bitwarden JSON format".to_string(),
        })?;

    if export.encrypted {
        return Err(AppError::ImportError {
            message: "Encrypted Bitwarden exports are not supported; export as unencrypted JSON"
                .to_string(),
        });
    }

    let mut result = Vec::with_capacity(export.items.len());
    for item in export.items {
        if let Some(payload) = convert_bitwarden_item(item) {
            result.push(payload);
        }
    }
    Ok(result)
}

fn convert_bitwarden_item(item: BitwardenItem) -> Option<VaultItemPayload> {
    let kind = match item.item_type {
        1 => ItemKind::Login,
        2 => ItemKind::Note,
        3 => ItemKind::Card,
        _ => return None,
    };

    let favorite = item.favorite.unwrap_or(false);
    let notes = item.notes.unwrap_or_default();
    let custom_fields = item
        .fields
        .unwrap_or_default()
        .into_iter()
        .filter_map(|f| {
            let label = f.name.unwrap_or_default().trim().to_string();
            let value = f.value.unwrap_or_default();
            if label.is_empty() && value.is_empty() {
                return None;
            }
            Some(CustomField {
                id: Uuid::new_v4().to_string(),
                label,
                value,
                hidden: f.field_type == Some(1),
            })
        })
        .collect();

    let raw_title = item.name.unwrap_or_default().trim().to_string();

    match kind {
        ItemKind::Login => {
            let login = item.login;
            let (username, password, urls, totp) = match login {
                Some(l) => {
                    let username = non_empty_trimmed(l.username);
                    let password = l.password.filter(|p| !p.is_empty());
                    let urls_vec: Vec<String> = l
                        .uris
                        .unwrap_or_default()
                        .into_iter()
                        .filter_map(|u| non_empty_trimmed(u.uri))
                        .collect();
                    let urls = if urls_vec.is_empty() {
                        None
                    } else {
                        Some(urls_vec)
                    };
                    let totp = l.totp.as_deref().and_then(parse_totp_field);
                    (username, password, urls, totp)
                }
                None => (None, None, None, None),
            };

            let title = resolve_login_title(
                &raw_title,
                urls.as_deref().and_then(|u| u.first()).map(String::as_str),
            );

            Some(VaultItemPayload {
                kind: ItemKind::Login,
                title,
                favorite,
                folder_id: None,
                tags: Vec::new(),
                notes,
                custom_fields,
                username,
                password,
                password_updated_at: None,
                password_history: None,
                urls,
                totp,
                cardholder: None,
                card_number: None,
                exp_month: None,
                exp_year: None,
                cvv: None,
                pin: None,
                ..Default::default()
            })
        }
        ItemKind::Note => {
            let title = if raw_title.is_empty() {
                "Untitled Note".to_string()
            } else {
                raw_title
            };
            Some(VaultItemPayload {
                kind: ItemKind::Note,
                title,
                favorite,
                folder_id: None,
                tags: Vec::new(),
                notes,
                custom_fields,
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
            })
        }
        ItemKind::Card => {
            let title = if raw_title.is_empty() {
                "Untitled Card".to_string()
            } else {
                raw_title
            };
            let (cardholder, card_number, exp_month, exp_year, cvv, pin) = match item.card {
                Some(c) => (
                    non_empty_trimmed(c.cardholder_name),
                    non_empty_trimmed(c.number),
                    non_empty_trimmed(c.exp_month),
                    non_empty_trimmed(c.exp_year),
                    non_empty_trimmed(c.code),
                    non_empty_trimmed(c.pin),
                ),
                None => (None, None, None, None, None, None),
            };
            Some(VaultItemPayload {
                kind: ItemKind::Card,
                title,
                favorite,
                folder_id: None,
                tags: Vec::new(),
                notes,
                custom_fields,
                username: None,
                password: None,
                password_updated_at: None,
                password_history: None,
                urls: None,
                totp: None,
                cardholder,
                card_number,
                exp_month,
                exp_year,
                cvv,
                pin,
                ..Default::default()
            })
        }
        ItemKind::Identity | ItemKind::Wifi | ItemKind::License | ItemKind::SshKey => None,
    }
}

fn parse_bitwarden_csv(content: &str) -> AppResult<Vec<VaultItemPayload>> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(content.as_bytes());

    let headers = reader.headers().map_err(|_| AppError::ImportError {
        message: "Invalid Bitwarden CSV header".to_string(),
    })?;
    let col_map = build_header_map(headers);

    let has_bw_shape = col_map.contains_key("name")
        && (col_map.contains_key("type")
            || col_map.contains_key("login_uri")
            || col_map.contains_key("login_username")
            || col_map.contains_key("login_password"));
    if !has_bw_shape {
        return Err(AppError::ImportError {
            message: "CSV headers do not match Bitwarden format".to_string(),
        });
    }

    let mut items = Vec::new();
    for record_res in reader.records() {
        let record = record_res.map_err(|_| AppError::ImportError {
            message: "Malformed row in Bitwarden CSV".to_string(),
        })?;
        if record.iter().all(|field| field.trim().is_empty()) {
            continue;
        }

        let item_type = get_col(&record, &col_map, "type")
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let raw_title = get_col(&record, &col_map, "name")
            .unwrap_or_default()
            .trim()
            .to_string();
        let favorite_str = get_col(&record, &col_map, "favorite")
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let favorite = matches!(favorite_str.as_str(), "1" | "true" | "yes");
        let notes = get_col(&record, &col_map, "notes")
            .unwrap_or_default()
            .to_string();
        let fields_raw = get_col(&record, &col_map, "fields").unwrap_or_default();
        let parsed_fields = parse_bitwarden_csv_fields(fields_raw);

        match item_type.as_str() {
            "note" => {
                let title = if raw_title.is_empty() {
                    "Untitled Note".to_string()
                } else {
                    raw_title
                };
                items.push(VaultItemPayload {
                    kind: ItemKind::Note,
                    title,
                    favorite,
                    folder_id: None,
                    tags: Vec::new(),
                    notes,
                    custom_fields: parsed_fields,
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
                });
            }
            "card" => {
                let title = if raw_title.is_empty() {
                    "Untitled Card".to_string()
                } else {
                    raw_title
                };
                let mut cardholder = None;
                let mut card_number = None;
                let mut exp_month = None;
                let mut exp_year = None;
                let mut cvv = None;
                let mut pin = None;
                let mut custom_fields = Vec::new();

                for field in parsed_fields {
                    match field.label.to_lowercase().as_str() {
                        CSV_CARD_HOLDER_LABEL => cardholder = non_empty_trimmed(Some(field.value)),
                        CSV_CARD_NUMBER_LABEL => card_number = non_empty_trimmed(Some(field.value)),
                        CSV_CARD_EXP_MONTH_LABEL => {
                            exp_month = non_empty_trimmed(Some(field.value))
                        }
                        CSV_CARD_EXP_YEAR_LABEL => exp_year = non_empty_trimmed(Some(field.value)),
                        CSV_CARD_CVV_LABEL => cvv = non_empty_trimmed(Some(field.value)),
                        CSV_CARD_PIN_LABEL => pin = non_empty_trimmed(Some(field.value)),
                        _ => custom_fields.push(field),
                    }
                }

                items.push(VaultItemPayload {
                    kind: ItemKind::Card,
                    title,
                    favorite,
                    folder_id: None,
                    tags: Vec::new(),
                    notes,
                    custom_fields,
                    username: None,
                    password: None,
                    password_updated_at: None,
                    password_history: None,
                    urls: None,
                    totp: None,
                    cardholder,
                    card_number,
                    exp_month,
                    exp_year,
                    cvv,
                    pin,
                    ..Default::default()
                });
            }
            "login" | "" => {
                let uri_raw = get_col(&record, &col_map, "login_uri").unwrap_or_default();
                let urls_vec: Vec<String> = uri_raw
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                let urls = if urls_vec.is_empty() {
                    None
                } else {
                    Some(urls_vec)
                };

                let username = non_empty_trimmed(
                    get_col(&record, &col_map, "login_username").map(String::from),
                );
                let password = get_col(&record, &col_map, "login_password")
                    .filter(|p| !p.is_empty())
                    .map(String::from);
                let totp = get_col(&record, &col_map, "login_totp").and_then(parse_totp_field);

                let title = resolve_login_title(
                    &raw_title,
                    urls.as_deref().and_then(|u| u.first()).map(String::as_str),
                );

                items.push(VaultItemPayload {
                    kind: ItemKind::Login,
                    title,
                    favorite,
                    folder_id: None,
                    tags: Vec::new(),
                    notes,
                    custom_fields: parsed_fields,
                    username,
                    password,
                    password_updated_at: None,
                    password_history: None,
                    urls,
                    totp,
                    cardholder: None,
                    card_number: None,
                    exp_month: None,
                    exp_year: None,
                    cvv: None,
                    pin: None,
                    ..Default::default()
                });
            }
            _ => continue,
        }
    }

    Ok(items)
}

fn parse_browser_csv(content: &str) -> AppResult<Vec<VaultItemPayload>> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(content.as_bytes());

    let headers = reader.headers().map_err(|_| AppError::ImportError {
        message: "Invalid browser CSV header".to_string(),
    })?;
    let col_map = build_header_map(headers);

    let has_browser_shape = col_map.contains_key("url")
        && col_map.contains_key("username")
        && col_map.contains_key("password");
    if !has_browser_shape {
        return Err(AppError::ImportError {
            message: "CSV headers do not match Chrome, Brave, or Firefox password exports"
                .to_string(),
        });
    }

    let mut items = Vec::new();
    for record_res in reader.records() {
        let record = record_res.map_err(|_| AppError::ImportError {
            message: "Malformed row in browser CSV".to_string(),
        })?;
        if record.iter().all(|field| field.trim().is_empty()) {
            continue;
        }

        let raw_name = get_col(&record, &col_map, "name")
            .unwrap_or_default()
            .trim()
            .to_string();
        let url_val = non_empty_trimmed(get_col(&record, &col_map, "url").map(String::from));
        let username = non_empty_trimmed(get_col(&record, &col_map, "username").map(String::from));
        let password = get_col(&record, &col_map, "password")
            .filter(|p| !p.is_empty())
            .map(String::from);
        let notes = get_col(&record, &col_map, "note")
            .or_else(|| get_col(&record, &col_map, "notes"))
            .unwrap_or_default()
            .to_string();

        let title = resolve_login_title(&raw_name, url_val.as_deref());
        let urls = url_val.map(|u| vec![u]);

        items.push(VaultItemPayload {
            kind: ItemKind::Login,
            title,
            favorite: false,
            folder_id: None,
            tags: Vec::new(),
            notes,
            custom_fields: Vec::new(),
            username,
            password,
            password_updated_at: None,
            password_history: None,
            urls,
            totp: None,
            cardholder: None,
            card_number: None,
            exp_month: None,
            exp_year: None,
            cvv: None,
            pin: None,
            ..Default::default()
        });
    }

    Ok(items)
}

fn parse_one_password_1pux_file(path: &Path) -> AppResult<Vec<VaultItemPayload>> {
    let file = File::open(path).map_err(|_| AppError::ImportError {
        message: "Failed to open 1Password .1pux archive".to_string(),
    })?;
    parse_one_password_1pux_reader(file, MAX_1PUX_DATA_BYTES)
}

fn parse_one_password_1pux_reader<R: Read + Seek>(
    reader: R,
    max_data_bytes: u64,
) -> AppResult<Vec<VaultItemPayload>> {
    let mut archive = ZipArchive::new(reader).map_err(|_| AppError::ImportError {
        message: "Invalid 1Password .1pux archive".to_string(),
    })?;

    let entry = archive
        .by_name("export.data")
        .map_err(|_| AppError::ImportError {
            message: "Missing export.data inside 1Password .1pux archive".to_string(),
        })?;

    if entry.size() > max_data_bytes {
        return Err(AppError::ImportError {
            message: "1Password export.data exceeds maximum allowed size".to_string(),
        });
    }

    let mut data_bytes = Vec::new();
    entry
        .take(max_data_bytes.saturating_add(1))
        .read_to_end(&mut data_bytes)
        .map_err(|_| AppError::ImportError {
            message: "Failed to decompress export.data from .1pux archive".to_string(),
        })?;

    if data_bytes.len() as u64 > max_data_bytes {
        return Err(AppError::ImportError {
            message: "1Password export.data exceeds maximum allowed size".to_string(),
        });
    }

    let raw_str = std::str::from_utf8(&data_bytes).map_err(|_| AppError::ImportError {
        message: "1Password export.data is not valid UTF-8".to_string(),
    })?;
    let content = raw_str.strip_prefix('\u{feff}').unwrap_or(raw_str);

    parse_one_password_export_json(content)
}

fn parse_one_password_export_json(content: &str) -> AppResult<Vec<VaultItemPayload>> {
    let export: OnePasswordExport =
        serde_json::from_str(content).map_err(|_| AppError::ImportError {
            message: "Invalid 1Password export.data JSON format".to_string(),
        })?;

    let mut items = Vec::new();
    for account in export.accounts {
        for vault in account.vaults {
            for item in vault.items {
                if let Some(payload) = convert_one_password_item(item) {
                    items.push(payload);
                }
            }
        }
    }
    Ok(items)
}

fn convert_one_password_item(item: OnePasswordItem) -> Option<VaultItemPayload> {
    if item.trashed == Some(true)
        || item
            .state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("deleted"))
    {
        return None;
    }

    let category = item.category_uuid.unwrap_or_default();
    let favorite = item.fav_index.unwrap_or(0) > 0;
    let overview = item.overview.unwrap_or_default();
    let details = item.details.unwrap_or_default();

    let raw_title = overview.title.unwrap_or_default().trim().to_string();
    let tags = dedupe_trimmed_strings(overview.tags);
    let urls_vec = collect_1pux_urls(&overview.urls, overview.url);
    let urls = if urls_vec.is_empty() {
        None
    } else {
        Some(urls_vec)
    };
    let notes = details.notes_plain.clone().unwrap_or_default();

    match category.trim() {
        "001" => {
            let (username_idx, username) = find_1pux_username(&details.login_fields);
            let (password_idx, login_password) = find_1pux_password(&details.login_fields);
            let password =
                login_password.or_else(|| details.password.clone().filter(|p| !p.is_empty()));

            let password_history = convert_1pux_password_history(details.password_history);
            let (totp, mut custom_fields) = extract_1pux_login_sections(details.sections);

            for (idx, field) in details.login_fields.into_iter().enumerate() {
                if Some(idx) == username_idx || Some(idx) == password_idx {
                    continue;
                }
                let value = field.value.unwrap_or_default();
                if value.is_empty() {
                    continue;
                }
                let label = non_empty_trimmed(field.name)
                    .or_else(|| non_empty_trimmed(field.designation))
                    .unwrap_or_else(|| "Field".to_string());
                let hidden = field
                    .field_type
                    .as_deref()
                    .is_some_and(|ft| ft.eq_ignore_ascii_case("P"));
                custom_fields.push(CustomField {
                    id: Uuid::new_v4().to_string(),
                    label,
                    value,
                    hidden,
                });
            }

            let title = resolve_login_title(
                &raw_title,
                urls.as_deref().and_then(|u| u.first()).map(String::as_str),
            );

            Some(VaultItemPayload {
                kind: ItemKind::Login,
                title,
                favorite,
                folder_id: None,
                tags,
                notes,
                custom_fields,
                username,
                password,
                password_history,
                urls,
                totp,
                ..Default::default()
            })
        }
        "002" => {
            let title = if raw_title.is_empty() {
                "Untitled Card".to_string()
            } else {
                raw_title
            };

            let mut cardholder = None;
            let mut card_number = None;
            let mut exp_month = None;
            let mut exp_year = None;
            let mut cvv = None;
            let mut pin = None;
            let mut custom_fields = Vec::new();

            for section in details.sections {
                for field in section.fields {
                    let Some(raw_value) = field.value else {
                        continue;
                    };
                    let field_id = field.id.unwrap_or_default().trim().to_lowercase();
                    let field_title = field.title.unwrap_or_default().trim().to_string();
                    let value_key = raw_value
                        .as_object()
                        .and_then(|obj| obj.keys().next())
                        .map(|k| k.to_lowercase())
                        .unwrap_or_default();

                    let is_expiry = field_id == "expiry"
                        || (value_key == "monthyear"
                            && field_id != "validfrom"
                            && field_id != "valid_from");

                    if is_expiry {
                        if let Some((m, y)) = parse_1pux_expiry(&raw_value) {
                            if exp_month.is_none() {
                                exp_month = Some(m);
                            }
                            if exp_year.is_none() {
                                exp_year = Some(y);
                            }
                            continue;
                        }
                    }

                    let Some((text, hidden)) = extract_1pux_field_value(&raw_value) else {
                        continue;
                    };
                    if text.is_empty() {
                        continue;
                    }

                    if field_id == "cardholder" && cardholder.is_none() {
                        cardholder = non_empty_trimmed(Some(text));
                    } else if (field_id == "ccnum" || value_key == "creditcardnumber")
                        && card_number.is_none()
                    {
                        card_number = non_empty_trimmed(Some(text));
                    } else if matches!(field_id.as_str(), "cvv" | "cvv2" | "csc") && cvv.is_none() {
                        cvv = non_empty_trimmed(Some(text));
                    } else if field_id == "pin" && pin.is_none() {
                        pin = non_empty_trimmed(Some(text));
                    } else {
                        let label = if !field_title.is_empty() {
                            field_title
                        } else if !field_id.is_empty() {
                            field_id
                        } else if !value_key.is_empty() {
                            value_key
                        } else {
                            "Field".to_string()
                        };
                        custom_fields.push(CustomField {
                            id: Uuid::new_v4().to_string(),
                            label,
                            value: text,
                            hidden,
                        });
                    }
                }
            }

            Some(VaultItemPayload {
                kind: ItemKind::Card,
                title,
                favorite,
                folder_id: None,
                tags,
                notes,
                custom_fields,
                cardholder,
                card_number,
                exp_month,
                exp_year,
                cvv,
                pin,
                ..Default::default()
            })
        }
        "005" => {
            let (_, login_password) = find_1pux_password(&details.login_fields);
            let password = details
                .password
                .filter(|p| !p.is_empty())
                .or(login_password);
            let password_history = convert_1pux_password_history(details.password_history);
            let (totp, custom_fields) = extract_1pux_login_sections(details.sections);
            let title = resolve_login_title(
                &raw_title,
                urls.as_deref().and_then(|u| u.first()).map(String::as_str),
            );

            Some(VaultItemPayload {
                kind: ItemKind::Login,
                title,
                favorite,
                folder_id: None,
                tags,
                notes,
                custom_fields,
                password,
                password_history,
                urls,
                totp,
                ..Default::default()
            })
        }
        // "003" (Secure Note), "004" (Identity), and any unknown categories map to Note.
        _ => {
            let title = if raw_title.is_empty() {
                "Untitled Note".to_string()
            } else {
                raw_title
            };
            let (combined_notes, custom_fields) = build_note_from_1pux_details(details);

            Some(VaultItemPayload {
                kind: ItemKind::Note,
                title,
                favorite,
                folder_id: None,
                tags,
                notes: combined_notes,
                custom_fields,
                ..Default::default()
            })
        }
    }
}

fn find_1pux_username(fields: &[OnePasswordLoginField]) -> (Option<usize>, Option<String>) {
    if let Some((idx, f)) = fields.iter().enumerate().find(|(_, f)| {
        f.designation
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case("username"))
            && f.value.as_deref().is_some_and(|v| !v.trim().is_empty())
    }) {
        return (Some(idx), non_empty_trimmed(f.value.clone()));
    }
    if let Some((idx, f)) = fields.iter().enumerate().find(|(_, f)| {
        f.field_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("E"))
            && f.value.as_deref().is_some_and(|v| !v.trim().is_empty())
    }) {
        return (Some(idx), non_empty_trimmed(f.value.clone()));
    }
    (None, None)
}

fn find_1pux_password(fields: &[OnePasswordLoginField]) -> (Option<usize>, Option<String>) {
    if let Some((idx, f)) = fields.iter().enumerate().find(|(_, f)| {
        f.designation
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case("password"))
            && f.value.as_deref().is_some_and(|v| !v.is_empty())
    }) {
        return (Some(idx), f.value.clone().filter(|v| !v.is_empty()));
    }
    (None, None)
}

fn collect_1pux_urls(urls: &[OnePasswordUrl], primary: Option<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for entry in urls {
        if let Some(u) = non_empty_trimmed(entry.url.clone()) {
            if seen.insert(u.clone()) {
                out.push(u);
            }
        }
    }
    if let Some(u) = non_empty_trimmed(primary) {
        if seen.insert(u.clone()) {
            out.push(u);
        }
    }
    out
}

fn dedupe_trimmed_strings(values: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in values {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_lowercase()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn convert_1pux_password_history(
    history: Vec<OnePasswordPasswordHistory>,
) -> Option<Vec<PasswordHistoryEntry>> {
    let entries: Vec<PasswordHistoryEntry> = history
        .into_iter()
        .filter_map(|entry| {
            let password = entry.value.filter(|p| !p.is_empty())?;
            Some(PasswordHistoryEntry {
                password,
                changed_at: entry.time.unwrap_or(0),
            })
        })
        .collect();
    if entries.is_empty() {
        None
    } else {
        Some(entries)
    }
}

fn extract_1pux_login_sections(
    sections: Vec<OnePasswordSection>,
) -> (Option<TotpConfig>, Vec<CustomField>) {
    let mut totp: Option<TotpConfig> = None;
    let mut custom_fields = Vec::new();

    for section in sections {
        for field in section.fields {
            let Some(raw_value) = field.value else {
                continue;
            };
            let label = non_empty_trimmed(field.title)
                .or_else(|| non_empty_trimmed(field.id))
                .or_else(|| {
                    raw_value
                        .as_object()
                        .and_then(|obj| obj.keys().next())
                        .cloned()
                })
                .unwrap_or_else(|| "Field".to_string());

            if let Some(totp_raw) = raw_value
                .as_object()
                .and_then(|obj| obj.get("totp"))
                .and_then(Value::as_str)
            {
                let trimmed = totp_raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if totp.is_none() {
                    if let Some(cfg) = parse_totp_field(trimmed) {
                        totp = Some(cfg);
                        continue;
                    }
                }
                custom_fields.push(CustomField {
                    id: Uuid::new_v4().to_string(),
                    label,
                    value: trimmed.to_string(),
                    hidden: true,
                });
                continue;
            }

            if let Some((text, hidden)) = extract_1pux_field_value(&raw_value) {
                if !text.is_empty() {
                    custom_fields.push(CustomField {
                        id: Uuid::new_v4().to_string(),
                        label,
                        value: text,
                        hidden,
                    });
                }
            }
        }
    }

    (totp, custom_fields)
}

fn build_note_from_1pux_details(details: OnePasswordDetails) -> (String, Vec<CustomField>) {
    let mut sections_out: Vec<String> = Vec::new();
    let mut custom_fields: Vec<CustomField> = Vec::new();

    if let Some(plain) = details.notes_plain {
        let trimmed = plain.trim();
        if !trimmed.is_empty() {
            sections_out.push(trimmed.to_string());
        }
    }

    for section in details.sections {
        let section_title = section.title.unwrap_or_default().trim().to_string();
        let mut lines = Vec::new();

        for field in section.fields {
            let Some(raw_value) = field.value else {
                continue;
            };
            let label = non_empty_trimmed(field.title)
                .or_else(|| non_empty_trimmed(field.id))
                .or_else(|| {
                    raw_value
                        .as_object()
                        .and_then(|obj| obj.keys().next())
                        .cloned()
                })
                .unwrap_or_else(|| "Field".to_string());

            let Some((text, hidden)) = extract_1pux_field_value(&raw_value) else {
                continue;
            };
            if text.is_empty() {
                continue;
            }

            if hidden {
                custom_fields.push(CustomField {
                    id: Uuid::new_v4().to_string(),
                    label,
                    value: text,
                    hidden: true,
                });
            } else {
                lines.push(format!("{label}: {text}"));
            }
        }

        if !lines.is_empty() {
            if !section_title.is_empty() {
                let mut block = Vec::with_capacity(lines.len() + 1);
                block.push(format!("[{section_title}]"));
                block.extend(lines);
                sections_out.push(block.join("\n"));
            } else {
                sections_out.push(lines.join("\n"));
            }
        }
    }

    (sections_out.join("\n\n"), custom_fields)
}

fn extract_1pux_field_value(raw: &Value) -> Option<(String, bool)> {
    let obj = raw.as_object()?;
    let (key, val) = obj.iter().next()?;
    let hidden = key == "concealed" || key == "creditCardNumber";

    let text = match key.as_str() {
        "monthYear" => parse_1pux_expiry(raw)
            .map(|(m, y)| format!("{m}/{y}"))
            .or_else(|| value_to_display_string(val))?,
        "date" => {
            if let Some(ts) = val.as_i64() {
                DateTime::<Utc>::from_timestamp(ts, 0)
                    .map(|dt| dt.format("%Y-%m-%d").to_string())
                    .unwrap_or_else(|| ts.to_string())
            } else {
                value_to_display_string(val)?
            }
        }
        "address" => format_1pux_address(val)?,
        "ssoLogin" => format_1pux_sso(val)?,
        _ => value_to_display_string(val)?,
    };

    if text.is_empty() {
        None
    } else {
        Some((text, hidden))
    }
}

fn value_to_display_string(val: &Value) -> Option<String> {
    match val {
        Value::Null => None,
        Value::String(s) => {
            if s.is_empty() {
                None
            } else {
                Some(s.clone())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().filter_map(value_to_display_string).collect();
            if parts.is_empty() {
                None
            } else {
                Some(parts.join(", "))
            }
        }
        Value::Object(_) => serde_json::to_string(val).ok(),
    }
}

fn format_1pux_address(val: &Value) -> Option<String> {
    let Some(obj) = val.as_object() else {
        return value_to_display_string(val);
    };

    let mut parts = Vec::new();
    for key in ["street", "city", "state", "zip", "country"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
        }
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn format_1pux_sso(val: &Value) -> Option<String> {
    let Some(obj) = val.as_object() else {
        return value_to_display_string(val);
    };

    let mut parts = Vec::new();
    for key in ["type", "provider", "email", "username"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
        }
    }

    if parts.is_empty() {
        serde_json::to_string(val).ok()
    } else {
        Some(parts.join(" - "))
    }
}

fn parse_1pux_expiry(raw: &Value) -> Option<(String, String)> {
    let inner = raw
        .as_object()
        .and_then(|obj| obj.get("monthYear").or_else(|| obj.get("string")))
        .unwrap_or(raw);

    if let Some(num) = inner.as_i64() {
        let year = num / 100;
        let month = num % 100;
        if (1..=12).contains(&month) && (1900..=9999).contains(&year) {
            return Some((format!("{month:02}"), format!("{year:04}")));
        }
        return None;
    }

    let text = inner.as_str()?.trim();
    if let Some((m_raw, y_raw)) = text.split_once('/') {
        let month: u32 = m_raw.trim().parse().ok()?;
        let y_trimmed = y_raw.trim();
        let year: u32 = y_trimmed.parse().ok()?;
        if !(1..=12).contains(&month) {
            return None;
        }
        let full_year = if y_trimmed.len() == 2 {
            2000 + year
        } else if (1900..=9999).contains(&year) {
            year
        } else {
            return None;
        };
        return Some((format!("{month:02}"), format!("{full_year:04}")));
    }

    if text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit()) {
        let year: u32 = text[..4].parse().ok()?;
        let month: u32 = text[4..].parse().ok()?;
        if (1..=12).contains(&month) && (1900..=9999).contains(&year) {
            return Some((format!("{month:02}"), format!("{year:04}")));
        }
    }

    None
}

fn parse_one_password_csv(content: &str) -> AppResult<Vec<VaultItemPayload>> {
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(content.as_bytes());

    let headers = reader.headers().map_err(|_| AppError::ImportError {
        message: "Invalid 1Password CSV header".to_string(),
    })?;
    let col_map = build_header_map(headers);

    let url_key = if col_map.contains_key("url") {
        "url"
    } else if col_map.contains_key("website") {
        "website"
    } else {
        return Err(AppError::ImportError {
            message: "CSV headers do not match 1Password CSV format".to_string(),
        });
    };

    if !col_map.contains_key("title")
        || !col_map.contains_key("username")
        || !col_map.contains_key("password")
    {
        return Err(AppError::ImportError {
            message: "CSV headers do not match 1Password CSV format".to_string(),
        });
    }

    let mut items = Vec::new();
    for record_res in reader.records() {
        let record = record_res.map_err(|_| AppError::ImportError {
            message: "Malformed row in 1Password CSV".to_string(),
        })?;
        if record.iter().all(|field| field.trim().is_empty()) {
            continue;
        }
        if is_embedded_1p_header_row(&record) {
            continue;
        }

        let raw_title = get_col(&record, &col_map, "title")
            .unwrap_or_default()
            .trim()
            .to_string();
        let url_val = non_empty_trimmed(get_col(&record, &col_map, url_key).map(String::from));
        let username = non_empty_trimmed(get_col(&record, &col_map, "username").map(String::from));
        let password = get_col(&record, &col_map, "password")
            .filter(|p| !p.is_empty())
            .map(String::from);
        let totp = get_col(&record, &col_map, "otpauth").and_then(parse_totp_field);
        let favorite_str = get_col(&record, &col_map, "favorite")
            .unwrap_or_default()
            .trim()
            .to_lowercase();
        let favorite = matches!(favorite_str.as_str(), "true" | "1" | "yes");
        let tags_raw = get_col(&record, &col_map, "tags").unwrap_or_default();
        let tags = dedupe_trimmed_strings(tags_raw.split([',', ';']).map(str::to_string).collect());
        let notes = get_col(&record, &col_map, "notes")
            .unwrap_or_default()
            .to_string();

        let title = resolve_login_title(&raw_title, url_val.as_deref());
        let urls = url_val.map(|u| vec![u]);

        items.push(VaultItemPayload {
            kind: ItemKind::Login,
            title,
            favorite,
            folder_id: None,
            tags,
            notes,
            custom_fields: Vec::new(),
            username,
            password,
            password_history: None,
            urls,
            totp,
            ..Default::default()
        });
    }

    Ok(items)
}

fn is_embedded_1p_header_row(record: &csv::StringRecord) -> bool {
    let col = |i: usize| record.get(i).unwrap_or_default().trim().to_lowercase();
    col(0) == "title"
        && matches!(col(1).as_str(), "website" | "url")
        && col(2) == "username"
        && col(3) == "password"
}

// --- Encoders ---

fn encode_bitwarden_json(items: &[VaultItemDetail]) -> AppResult<Vec<u8>> {
    let bw_items: Vec<BitwardenItem> = items
        .iter()
        .map(|detail| payload_to_bitwarden_item(&detail.payload))
        .collect();
    let export = BitwardenExport {
        encrypted: false,
        items: bw_items,
    };
    serde_json::to_vec_pretty(&export).map_err(|_| AppError::SerializationError)
}

fn payload_to_bitwarden_item(payload: &VaultItemPayload) -> BitwardenItem {
    let fields = if payload.custom_fields.is_empty() {
        None
    } else {
        Some(
            payload
                .custom_fields
                .iter()
                .map(|f| BitwardenField {
                    name: Some(f.label.clone()),
                    value: Some(f.value.clone()),
                    field_type: Some(if f.hidden { 1 } else { 0 }),
                })
                .collect(),
        )
    };

    let (item_type, login, card) = match payload.kind {
        ItemKind::Login => {
            let uris = payload.urls.as_ref().map(|urls| {
                urls.iter()
                    .map(|u| BitwardenUri {
                        uri: Some(u.clone()),
                    })
                    .collect()
            });
            let totp = payload
                .totp
                .as_ref()
                .map(|cfg| format_otpauth_uri(cfg, &payload.title, payload.username.as_deref()));
            (
                1,
                Some(BitwardenLogin {
                    username: payload.username.clone(),
                    password: payload.password.clone(),
                    uris,
                    totp,
                }),
                None,
            )
        }
        ItemKind::Note
        | ItemKind::Identity
        | ItemKind::Wifi
        | ItemKind::License
        | ItemKind::SshKey => (2, None, None),
        ItemKind::Card => (
            3,
            None,
            Some(BitwardenCard {
                cardholder_name: payload.cardholder.clone(),
                number: payload.card_number.clone(),
                exp_month: payload.exp_month.clone(),
                exp_year: payload.exp_year.clone(),
                code: payload.cvv.clone(),
                pin: payload.pin.clone(),
            }),
        ),
    };

    BitwardenItem {
        item_type,
        name: Some(payload.title.clone()),
        favorite: Some(payload.favorite),
        notes: Some(payload.notes.clone()),
        fields,
        login,
        card,
    }
}

/// Neutralizes spreadsheet formula injection (CSV injection) by prefixing cells
/// that start with trigger characters (`=`, `+`, `-`, `@`, `\t`, `\r`) with a single quote.
/// Intentionally NOT applied to `login_password` so passwords round-trip verbatim.
fn sanitize_csv_cell(value: &str) -> std::borrow::Cow<'_, str> {
    if matches!(
        value.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r')
    ) {
        std::borrow::Cow::Owned(format!("'{value}"))
    } else {
        std::borrow::Cow::Borrowed(value)
    }
}

fn encode_bitwarden_csv(items: &[VaultItemDetail]) -> AppResult<Vec<u8>> {
    let mut writer = csv::WriterBuilder::new().from_writer(Vec::new());
    writer
        .write_record(BITWARDEN_CSV_HEADERS)
        .map_err(|_| AppError::SerializationError)?;

    for detail in items {
        let p = &detail.payload;
        let item_type = match p.kind {
            ItemKind::Login => "login",
            ItemKind::Note
            | ItemKind::Identity
            | ItemKind::Wifi
            | ItemKind::License
            | ItemKind::SshKey => "note",
            ItemKind::Card => "card",
        };
        let favorite = if p.favorite { "1" } else { "0" };

        let mut field_lines: Vec<String> = Vec::new();
        if p.kind == ItemKind::Card {
            push_opt_field(&mut field_lines, CSV_CARD_HOLDER_LABEL, &p.cardholder);
            push_opt_field(&mut field_lines, CSV_CARD_NUMBER_LABEL, &p.card_number);
            push_opt_field(&mut field_lines, CSV_CARD_EXP_MONTH_LABEL, &p.exp_month);
            push_opt_field(&mut field_lines, CSV_CARD_EXP_YEAR_LABEL, &p.exp_year);
            push_opt_field(&mut field_lines, CSV_CARD_CVV_LABEL, &p.cvv);
            push_opt_field(&mut field_lines, CSV_CARD_PIN_LABEL, &p.pin);
        }
        for f in &p.custom_fields {
            field_lines.push(format!("{}: {}", f.label, f.value));
        }
        let fields_str = field_lines.join("\n");

        let login_uri = p.urls.as_deref().map(|u| u.join("\n")).unwrap_or_default();
        let login_username = p.username.as_deref().unwrap_or_default();
        let login_password = p.password.as_deref().unwrap_or_default();
        let login_totp = p
            .totp
            .as_ref()
            .map(|cfg| format_otpauth_uri(cfg, &p.title, p.username.as_deref()))
            .unwrap_or_default();

        let safe_title = sanitize_csv_cell(&p.title);
        let safe_notes = sanitize_csv_cell(&p.notes);
        let safe_fields = sanitize_csv_cell(&fields_str);
        let safe_uri = sanitize_csv_cell(&login_uri);
        let safe_username = sanitize_csv_cell(login_username);

        writer
            .write_record([
                "",
                favorite,
                item_type,
                safe_title.as_ref(),
                safe_notes.as_ref(),
                safe_fields.as_ref(),
                "0",
                safe_uri.as_ref(),
                safe_username.as_ref(),
                login_password,
                &login_totp,
            ])
            .map_err(|_| AppError::SerializationError)?;
    }

    writer.into_inner().map_err(|_| AppError::IoError)
}

// --- Helpers ---

fn push_opt_field(out: &mut Vec<String>, label: &str, value: &Option<String>) {
    if let Some(v) = value {
        if !v.is_empty() {
            out.push(format!("{label}: {v}"));
        }
    }
}

fn build_header_map(headers: &csv::StringRecord) -> HashMap<String, usize> {
    headers
        .iter()
        .enumerate()
        .map(|(idx, raw)| {
            let clean = raw
                .strip_prefix('\u{feff}')
                .unwrap_or(raw)
                .trim()
                .to_lowercase();
            (clean, idx)
        })
        .collect()
}

fn get_col<'a>(
    record: &'a csv::StringRecord,
    col_map: &HashMap<String, usize>,
    key: &str,
) -> Option<&'a str> {
    col_map.get(key).and_then(|&idx| record.get(idx))
}

fn non_empty_trimmed(opt: Option<String>) -> Option<String> {
    opt.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn resolve_login_title(raw_title: &str, primary_url: Option<&str>) -> String {
    if !raw_title.is_empty() {
        return raw_title.to_string();
    }
    if let Some(raw_url) = primary_url {
        if let Ok(parsed) = Url::parse(raw_url) {
            if let Some(host) = parsed.host_str() {
                let cleaned = host.strip_prefix("www.").unwrap_or(host);
                if !cleaned.is_empty() {
                    return cleaned.to_string();
                }
            }
        }
        let trimmed = raw_url.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "Untitled Login".to_string()
}

fn parse_bitwarden_csv_fields(raw: &str) -> Vec<CustomField> {
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let (label, value) = trimmed.split_once(':')?;
            Some(CustomField {
                id: Uuid::new_v4().to_string(),
                label: label.trim().to_string(),
                value: value.trim_start().to_string(),
                hidden: false,
            })
        })
        .collect()
}

fn normalize_text(value: &str) -> String {
    value.trim().to_lowercase()
}

fn normalize_opt(value: Option<&str>) -> Option<String> {
    value
        .map(normalize_text)
        .filter(|normalized| !normalized.is_empty())
}

fn normalize_url_opt(value: Option<&str>) -> Option<String> {
    value
        .map(|raw| raw.trim().trim_end_matches('/').to_lowercase())
        .filter(|normalized| !normalized.is_empty())
}

fn is_duplicate_pair(cand: &VaultItemPayload, existing: &VaultItemSummary) -> bool {
    if cand.kind != existing.kind {
        return false;
    }
    if normalize_text(&cand.title) != normalize_text(&existing.title) {
        return false;
    }

    match cand.kind {
        ItemKind::Note
        | ItemKind::Identity
        | ItemKind::Wifi
        | ItemKind::License
        | ItemKind::SshKey => true,
        ItemKind::Card => {
            normalize_opt(cand.cardholder.as_deref()) == normalize_opt(existing.subtitle.as_deref())
        }
        ItemKind::Login => {
            let c_user = normalize_opt(cand.username.as_deref());
            let e_user = normalize_opt(existing.subtitle.as_deref());
            if c_user != e_user {
                return false;
            }
            let c_url = normalize_url_opt(
                cand.urls
                    .as_deref()
                    .and_then(|u| u.first())
                    .map(String::as_str),
            );
            let e_url = normalize_url_opt(existing.primary_url.as_deref());
            c_url == e_url || c_url.is_none() || e_url.is_none()
        }
    }
}

fn parse_totp_field(raw: &str) -> Option<TotpConfig> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if trimmed
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("otpauth://"))
    {
        return parse_otpauth_uri(trimmed);
    }

    let secret = normalize_base32_secret(trimmed)?;
    Some(TotpConfig {
        secret,
        algorithm: TotpAlgorithm::SHA1,
        digits: 6,
        period: DEFAULT_TOTP_PERIOD_SECS,
        issuer: None,
    })
}

fn parse_otpauth_uri(uri: &str) -> Option<TotpConfig> {
    let parsed = Url::parse(uri).ok()?;
    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return None;
    }
    if !parsed
        .host_str()
        .is_some_and(|h| h.eq_ignore_ascii_case("totp"))
    {
        return None;
    }

    let mut secret_raw: Option<String> = None;
    let mut algorithm = TotpAlgorithm::SHA1;
    let mut digits: u8 = 6;
    let mut period: u32 = DEFAULT_TOTP_PERIOD_SECS;
    let mut issuer: Option<String> = None;

    for (key, val) in parsed.query_pairs() {
        match key.to_lowercase().as_str() {
            "secret" => secret_raw = Some(val.into_owned()),
            "algorithm" => {
                algorithm = match val.to_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::SHA1,
                    "SHA256" => TotpAlgorithm::SHA256,
                    "SHA512" => TotpAlgorithm::SHA512,
                    _ => return None,
                };
            }
            "digits" => {
                let d: u8 = val.parse().ok()?;
                if d != 6 && d != 8 {
                    return None;
                }
                digits = d;
            }
            "period" => {
                let p: u32 = val.parse().ok()?;
                if p == 0 {
                    return None;
                }
                period = p;
            }
            "issuer" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    issuer = Some(trimmed.to_string());
                }
            }
            _ => {}
        }
    }

    if issuer.is_none() {
        let label = parsed.path().trim_start_matches('/');
        if let Some((label_issuer, _)) = label.split_once(':') {
            let decoded = url_decode_minimal(label_issuer);
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                issuer = Some(trimmed.to_string());
            }
        }
    }

    let secret = normalize_base32_secret(&secret_raw?)?;
    Some(TotpConfig {
        secret,
        algorithm,
        digits,
        period,
        issuer,
    })
}

fn normalize_base32_secret(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_uppercase)
        .collect();
    let unpadded = cleaned.trim_end_matches('=');
    if unpadded.len() < 13 {
        return None;
    }
    if !unpadded
        .bytes()
        .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
    {
        return None;
    }
    Some(cleaned)
}

fn format_otpauth_uri(cfg: &TotpConfig, title: &str, username: Option<&str>) -> String {
    let alg = match cfg.algorithm {
        TotpAlgorithm::SHA1 => "SHA1",
        TotpAlgorithm::SHA256 => "SHA256",
        TotpAlgorithm::SHA512 => "SHA512",
    };
    let issuer = cfg.issuer.as_deref().unwrap_or(title);
    let account = username.unwrap_or(title);
    let label = format!("{issuer}:{account}");

    let mut url = Url::parse("otpauth://totp/placeholder").expect("static otpauth base URL");
    url.set_path(&label);
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("secret", &cfg.secret);
        pairs.append_pair("algorithm", alg);
        pairs.append_pair("digits", &cfg.digits.to_string());
        pairs.append_pair("period", &cfg.period.to_string());
        if let Some(iss) = cfg.issuer.as_deref() {
            if !iss.is_empty() {
                pairs.append_pair("issuer", iss);
            }
        }
    }
    url.to_string()
}

fn url_decode_minimal(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn write_restricted_file(path: &Path, bytes: &[u8]) -> AppResult<()> {
    use std::io::Write;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("export"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> AppResult<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path).map_err(|_| AppError::IoError)?;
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
        fs::rename(&tmp_path, path).map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zerovault_importer_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir.join(name)
    }

    fn cleanup(path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn csv_export_neutralizes_formula_metadata_but_preserves_passwords() {
        let detail = VaultItemDetail {
            id: "csv-inj-1".to_string(),
            payload: VaultItemPayload {
                kind: ItemKind::Login,
                title: "=cmd|'/C calc'!A0".to_string(),
                username: Some("+alice".to_string()),
                password: Some("=Secret!Pass-123".to_string()),
                urls: Some(vec!["@https://example.com".to_string()]),
                notes: "-leading-minus".to_string(),
                custom_fields: vec![CustomField {
                    id: "cf-1".to_string(),
                    label: "=Field".to_string(),
                    value: "Val".to_string(),
                    hidden: false,
                }],
                ..Default::default()
            },
            created_at: 0,
            updated_at: 0,
            deleted_at: None,
        };
        let bytes = encode_bitwarden_csv(&[detail]).expect("encode csv");
        let mut rdr = csv::Reader::from_reader(bytes.as_slice());
        let row = rdr.records().next().expect("row").expect("parse row");
        assert_eq!(&row[3], "'=cmd|'/C calc'!A0");
        assert_eq!(&row[4], "'-leading-minus");
        assert_eq!(&row[5], "'=Field: Val");
        assert_eq!(&row[7], "'@https://example.com");
        assert_eq!(&row[8], "'+alice");
        // Passwords must NOT be mutated.
        assert_eq!(&row[9], "=Secret!Pass-123");
    }

    #[cfg(unix)]
    #[test]
    fn write_restricted_file_replaces_symlink_atomically_without_following() {
        let target = temp_path("target.txt");
        fs::write(&target, b"keep-me").expect("write target");
        let link = target.parent().unwrap().join("export.json");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        write_restricted_file(&link, b"new-export").expect("atomic write");
        assert_eq!(fs::read(&target).expect("read target"), b"keep-me");
        assert_eq!(fs::read(&link).expect("read link"), b"new-export");
        assert!(
            !fs::symlink_metadata(&link)
                .expect("meta")
                .file_type()
                .is_symlink(),
            "destination symlink must be replaced with a regular file"
        );
        cleanup(&target);
    }

    fn make_summary(
        id: &str,
        kind: ItemKind,
        title: &str,
        subtitle: Option<&str>,
        primary_url: Option<&str>,
        deleted_at: Option<i64>,
    ) -> VaultItemSummary {
        VaultItemSummary {
            id: id.to_string(),
            kind,
            title: title.to_string(),
            subtitle: subtitle.map(String::from),
            favorite: false,
            folder_id: None,
            tags: Vec::new(),
            has_totp: false,
            primary_url: primary_url.map(String::from),
            expires_at: None,
            passkey_count: 0,
            attachment_count: 0,
            updated_at: 1_700_000_000,
            deleted_at,
        }
    }

    #[test]
    fn parses_bitwarden_json_login_note_card_with_custom_fields_and_totp() {
        let path = temp_path("bw.json");
        let json = r#"{
            "encrypted": false,
            "items": [
                {
                    "type": 1,
                    "name": "GitHub",
                    "favorite": true,
                    "notes": "Main dev account",
                    "fields": [
                        { "name": "Backup Key", "value": "abc-123", "type": 1 },
                        { "name": "Team", "value": "core", "type": 0 }
                    ],
                    "login": {
                        "username": "alice@example.com",
                        "password": "  S3cur3!Pass  ",
                        "uris": [
                            { "uri": "https://github.com/login" },
                            { "uri": "   " }
                        ],
                        "totp": "otpauth://totp/GitHub:alice@example.com?secret=jbsw-y3dp-ehpk-3pxp&algorithm=SHA256&digits=8&period=60&issuer=GitHub"
                    }
                },
                {
                    "type": 2,
                    "name": "Wi-Fi",
                    "favorite": false,
                    "notes": "Home network details"
                },
                {
                    "type": 3,
                    "name": "Visa",
                    "favorite": true,
                    "notes": "Travel card",
                    "card": {
                        "cardholderName": "Alice Smith",
                        "number": "4111 1111 1111 1111",
                        "expMonth": "12",
                        "expYear": "2030",
                        "code": "123"
                    }
                },
                {
                    "type": 4,
                    "name": "Ignored Identity"
                }
            ]
        }"#;
        fs::write(&path, json).expect("write json");

        let items = parse_import_file(ImportFormat::BitwardenJson, &path).expect("parse bw json");
        cleanup(&path);

        assert_eq!(items.len(), 3);

        let login = &items[0];
        assert_eq!(login.kind, ItemKind::Login);
        assert_eq!(login.title, "GitHub");
        assert!(login.favorite);
        assert_eq!(login.username.as_deref(), Some("alice@example.com"));
        // Passwords must not be trimmed
        assert_eq!(login.password.as_deref(), Some("  S3cur3!Pass  "));
        assert_eq!(
            login.urls.as_deref(),
            Some(&["https://github.com/login".to_string()][..])
        );
        assert_eq!(login.custom_fields.len(), 2);
        assert!(login.custom_fields[0].hidden);
        assert!(!login.custom_fields[1].hidden);
        let totp = login.totp.as_ref().expect("totp parsed");
        assert_eq!(totp.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(totp.algorithm, TotpAlgorithm::SHA256);
        assert_eq!(totp.digits, 8);
        assert_eq!(totp.period, 60);
        assert_eq!(totp.issuer.as_deref(), Some("GitHub"));

        let note = &items[1];
        assert_eq!(note.kind, ItemKind::Note);
        assert_eq!(note.title, "Wi-Fi");
        assert_eq!(note.notes, "Home network details");

        let card = &items[2];
        assert_eq!(card.kind, ItemKind::Card);
        assert_eq!(card.title, "Visa");
        assert!(card.favorite);
        assert_eq!(card.cardholder.as_deref(), Some("Alice Smith"));
        assert_eq!(card.card_number.as_deref(), Some("4111 1111 1111 1111"));
        assert_eq!(card.exp_month.as_deref(), Some("12"));
        assert_eq!(card.exp_year.as_deref(), Some("2030"));
        assert_eq!(card.cvv.as_deref(), Some("123"));
    }

    #[test]
    fn rejects_encrypted_bitwarden_json() {
        let path = temp_path("bw_enc.json");
        fs::write(&path, r#"{"encrypted":true,"items":[]}"#).expect("write");
        let err = parse_import_file(ImportFormat::BitwardenJson, &path).expect_err("must reject");
        cleanup(&path);
        assert_eq!(err.code(), "IMPORT_ERROR");
    }

    #[test]
    fn parses_bitwarden_csv() {
        let path = temp_path("bw.csv");
        let csv_data = "\
folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
Work,1,login,GitLab,\"Main repo\",\"pin: 9999\ntoken: abc\",0,https://gitlab.com,dev@example.com,P@ssw0rd!,JBSWY3DPEHPK3PXP
,0,note,Recovery Codes,\"code1\ncode2\",,0,,,,
";
        fs::write(&path, csv_data).expect("write csv");

        let items = parse_import_file(ImportFormat::BitwardenCsv, &path).expect("parse bw csv");
        cleanup(&path);

        assert_eq!(items.len(), 2);
        let login = &items[0];
        assert_eq!(login.kind, ItemKind::Login);
        assert_eq!(login.title, "GitLab");
        assert!(login.favorite);
        assert_eq!(login.username.as_deref(), Some("dev@example.com"));
        assert_eq!(login.password.as_deref(), Some("P@ssw0rd!"));
        assert_eq!(login.custom_fields.len(), 2);
        assert_eq!(login.custom_fields[0].label, "pin");
        assert_eq!(login.custom_fields[0].value, "9999");
        let totp = login.totp.as_ref().expect("totp");
        assert_eq!(totp.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(totp.algorithm, TotpAlgorithm::SHA1);
        assert_eq!(totp.digits, 6);
        assert_eq!(totp.period, 30);

        let note = &items[1];
        assert_eq!(note.kind, ItemKind::Note);
        assert_eq!(note.title, "Recovery Codes");
        assert_eq!(note.notes, "code1\ncode2");
    }

    #[test]
    fn parses_chrome_and_firefox_browser_csv_case_insensitive_with_host_fallback() {
        let chrome_path = temp_path("chrome.csv");
        let chrome_csv = "\u{feff}Name,URL,Username,Password,Note\n\
Example Site,https://example.com/login,user1,pw1,saved in chrome\n\
,https://www.sub.domain.org/auth,user2,pw2,\n";
        fs::write(&chrome_path, chrome_csv).expect("write chrome csv");

        let chrome_items =
            parse_import_file(ImportFormat::BrowserCsv, &chrome_path).expect("parse chrome");
        cleanup(&chrome_path);

        assert_eq!(chrome_items.len(), 2);
        assert_eq!(chrome_items[0].title, "Example Site");
        assert_eq!(chrome_items[0].notes, "saved in chrome");
        assert_eq!(chrome_items[1].title, "sub.domain.org");
        assert_eq!(chrome_items[1].username.as_deref(), Some("user2"));

        let firefox_path = temp_path("firefox.csv");
        let firefox_csv = "URL,USERNAME,PASSWORD,httpRealm,formActionOrigin,guid\n\
https://accounts.firefox.com/signin,ff@example.com,ffpass,,,guid-1\n";
        fs::write(&firefox_path, firefox_csv).expect("write firefox csv");

        let firefox_items =
            parse_import_file(ImportFormat::BrowserCsv, &firefox_path).expect("parse firefox");
        cleanup(&firefox_path);

        assert_eq!(firefox_items.len(), 1);
        assert_eq!(firefox_items[0].title, "accounts.firefox.com");
        assert_eq!(firefox_items[0].username.as_deref(), Some("ff@example.com"));
        assert_eq!(firefox_items[0].password.as_deref(), Some("ffpass"));
    }

    #[test]
    fn detects_matching_and_non_matching_duplicates_and_builds_preview() {
        let existing = vec![
            make_summary(
                "1",
                ItemKind::Login,
                "GitHub",
                Some("alice@example.com"),
                Some("https://github.com/"),
                None,
            ),
            make_summary(
                "2",
                ItemKind::Note,
                "Old Note",
                None,
                None,
                Some(1_700_000_010), // trashed: must not trigger duplicate
            ),
            make_summary("3", ItemKind::Card, "Corp Card", Some("Alice"), None, None),
        ];

        let candidates = vec![
            // Matches existing #1 (case + trailing slash normalized)
            VaultItemPayload {
                kind: ItemKind::Login,
                title: "  github  ".to_string(),
                favorite: false,
                folder_id: None,
                tags: Vec::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                username: Some("ALICE@example.com".to_string()),
                password: Some("new".to_string()),
                password_updated_at: None,
                password_history: None,
                urls: Some(vec!["https://github.com".to_string()]),
                totp: None,
                cardholder: None,
                card_number: None,
                exp_month: None,
                exp_year: None,
                cvv: None,
                pin: None,
                ..Default::default()
            },
            // Different username -> NOT duplicate
            VaultItemPayload {
                kind: ItemKind::Login,
                title: "GitHub".to_string(),
                favorite: false,
                folder_id: None,
                tags: Vec::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                username: Some("bob@example.com".to_string()),
                password: Some("other".to_string()),
                password_updated_at: None,
                password_history: None,
                urls: Some(vec!["https://github.com".to_string()]),
                totp: None,
                cardholder: None,
                card_number: None,
                exp_month: None,
                exp_year: None,
                cvv: None,
                pin: None,
                ..Default::default()
            },
            // Existing note is trashed -> NOT duplicate
            VaultItemPayload {
                kind: ItemKind::Note,
                title: "Old Note".to_string(),
                favorite: false,
                folder_id: None,
                tags: Vec::new(),
                notes: "restored".to_string(),
                custom_fields: Vec::new(),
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
            },
            // Matches existing #3 card
            VaultItemPayload {
                kind: ItemKind::Card,
                title: "corp card".to_string(),
                favorite: false,
                folder_id: None,
                tags: Vec::new(),
                notes: String::new(),
                custom_fields: Vec::new(),
                username: None,
                password: None,
                password_updated_at: None,
                password_history: None,
                urls: None,
                totp: None,
                cardholder: Some("alice".to_string()),
                card_number: None,
                exp_month: None,
                exp_year: None,
                cvv: None,
                pin: None,
                ..Default::default()
            },
        ];

        assert_eq!(
            detect_duplicates(&candidates, &existing),
            vec![true, false, false, true]
        );

        let path = temp_path("preview.json");
        let details: Vec<VaultItemDetail> = candidates
            .into_iter()
            .enumerate()
            .map(|(i, payload)| VaultItemDetail {
                id: format!("id-{i}"),
                payload,
                created_at: 1_700_000_000,
                updated_at: 1_700_000_000,
                deleted_at: None,
            })
            .collect();
        export_items_to_plaintext(ExportFormat::Json, &path, &details).expect("export json");

        let preview =
            build_preview(ImportFormat::BitwardenJson, &path, &existing).expect("build preview");
        cleanup(&path);

        assert_eq!(preview.format, ImportFormat::BitwardenJson);
        assert_eq!(preview.total_count, 4);
        assert_eq!(preview.duplicate_count, 2);
        assert_eq!(preview.sample_titles.len(), 4);
    }

    #[test]
    fn exports_and_round_trips_plaintext_json_and_csv() {
        let items = vec![
            VaultItemDetail {
                id: "item-1".to_string(),
                payload: VaultItemPayload {
                    kind: ItemKind::Login,
                    title: "Example Login".to_string(),
                    favorite: true,
                    folder_id: None,
                    tags: Vec::new(),
                    notes: "Line 1\nLine 2".to_string(),
                    custom_fields: vec![CustomField {
                        id: "cf-1".to_string(),
                        label: "Code".to_string(),
                        value: "XYZ-1".to_string(),
                        hidden: true,
                    }],
                    username: Some("alice@example.com".to_string()),
                    password: Some("Super!Secret#1".to_string()),
                    password_updated_at: None,
                    password_history: None,
                    urls: Some(vec!["https://example.com".to_string()]),
                    totp: Some(TotpConfig {
                        secret: "JBSWY3DPEHPK3PXP".to_string(),
                        algorithm: TotpAlgorithm::SHA256,
                        digits: 8,
                        period: 60,
                        issuer: Some("Example".to_string()),
                    }),
                    cardholder: None,
                    card_number: None,
                    exp_month: None,
                    exp_year: None,
                    cvv: None,
                    pin: None,
                    ..Default::default()
                },
                created_at: 1_700_000_000,
                updated_at: 1_700_000_000,
                deleted_at: None,
            },
            VaultItemDetail {
                id: "item-2".to_string(),
                payload: VaultItemPayload {
                    kind: ItemKind::Note,
                    title: "Private Note".to_string(),
                    favorite: false,
                    folder_id: None,
                    tags: Vec::new(),
                    notes: "Remember to rotate keys".to_string(),
                    custom_fields: Vec::new(),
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
                },
                created_at: 1_700_000_000,
                updated_at: 1_700_000_000,
                deleted_at: None,
            },
            VaultItemDetail {
                id: "item-3".to_string(),
                payload: VaultItemPayload {
                    kind: ItemKind::Card,
                    title: "Personal Card".to_string(),
                    favorite: true,
                    folder_id: None,
                    tags: Vec::new(),
                    notes: "Debit".to_string(),
                    custom_fields: Vec::new(),
                    username: None,
                    password: None,
                    password_updated_at: None,
                    password_history: None,
                    urls: None,
                    totp: None,
                    cardholder: Some("Alice".to_string()),
                    card_number: Some("4111222233334444".to_string()),
                    exp_month: Some("05".to_string()),
                    exp_year: Some("2029".to_string()),
                    cvv: Some("456".to_string()),
                    pin: Some("1234".to_string()),
                    ..Default::default()
                },
                created_at: 1_700_000_000,
                updated_at: 1_700_000_000,
                deleted_at: None,
            },
        ];

        // JSON round-trip (nested non-existent directory created automatically)
        let json_path = temp_path("nested/dir/export.json");
        export_items_to_plaintext(ExportFormat::Json, &json_path, &items).expect("export json");
        let parsed_json =
            parse_import_file(ImportFormat::BitwardenJson, &json_path).expect("re-import json");
        assert_eq!(parsed_json.len(), 3);
        assert_eq!(parsed_json[0].title, "Example Login");
        assert_eq!(parsed_json[0].password.as_deref(), Some("Super!Secret#1"));
        assert_eq!(parsed_json[0].totp, items[0].payload.totp);
        assert!(parsed_json[0].custom_fields[0].hidden);
        assert_eq!(parsed_json[1].kind, ItemKind::Note);
        assert_eq!(
            parsed_json[2].card_number.as_deref(),
            Some("4111222233334444")
        );
        assert_eq!(parsed_json[2].pin.as_deref(), Some("1234"));
        if let Some(root) = json_path
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            let _ = fs::remove_dir_all(root);
        }

        // CSV round-trip
        let csv_path = temp_path("nested/export.csv");
        export_items_to_plaintext(ExportFormat::Csv, &csv_path, &items).expect("export csv");
        let parsed_csv =
            parse_import_file(ImportFormat::BitwardenCsv, &csv_path).expect("re-import csv");
        assert_eq!(parsed_csv.len(), 3);
        assert_eq!(parsed_csv[0].title, "Example Login");
        assert_eq!(parsed_csv[0].username.as_deref(), Some("alice@example.com"));
        assert_eq!(parsed_csv[0].password.as_deref(), Some("Super!Secret#1"));
        assert_eq!(parsed_csv[0].notes, "Line 1\nLine 2");
        assert_eq!(parsed_csv[0].totp, items[0].payload.totp);
        assert_eq!(parsed_csv[1].kind, ItemKind::Note);
        assert_eq!(parsed_csv[1].notes, "Remember to rotate keys");
        assert_eq!(parsed_csv[2].kind, ItemKind::Card);
        assert_eq!(parsed_csv[2].cardholder.as_deref(), Some("Alice"));
        assert_eq!(
            parsed_csv[2].card_number.as_deref(),
            Some("4111222233334444")
        );
        assert_eq!(parsed_csv[2].exp_month.as_deref(), Some("05"));
        assert_eq!(parsed_csv[2].exp_year.as_deref(), Some("2029"));
        assert_eq!(parsed_csv[2].cvv.as_deref(), Some("456"));
        assert_eq!(parsed_csv[2].pin.as_deref(), Some("1234"));
        if let Some(root) = csv_path.parent().and_then(Path::parent) {
            let _ = fs::remove_dir_all(root);
        }
    }

    fn write_synthetic_1pux(path: &Path, export_data_json: &str) {
        use std::io::Write;
        use zip::write::SimpleFileOptions;

        let file = File::create(path).expect("create temp 1pux");
        let mut writer = zip::ZipWriter::new(file);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        writer
            .start_file("export.attributes", opts)
            .expect("start attributes");
        writer
            .write_all(br#"{"version":1,"description":"Synthetic Test Export"}"#)
            .expect("write attributes");
        writer.start_file("export.data", opts).expect("start data");
        writer
            .write_all(export_data_json.as_bytes())
            .expect("write data");
        writer.finish().expect("finish zip");
    }

    #[test]
    fn import_format_serde_names_match_typescript() {
        assert_eq!(
            serde_json::to_string(&ImportFormat::OnePassword1Pux).expect("serialize 1pux"),
            "\"onePassword1Pux\""
        );
        assert_eq!(
            serde_json::to_string(&ImportFormat::OnePasswordCsv).expect("serialize 1p csv"),
            "\"onePasswordCsv\""
        );
        let decoded_1pux: ImportFormat =
            serde_json::from_str("\"onePassword1Pux\"").expect("deserialize 1pux");
        let decoded_csv: ImportFormat =
            serde_json::from_str("\"onePasswordCsv\"").expect("deserialize 1p csv");
        assert_eq!(decoded_1pux, ImportFormat::OnePassword1Pux);
        assert_eq!(decoded_csv, ImportFormat::OnePasswordCsv);
    }

    #[test]
    fn parses_synthetic_1pux_archive_all_categories() {
        let path = temp_path("synthetic.1pux");
        let export_data = r#"{
            "accounts": [
                {
                    "vaults": [
                        {
                            "attrs": { "name": "Personal" },
                            "items": [
                                {
                                    "categoryUuid": "001",
                                    "state": "active",
                                    "favIndex": 1,
                                    "overview": {
                                        "title": "Demo Forge",
                                        "url": "https://forge.example.test/login",
                                        "urls": [
                                            { "url": "https://forge.example.test/login", "label": "website" },
                                            { "url": "https://id.example.test", "label": "sso" }
                                        ],
                                        "tags": ["dev", "Work", "work"]
                                    },
                                    "details": {
                                        "loginFields": [
                                            { "value": "demo@example.test", "designation": "username", "fieldType": "T" },
                                            { "value": "  Fake!Pass#42  ", "designation": "password", "fieldType": "P" }
                                        ],
                                        "passwordHistory": [
                                            { "value": "OldFakePass1", "time": 1700000001 },
                                            { "value": "OldFakePass2", "time": 1700000002 }
                                        ],
                                        "notesPlain": "Synthetic login note",
                                        "sections": [
                                            {
                                                "title": "Security",
                                                "fields": [
                                                    {
                                                        "id": "otp_1",
                                                        "title": "One-Time Password",
                                                        "value": { "totp": "otpauth://totp/DemoForge:demo@example.test?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30" }
                                                    },
                                                    {
                                                        "id": "workspace_id",
                                                        "title": "Workspace",
                                                        "value": { "string": "acme-demo" }
                                                    },
                                                    {
                                                        "id": "api_key",
                                                        "title": "Recovery Token",
                                                        "value": { "concealed": "synth-tok-0001" }
                                                    },
                                                    {
                                                        "id": "sso_1",
                                                        "title": "SSO Provider",
                                                        "value": { "ssoLogin": { "type": "Google", "email": "demo@example.test" } }
                                                    }
                                                ]
                                            }
                                        ]
                                    }
                                },
                                {
                                    "categoryUuid": "002",
                                    "state": "archived",
                                    "favIndex": 0,
                                    "overview": {
                                        "title": "Test Rewards Card",
                                        "tags": ["finance"]
                                    },
                                    "details": {
                                        "notesPlain": "Archived card kept on import",
                                        "sections": [
                                            {
                                                "title": "Card Details",
                                                "fields": [
                                                    { "id": "cardholder", "title": "Cardholder", "value": { "string": "Jordan Example" } },
                                                    { "id": "ccnum", "title": "Number", "value": { "creditCardNumber": "4000 0000 0000 0002" } },
                                                    { "id": "expiry", "title": "Expiry Date", "value": { "monthYear": 202905 } },
                                                    { "id": "validFrom", "title": "Valid From", "value": { "monthYear": 202401 } },
                                                    { "id": "cvv", "title": "CVV", "value": { "concealed": "000" } },
                                                    { "id": "pin", "title": "PIN", "value": { "concealed": "1111" } },
                                                    { "id": "bank", "title": "Issuing Bank", "value": { "string": "Example Bank" } },
                                                    { "id": "type", "title": "Type", "value": { "creditCardType": "visa" } }
                                                ]
                                            }
                                        ]
                                    }
                                },
                                {
                                    "categoryUuid": "004",
                                    "state": "active",
                                    "favIndex": 0,
                                    "overview": {
                                        "title": "Jordan Identity",
                                        "tags": ["id"]
                                    },
                                    "details": {
                                        "notesPlain": "Primary synthetic identity",
                                        "sections": [
                                            {
                                                "title": "Address",
                                                "fields": [
                                                    {
                                                        "id": "home_addr",
                                                        "title": "Home",
                                                        "value": {
                                                            "address": {
                                                                "street": "123 Test St",
                                                                "city": "Sampleville",
                                                                "state": "TS",
                                                                "zip": "00000",
                                                                "country": "Testland"
                                                            }
                                                        }
                                                    },
                                                    { "id": "home_phone", "title": "Phone", "value": { "phone": "+1-555-0100" } },
                                                    { "id": "tax_id", "title": "Tax ID", "value": { "concealed": "000-00-0000" } }
                                                ]
                                            }
                                        ]
                                    }
                                },
                                {
                                    "categoryUuid": "005",
                                    "state": "active",
                                    "favIndex": 2,
                                    "overview": {
                                        "title": "Router Admin Secret"
                                    },
                                    "details": {
                                        "password": "SynthStandalone!Pass",
                                        "passwordHistory": [
                                            { "value": "SynthPrev!Pass", "time": 1699999999 }
                                        ],
                                        "notesPlain": "Standalone generated password"
                                    }
                                },
                                {
                                    "categoryUuid": "001",
                                    "state": "deleted",
                                    "overview": { "title": "Should Be Skipped Deleted" },
                                    "details": { "password": "skip" }
                                },
                                {
                                    "categoryUuid": "001",
                                    "state": "active",
                                    "trashed": true,
                                    "overview": { "title": "Should Be Skipped Trashed" },
                                    "details": { "password": "skip" }
                                }
                            ]
                        }
                    ]
                }
            ]
        }"#;

        write_synthetic_1pux(&path, export_data);
        let items = parse_import_file(ImportFormat::OnePassword1Pux, &path).expect("parse 1pux");
        cleanup(&path);

        assert_eq!(items.len(), 4);

        // 001 Login
        let login = &items[0];
        assert_eq!(login.kind, ItemKind::Login);
        assert_eq!(login.title, "Demo Forge");
        assert!(login.favorite);
        assert_eq!(login.username.as_deref(), Some("demo@example.test"));
        assert_eq!(login.password.as_deref(), Some("  Fake!Pass#42  "));
        assert_eq!(
            login.urls.as_deref(),
            Some(
                &[
                    "https://forge.example.test/login".to_string(),
                    "https://id.example.test".to_string(),
                ][..]
            )
        );
        assert_eq!(login.tags, vec!["dev".to_string(), "Work".to_string()]);
        assert_eq!(login.notes, "Synthetic login note");
        let totp = login.totp.as_ref().expect("1pux totp");
        assert_eq!(totp.secret, "JBSWY3DPEHPK3PXP");
        let hist = login.password_history.as_ref().expect("password history");
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].password, "OldFakePass1");
        assert_eq!(hist[0].changed_at, 1_700_000_001);
        assert_eq!(login.custom_fields.len(), 3);
        assert_eq!(login.custom_fields[0].label, "Workspace");
        assert_eq!(login.custom_fields[0].value, "acme-demo");
        assert!(!login.custom_fields[0].hidden);
        assert_eq!(login.custom_fields[1].label, "Recovery Token");
        assert!(login.custom_fields[1].hidden);
        assert_eq!(login.custom_fields[2].label, "SSO Provider");
        assert_eq!(login.custom_fields[2].value, "Google - demo@example.test");

        // 002 Credit Card (archived item kept)
        let card = &items[1];
        assert_eq!(card.kind, ItemKind::Card);
        assert_eq!(card.title, "Test Rewards Card");
        assert!(!card.favorite);
        assert_eq!(card.cardholder.as_deref(), Some("Jordan Example"));
        assert_eq!(card.card_number.as_deref(), Some("4000 0000 0000 0002"));
        assert_eq!(card.exp_month.as_deref(), Some("05"));
        assert_eq!(card.exp_year.as_deref(), Some("2029"));
        assert_eq!(card.cvv.as_deref(), Some("000"));
        assert_eq!(card.pin.as_deref(), Some("1111"));
        assert_eq!(card.custom_fields.len(), 3);
        assert!(card
            .custom_fields
            .iter()
            .any(|f| f.label == "Valid From" && f.value == "01/2024"));
        assert!(card
            .custom_fields
            .iter()
            .any(|f| f.label == "Issuing Bank" && f.value == "Example Bank"));
        assert!(card
            .custom_fields
            .iter()
            .any(|f| f.label == "Type" && f.value == "visa"));

        // 004 Identity -> Note
        let identity = &items[2];
        assert_eq!(identity.kind, ItemKind::Note);
        assert_eq!(identity.title, "Jordan Identity");
        assert!(identity.notes.contains("Primary synthetic identity"));
        assert!(identity.notes.contains("[Address]"));
        assert!(identity
            .notes
            .contains("Home: 123 Test St, Sampleville, TS, 00000, Testland"));
        assert!(identity.notes.contains("Phone: +1-555-0100"));
        assert_eq!(identity.custom_fields.len(), 1);
        assert_eq!(identity.custom_fields[0].label, "Tax ID");
        assert!(identity.custom_fields[0].hidden);

        // 005 Standalone Password -> Login
        let standalone = &items[3];
        assert_eq!(standalone.kind, ItemKind::Login);
        assert_eq!(standalone.title, "Router Admin Secret");
        assert!(standalone.favorite);
        assert_eq!(standalone.password.as_deref(), Some("SynthStandalone!Pass"));
        assert_eq!(standalone.notes, "Standalone generated password");
        assert_eq!(standalone.password_history.as_ref().map(Vec::len), Some(1));
    }

    #[test]
    fn rejects_invalid_and_oversized_1pux_archives() {
        // Non-ZIP file
        let bad_path = temp_path("invalid.1pux");
        fs::write(&bad_path, b"not a zip archive").expect("write bad file");
        let err = parse_import_file(ImportFormat::OnePassword1Pux, &bad_path)
            .expect_err("must reject invalid zip");
        cleanup(&bad_path);
        assert_eq!(err.code(), "IMPORT_ERROR");

        // Oversized export.data caught by decompressed byte cap
        let big_path = temp_path("big.1pux");
        let payload = format!(r#"{{"accounts":[],"pad":"{}"}}"#, "a".repeat(2048));
        write_synthetic_1pux(&big_path, &payload);
        let file = File::open(&big_path).expect("open big 1pux");
        let cap_err = parse_one_password_1pux_reader(file, 512).expect_err("must enforce cap");
        cleanup(&big_path);
        assert_eq!(cap_err.code(), "IMPORT_ERROR");
    }

    #[test]
    fn parses_synthetic_1p_csv_with_quirks() {
        let path = temp_path("onepassword.csv");
        let csv_data = "\u{feff}Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
\"Cloud, Demo\",https://demo.example.test,alice@example.test,\"pw,with\"\"quotes\",otpauth://totp/Demo:alice@example.test?secret=JBSWY3DPEHPK3PXP,true,false,\"work; dev, Work\",\"Line 1\nLine 2\"\n\
,,,,,,,,\n\
Title,Website,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\n\
,www.example.test,bob@example.test,Synth!Pw2,JBSWY3DPEHPK3PXP,1,true,personal,No scheme url\n\
Desktop App,MyLocalApp,carol,Synth!Pw3,,yes,false,,App name url\n";
        fs::write(&path, csv_data).expect("write 1p csv");

        let items = parse_import_file(ImportFormat::OnePasswordCsv, &path).expect("parse 1p csv");
        cleanup(&path);

        assert_eq!(items.len(), 3);

        let first = &items[0];
        assert_eq!(first.kind, ItemKind::Login);
        assert_eq!(first.title, "Cloud, Demo");
        assert_eq!(first.username.as_deref(), Some("alice@example.test"));
        assert_eq!(first.password.as_deref(), Some("pw,with\"quotes"));
        assert!(first.favorite);
        assert_eq!(first.tags, vec!["work".to_string(), "dev".to_string()]);
        assert_eq!(first.notes, "Line 1\nLine 2");
        assert_eq!(
            first.totp.as_ref().map(|t| t.secret.as_str()),
            Some("JBSWY3DPEHPK3PXP")
        );

        let second = &items[1];
        assert_eq!(second.title, "www.example.test");
        assert_eq!(
            second.urls.as_deref(),
            Some(&["www.example.test".to_string()][..])
        );
        assert!(second.favorite);
        assert_eq!(second.tags, vec!["personal".to_string()]);
        assert_eq!(
            second.totp.as_ref().map(|t| t.secret.as_str()),
            Some("JBSWY3DPEHPK3PXP")
        );

        let third = &items[2];
        assert_eq!(third.title, "Desktop App");
        assert_eq!(third.urls.as_deref(), Some(&["MyLocalApp".to_string()][..]));
        assert!(third.favorite);
    }

    #[test]
    fn rejects_invalid_1p_csv_headers() {
        let path = temp_path("bad_1p.csv");
        fs::write(&path, "foo,bar,baz\n1,2,3\n").expect("write bad csv");
        let err = parse_import_file(ImportFormat::OnePasswordCsv, &path)
            .expect_err("must reject invalid headers");
        cleanup(&path);
        assert_eq!(err.code(), "IMPORT_ERROR");
    }
}
