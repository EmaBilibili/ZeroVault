use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::config::DEFAULT_TOTP_PERIOD_SECS;
use crate::error::{AppError, AppResult};
use crate::models::{
    CustomField, ExportFormat, ImportFormat, ImportPreview, ItemKind, TotpAlgorithm, TotpConfig,
    VaultItemDetail, VaultItemPayload, VaultItemSummary,
};

const MAX_PREVIEW_TITLES: usize = 10;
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

// --- Public API ---

/// Parses an import file into normalized [`VaultItemPayload`] entries.
pub fn parse_import_file(format: ImportFormat, path: &Path) -> AppResult<Vec<VaultItemPayload>> {
    let raw = fs::read_to_string(path).map_err(|_| AppError::ImportError {
        message: "Failed to read import file".to_string(),
    })?;
    let content = raw.strip_prefix('\u{feff}').unwrap_or(&raw);

    match format {
        ImportFormat::BitwardenJson => parse_bitwarden_json(content),
        ImportFormat::BitwardenCsv => parse_bitwarden_csv(content),
        ImportFormat::BrowserCsv => parse_browser_csv(content),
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

        writer
            .write_record([
                "",
                favorite,
                item_type,
                &p.title,
                &p.notes,
                &fields_str,
                "0",
                &login_uri,
                login_username,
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
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| AppError::IoError)?;
        // Explicitly enforce 0o600 even when overwriting a pre-existing file.
        if let Ok(meta) = file.metadata() {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = file.set_permissions(perms);
        }
        file.write_all(bytes).map_err(|_| AppError::IoError)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        fs::write(path, bytes).map_err(|_| AppError::IoError)
    }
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
}
