//! Signature-verified Android Autofill candidate resolution core.
//!
//! Security invariants:
//! - Never returns any candidate data when the vault is locked (`AppError::VaultLocked`).
//! - Verifies native Android apps by exact `package_name` AND constant-time SHA-256
//!   signing certificate fingerprint comparison so spoofed APKs cannot steal logins.
//! - Verifies mobile browser `web_domain` queries through `domain_match::item_matches_url`
//!   only when `(package_name, sha256_cert_fingerprint)` matches the pinned
//!   [`VERIFIED_BROWSERS`] allowlist so arbitrary APKs cannot spoof `setWebDomain`.

use std::path::{Path, PathBuf};

use rusqlite::Connection;
use secrecy::SecretBox;
use serde::Serialize;
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

use crate::config::{
    DEFAULT_AUTO_LOCK_MINUTES, SETTINGS_FILE_NAME, VAULT_FILE_EXTENSION, VAULT_KEY_LEN,
};
use crate::error::{AppError, AppResult};
use crate::models::{
    AndroidAppBinding, AndroidAutofillCandidate, AndroidAutofillQuery, ItemKind, VaultItemDetail,
};
use crate::services::{db, domain_match, settings, sync_engine, totp};
use crate::state::VaultKeyBytes;

const SHA256_HEX_LEN: usize = 64;

/// Pinned `(package_name, sha256_cert_fingerprints)` allowlist of verified Android browsers
/// permitted to supply `ViewStructure.webDomain` for domain-based Autofill matching.
///
/// Any APK not matching an exact entry here (including native apps and repackaged browsers)
/// has its `web_domain` ignored so it cannot bypass per-item APK certificate pinning.
const VERIFIED_BROWSERS: &[(&str, &[&str])] = &[
    (
        "com.android.chrome",
        &[
            // Google LLC official release signing cert (legacy / primary)
            "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83",
            // Google LLC official Chrome rotated / Trichrome signing cert
            "1975B2F17177BC89A5DFF31F9E64A6CAE281A53DC1D1D59B1D147FE1C82AFA00",
        ],
    ),
    (
        "com.chrome.beta",
        &[
            "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83",
            "1975B2F17177BC89A5DFF31F9E64A6CAE281A53DC1D1D59B1D147FE1C82AFA00",
        ],
    ),
    (
        "com.chrome.dev",
        &[
            "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83",
            "1975B2F17177BC89A5DFF31F9E64A6CAE281A53DC1D1D59B1D147FE1C82AFA00",
        ],
    ),
    (
        "com.brave.browser",
        &["9C2DB70513515FDBFBBC585B3EDF3D7123D4DC67C94FFD306361C1D79BBF18AC"],
    ),
    (
        "org.mozilla.firefox",
        &["A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04"],
    ),
    (
        "org.mozilla.firefox_beta",
        &["A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04"],
    ),
    (
        "org.mozilla.fenix",
        &["A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04"],
    ),
    (
        "com.sec.android.app.sbrowser",
        &["34DF0E7A9F1CF1892E45C056B4973CD81CCF148A4050D11AEA4AC5A65F900A42"],
    ),
    (
        "com.duckduckgo.mobile.android",
        &["BB7BB31C573C46A1DA7FC5C528A6ACF432108456FEEC50810C7F33694EB3D2D4"],
    ),
];

/// Returns `true` iff `(package_name, normalized_fp)` matches a pinned official browser.
pub fn is_verified_browser(package_name: &str, normalized_fp: &str) -> bool {
    let mut matched = false;
    for &(pkg, certs) in VERIFIED_BROWSERS {
        if pkg == package_name {
            for &cert in certs {
                matched |= bool::from(cert.as_bytes().ct_eq(normalized_fp.as_bytes()));
            }
        }
    }
    matched
}

/// Normalizes a SHA-256 APK signing certificate fingerprint by stripping `:`,
/// spaces, and `-`, uppercasing, and verifying exactly 64 hex characters.
pub fn normalize_sha256_fingerprint(raw: &str) -> AppResult<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '\t' | '\n' | '\r' | '-'))
        .collect();

    if cleaned.len() != SHA256_HEX_LEN || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::InvalidInput {
            message: "SHA-256 certificate fingerprint must contain exactly 64 hex characters"
                .to_string(),
        });
    }

    Ok(cleaned.to_ascii_uppercase())
}

/// Validates an Android package name (`com.example.app`): non-empty, contains `.`,
/// and every dot-separated segment is non-empty using only `[A-Za-z0-9_]`.
pub fn validate_android_package_name(pkg: &str) -> AppResult<()> {
    if pkg.is_empty() || !pkg.contains('.') {
        return Err(AppError::InvalidInput {
            message: "Android package name must be non-empty and contain at least one '.'"
                .to_string(),
        });
    }

    let valid = pkg
        .split('.')
        .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
    if !valid {
        return Err(AppError::InvalidInput {
            message: "Android package name contains invalid characters or empty segments"
                .to_string(),
        });
    }

    Ok(())
}

/// Returns matching active `Login` candidates for an Android Autofill request.
///
/// Rejects immediately with `AppError::VaultLocked` when `!unlocked` so zero
/// metadata or credential data is exposed while locked.
pub fn query_autofill_candidates(
    unlocked: bool,
    items: &[VaultItemDetail],
    query: &AndroidAutofillQuery,
) -> AppResult<Vec<AndroidAutofillCandidate>> {
    if !unlocked {
        return Err(AppError::VaultLocked);
    }

    validate_android_package_name(&query.package_name)?;
    let query_fp = normalize_sha256_fingerprint(&query.sha256_cert_fingerprint)?;
    let web_domain = if is_verified_browser(&query.package_name, &query_fp) {
        query
            .web_domain
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
    } else {
        None
    };

    let mut candidates = Vec::new();
    for item in items {
        if item.deleted_at.is_some() || item.payload.kind != ItemKind::Login {
            continue;
        }

        let app_matched = item.payload.android_apps.as_deref().is_some_and(|apps| {
            apps.iter().any(|binding| {
                if binding.package_name != query.package_name {
                    return false;
                }
                match normalize_sha256_fingerprint(&binding.sha256_cert_fingerprint) {
                    Ok(bound_fp) => bool::from(bound_fp.as_bytes().ct_eq(query_fp.as_bytes())),
                    Err(_) => false,
                }
            })
        });

        let domain_matched =
            web_domain.is_some_and(|domain| domain_match::item_matches_url(&item.payload, domain));

        if app_matched || domain_matched {
            candidates.push(AndroidAutofillCandidate {
                id: item.id.clone(),
                title: item.payload.title.clone(),
                username: item.payload.username.clone(),
                password: item.payload.password.clone(),
                has_totp: item.payload.totp.is_some(),
            });
        }
    }

    Ok(candidates)
}

/// Metadata-only login entry returned to the native Android Autofill account picker.
/// Intentionally omits passwords and TOTP secrets until the user selects a specific item.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAutofillPickItem {
    pub id: String,
    pub title: String,
    pub username: Option<String>,
    pub primary_url: Option<String>,
    pub urls: Vec<String>,
    pub has_totp: bool,
}

/// Single resolved login credential returned just-in-time when the user picks an item.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AndroidAutofillResolvedCandidate {
    pub id: String,
    pub title: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp_code: Option<String>,
}

/// Resolves the active Android vault database path and configured `auto_lock_minutes`
/// from `context.dataDir` and `packageName` (matching Tauri v2's `app_config_dir()`).
pub fn resolve_android_vault_location(
    data_dir: &Path,
    package_name: &str,
) -> Option<(PathBuf, u64)> {
    let pkg = package_name.trim();
    if pkg.is_empty() || pkg.contains('/') || pkg.contains('\\') || pkg.contains("..") {
        return None;
    }

    let settings_candidates = [
        data_dir.join(pkg).join(SETTINGS_FILE_NAME),
        data_dir.join(SETTINGS_FILE_NAME),
        data_dir.join("files").join(SETTINGS_FILE_NAME),
    ];

    let mut auto_lock_minutes = DEFAULT_AUTO_LOCK_MINUTES;
    for settings_path in &settings_candidates {
        if settings_path.is_file() {
            let loaded = settings::load_settings(settings_path);
            auto_lock_minutes = loaded.auto_lock_minutes;
            if let Some(recent) = loaded
                .recent_vault_path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                let p = PathBuf::from(recent);
                if p.is_file() {
                    return Some((p, auto_lock_minutes));
                }
            }
            for profile in &loaded.vault_profiles {
                let trimmed = profile.path.trim();
                if !trimmed.is_empty() {
                    let p = PathBuf::from(trimmed);
                    if p.is_file() {
                        return Some((p, auto_lock_minutes));
                    }
                }
            }
            break;
        }
    }

    let default_name = format!("zerovault.{VAULT_FILE_EXTENSION}");
    let fallback_candidates = [
        data_dir.join(pkg).join(&default_name),
        data_dir.join(&default_name),
        data_dir.join("files").join(&default_name),
    ];
    for candidate in fallback_candidates {
        if candidate.is_file() {
            return Some((candidate, auto_lock_minutes));
        }
    }

    None
}

/// Validates a base64-encoded 32-byte `VaultKey` unwrapped from Android Keystore against
/// the vault's `vault_id` and real SQLite row decryption (items + folders).
pub fn verify_and_decode_vault_key_for_db(
    db_path: &Path,
    expected_vault_id: &str,
    vault_key_b64: &str,
) -> AppResult<(String, SecretBox<VaultKeyBytes>)> {
    if !db_path.is_file() {
        return Err(AppError::VaultNotFound);
    }

    let expected_id = expected_vault_id.trim();
    if expected_id.is_empty() {
        return Err(AppError::VaultIdMismatch);
    }

    let conn = db::open_connection(db_path)?;
    let meta = db::load_vault_meta(&conn)?;
    if !bool::from(meta.vault_id.as_bytes().ct_eq(expected_id.as_bytes())) {
        return Err(AppError::VaultIdMismatch);
    }

    let decoded = Zeroizing::new(sync_engine::b64_decode(vault_key_b64.trim()).map_err(|_| {
        AppError::InvalidInput {
            message: "Invalid biometric vault key encoding".to_string(),
        }
    })?);
    if decoded.len() != VAULT_KEY_LEN {
        return Err(AppError::InvalidInput {
            message: "Biometric vault key must decode to 32 bytes".to_string(),
        });
    }

    let mut key_bytes = Box::new(VaultKeyBytes([0u8; VAULT_KEY_LEN]));
    key_bytes.0.copy_from_slice(&decoded);
    let vault_key = SecretBox::new(key_bytes);

    // Verify AEAD tags on real stored rows so a forged/corrupted key cannot unlock the session.
    let _ = db::load_all_items(&conn, &meta.vault_id, &vault_key)?;
    let _ = db::list_folders(&conn, &meta.vault_id, &vault_key)?;

    Ok((meta.vault_id, vault_key))
}

/// Lists active login summaries (without passwords) for the native Android Autofill picker.
pub fn list_active_login_pick_items(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
) -> AppResult<Vec<AndroidAutofillPickItem>> {
    let items = db::load_all_items(conn, vault_id, vault_key)?;
    let mut out: Vec<AndroidAutofillPickItem> = items
        .into_iter()
        .filter(|item| item.deleted_at.is_none() && item.payload.kind == ItemKind::Login)
        .map(|item| {
            let urls: Vec<String> = item
                .payload
                .urls
                .unwrap_or_default()
                .into_iter()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .collect();
            let primary_url = urls.first().cloned();
            let has_totp = item
                .payload
                .totp
                .as_ref()
                .is_some_and(|t| !t.secret.trim().is_empty());
            AndroidAutofillPickItem {
                id: item.id,
                title: item.payload.title,
                username: item.payload.username.filter(|u| !u.trim().is_empty()),
                primary_url,
                urls,
                has_totp,
            }
        })
        .collect();
    out.sort_by_key(|a| a.title.to_lowercase());
    Ok(out)
}

/// Fetches a single active login's credentials just-in-time for Android Autofill filling.
pub fn get_single_login_candidate(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    item_id: &str,
) -> AppResult<AndroidAutofillResolvedCandidate> {
    let detail = db::get_item_detail(conn, vault_id, vault_key, item_id.trim())?;
    if detail.deleted_at.is_some() || detail.payload.kind != ItemKind::Login {
        return Err(AppError::ItemNotFound);
    }

    let totp_code = detail
        .payload
        .totp
        .as_ref()
        .filter(|cfg| !cfg.secret.trim().is_empty())
        .and_then(|cfg| totp::generate_totp_code(cfg).ok())
        .map(|code| code.code);

    Ok(AndroidAutofillResolvedCandidate {
        id: detail.id,
        title: detail.payload.title,
        username: detail.payload.username,
        password: detail.payload.password,
        totp_code,
    })
}

/// Persists a signature-verified `(package_name, sha256_cert)` binding onto an existing active
/// login item so future Android Autofill requests match immediately with 1 tap.
/// Refuses to bind verified mobile browsers (which must match by verified web domain instead).
pub fn bind_android_app_to_login(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    item_id: &str,
    package_name: &str,
    sha256_cert: &str,
) -> AppResult<bool> {
    let pkg = package_name.trim();
    validate_android_package_name(pkg)?;
    let norm_fp = normalize_sha256_fingerprint(sha256_cert)?;
    if is_verified_browser(pkg, &norm_fp) {
        return Err(AppError::InvalidInput {
            message: "Verified browsers must match by web origin rather than native app binding"
                .to_string(),
        });
    }

    let mut detail = db::get_item_detail(conn, vault_id, vault_key, item_id.trim())?;
    if detail.deleted_at.is_some() || detail.payload.kind != ItemKind::Login {
        return Err(AppError::ItemNotFound);
    }

    let apps = detail.payload.android_apps.get_or_insert_with(Vec::new);
    let already_bound = apps.iter().any(|existing| {
        if existing.package_name != pkg {
            return false;
        }
        normalize_sha256_fingerprint(&existing.sha256_cert_fingerprint)
            .map(|fp| bool::from(fp.as_bytes().ct_eq(norm_fp.as_bytes())))
            .unwrap_or(false)
    });

    if !already_bound {
        apps.push(AndroidAppBinding {
            package_name: pkg.to_string(),
            sha256_cert_fingerprint: norm_fp,
        });
        db::upsert_item(conn, vault_id, vault_key, Some(&detail.id), &detail.payload)?;
    }

    Ok(true)
}

/// Removes a signature-verified `(package_name, sha256_cert)` binding from an existing active
/// login item in SQLite. Returns `Ok(true)` if a matching binding was removed and persisted,
/// or `Ok(false)` if no matching binding was present.
/// Refuses to operate on verified mobile browsers (which match by web origin instead).
pub fn unbind_android_app_from_login(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    item_id: &str,
    package_name: &str,
    sha256_cert: &str,
) -> AppResult<bool> {
    let pkg = package_name.trim();
    validate_android_package_name(pkg)?;
    let norm_fp = normalize_sha256_fingerprint(sha256_cert)?;
    if is_verified_browser(pkg, &norm_fp) {
        return Err(AppError::InvalidInput {
            message: "Verified browsers cannot be unbound as native Android apps".to_string(),
        });
    }

    let mut detail = db::get_item_detail(conn, vault_id, vault_key, item_id.trim())?;
    if detail.deleted_at.is_some() || detail.payload.kind != ItemKind::Login {
        return Err(AppError::ItemNotFound);
    }

    let mut removed = false;
    if let Some(apps) = detail.payload.android_apps.as_mut() {
        let before = apps.len();
        apps.retain(|existing| {
            if existing.package_name != pkg {
                return true;
            }
            match normalize_sha256_fingerprint(&existing.sha256_cert_fingerprint) {
                Ok(fp) => !bool::from(fp.as_bytes().ct_eq(norm_fp.as_bytes())),
                Err(_) => true,
            }
        });
        removed = apps.len() != before;
        if apps.is_empty() {
            detail.payload.android_apps = None;
        }
    }

    if removed {
        db::upsert_item(conn, vault_id, vault_key, Some(&detail.id), &detail.payload)?;
    }

    Ok(removed)
}

/// Persists a validated HTTP(S) web origin (`scheme://host[:port]`) onto an existing active login
/// when the user explicitly selects a login for a verified browser site.
pub fn bind_web_url_to_login(
    conn: &Connection,
    vault_id: &str,
    vault_key: &SecretBox<VaultKeyBytes>,
    item_id: &str,
    web_origin: &str,
) -> AppResult<bool> {
    let trimmed = web_origin.trim();
    let parsed = Url::parse(trimmed).map_err(|_| AppError::InvalidInput {
        message: "Invalid web origin URL".to_string(),
    })?;
    let scheme = parsed.scheme();
    if (scheme != "https" && scheme != "http")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(AppError::InvalidInput {
            message: "Web origin must be a clean http(s) origin".to_string(),
        });
    }
    let host = parsed.host_str().ok_or_else(|| AppError::InvalidInput {
        message: "Web origin missing host".to_string(),
    })?;
    let normalized = match parsed.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };

    let mut detail = db::get_item_detail(conn, vault_id, vault_key, item_id.trim())?;
    if detail.deleted_at.is_some() || detail.payload.kind != ItemKind::Login {
        return Err(AppError::ItemNotFound);
    }

    if !domain_match::item_matches_url(&detail.payload, &normalized) {
        let urls = detail.payload.urls.get_or_insert_with(Vec::new);
        urls.push(normalized);
        db::upsert_item(conn, vault_id, vault_key, Some(&detail.id), &detail.payload)?;
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AndroidAppBinding, TotpAlgorithm, TotpConfig, VaultItemPayload};

    const VALID_FP: &str =
        "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99";
    const VALID_FP_UPPER_PLAIN: &str =
        "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    const CHROME_FP: &str = "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83";
    const FIREFOX_FP: &str = "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04";
    const WRONG_FP: &str =
        "11:22:33:44:55:66:77:88:99:00:aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:77:88:99:00:aa:bb:cc:dd:ee:ff";

    fn bank_item(deleted_at: Option<i64>) -> VaultItemDetail {
        VaultItemDetail {
            id: "item-bank".to_string(),
            payload: VaultItemPayload {
                kind: ItemKind::Login,
                title: "MyBank".to_string(),
                username: Some("alice".to_string()),
                password: Some("s3cr3t!".to_string()),
                urls: Some(vec!["https://mybank.com.ar".to_string()]),
                totp: Some(TotpConfig {
                    secret: "JBSWY3DPEHPK3PXP".to_string(),
                    algorithm: TotpAlgorithm::SHA1,
                    digits: 6,
                    period: 30,
                    issuer: Some("MyBank".to_string()),
                }),
                android_apps: Some(vec![AndroidAppBinding {
                    package_name: "ar.com.mybank.app".to_string(),
                    sha256_cert_fingerprint: VALID_FP.to_string(),
                }]),
                ..Default::default()
            },
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            deleted_at,
        }
    }

    #[test]
    fn valid_package_and_sha256_matches_and_normalizes_separators() {
        let items = vec![bank_item(None)];
        let query = AndroidAutofillQuery {
            package_name: "ar.com.mybank.app".to_string(),
            sha256_cert_fingerprint:
                "AA-BB-CC-DD EE-FF-00-11 22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
                    .to_string(),
            web_domain: None,
        };

        let result = query_autofill_candidates(true, &items, &query).expect("query candidates");
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, "item-bank");
        assert_eq!(result[0].username.as_deref(), Some("alice"));
        assert_eq!(result[0].password.as_deref(), Some("s3cr3t!"));
        assert!(result[0].has_totp);
    }

    #[test]
    fn spoofed_app_same_package_wrong_sha256_is_rejected() {
        let items = vec![bank_item(None)];
        let query = AndroidAutofillQuery {
            package_name: "ar.com.mybank.app".to_string(),
            sha256_cert_fingerprint: WRONG_FP.to_string(),
            web_domain: None,
        };

        let result = query_autofill_candidates(true, &items, &query).expect("query candidates");
        assert!(result.is_empty());
    }

    #[test]
    fn locked_vault_returns_vault_locked_with_zero_data() {
        let items = vec![bank_item(None)];
        let query = AndroidAutofillQuery {
            package_name: "ar.com.mybank.app".to_string(),
            sha256_cert_fingerprint: VALID_FP_UPPER_PLAIN.to_string(),
            web_domain: Some("https://mybank.com.ar".to_string()),
        };

        let err = query_autofill_candidates(false, &items, &query).expect_err("must lock");
        assert!(matches!(err, AppError::VaultLocked));
    }

    #[test]
    fn mobile_browser_web_domain_enforces_anti_phishing() {
        let items = vec![bank_item(None)];
        let legit = AndroidAutofillQuery {
            package_name: "com.android.chrome".to_string(),
            sha256_cert_fingerprint: CHROME_FP.to_string(),
            web_domain: Some("https://login.mybank.com.ar/signin".to_string()),
        };
        assert_eq!(
            query_autofill_candidates(true, &items, &legit)
                .expect("legit browser query")
                .len(),
            1
        );

        let firefox_legit = AndroidAutofillQuery {
            package_name: "org.mozilla.firefox".to_string(),
            sha256_cert_fingerprint: FIREFOX_FP.to_string(),
            web_domain: Some("https://mybank.com.ar/signin".to_string()),
        };
        assert_eq!(
            query_autofill_candidates(true, &items, &firefox_legit)
                .expect("legit firefox query")
                .len(),
            1
        );

        let phishing = AndroidAutofillQuery {
            package_name: "com.android.chrome".to_string(),
            sha256_cert_fingerprint: CHROME_FP.to_string(),
            web_domain: Some("https://mybank.com.ar.estafa.xyz/signin".to_string()),
        };
        assert!(query_autofill_candidates(true, &items, &phishing)
            .expect("phishing browser query")
            .is_empty());

        let downgrade = AndroidAutofillQuery {
            package_name: "com.android.chrome".to_string(),
            sha256_cert_fingerprint: CHROME_FP.to_string(),
            web_domain: Some("http://mybank.com.ar/signin".to_string()),
        };
        assert!(query_autofill_candidates(true, &items, &downgrade)
            .expect("downgrade browser query")
            .is_empty());
    }

    #[test]
    fn untrusted_app_and_repackaged_browser_cannot_spoof_web_domain() {
        let items = vec![bank_item(None)];

        let malicious_app = AndroidAutofillQuery {
            package_name: "com.evil.phish".to_string(),
            sha256_cert_fingerprint: WRONG_FP.to_string(),
            web_domain: Some("https://mybank.com.ar/signin".to_string()),
        };
        assert!(query_autofill_candidates(true, &items, &malicious_app)
            .expect("malicious app query")
            .is_empty());

        // Same package name as Chrome, wrong cert -> must NOT match web_domain.
        let repackaged_chrome = AndroidAutofillQuery {
            package_name: "com.android.chrome".to_string(),
            sha256_cert_fingerprint: WRONG_FP.to_string(),
            web_domain: Some("https://mybank.com.ar/signin".to_string()),
        };
        assert!(query_autofill_candidates(true, &items, &repackaged_chrome)
            .expect("repackaged browser query")
            .is_empty());

        // Valid browser package with a different browser's cert -> must NOT match web_domain.
        let cross_cert = AndroidAutofillQuery {
            package_name: "com.android.chrome".to_string(),
            sha256_cert_fingerprint: FIREFOX_FP.to_string(),
            web_domain: Some("https://mybank.com.ar/signin".to_string()),
        };
        assert!(query_autofill_candidates(true, &items, &cross_cert)
            .expect("cross-cert browser query")
            .is_empty());
    }

    #[test]
    fn native_app_binding_ignores_spoofed_web_domain_for_other_items() {
        let mut other_item = bank_item(None);
        other_item.id = "item-other".to_string();
        other_item.payload.title = "OtherSite".to_string();
        other_item.payload.urls = Some(vec!["https://othersite.example".to_string()]);
        other_item.payload.android_apps = None;

        let items = vec![bank_item(None), other_item];
        let query = AndroidAutofillQuery {
            package_name: "ar.com.mybank.app".to_string(),
            sha256_cert_fingerprint: VALID_FP_UPPER_PLAIN.to_string(),
            web_domain: Some("https://othersite.example/login".to_string()),
        };

        let result = query_autofill_candidates(true, &items, &query).expect("native app query");
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, "item-bank");
    }

    #[test]
    fn verified_browser_allowlist_entries_are_valid_normalized_sha256() {
        for &(pkg, certs) in VERIFIED_BROWSERS {
            validate_android_package_name(pkg).expect("valid browser package");
            assert!(
                !certs.is_empty(),
                "browser {pkg} must pin at least one cert"
            );
            for &cert in certs {
                let normalized = normalize_sha256_fingerprint(cert).expect("valid sha256 cert");
                assert_eq!(cert, normalized, "cert for {pkg} must be uppercase 64-hex");
                assert!(is_verified_browser(pkg, &normalized));
            }
        }
    }

    #[test]
    fn deleted_items_are_excluded() {
        let items = vec![bank_item(Some(1_700_000_500))];
        let query = AndroidAutofillQuery {
            package_name: "ar.com.mybank.app".to_string(),
            sha256_cert_fingerprint: VALID_FP_UPPER_PLAIN.to_string(),
            web_domain: Some("https://mybank.com.ar".to_string()),
        };

        assert!(query_autofill_candidates(true, &items, &query)
            .expect("deleted query")
            .is_empty());
    }

    #[test]
    fn invalid_package_name_and_fingerprint_are_rejected() {
        assert_eq!(
            normalize_sha256_fingerprint(VALID_FP).expect("valid fp"),
            VALID_FP_UPPER_PLAIN
        );
        assert!(normalize_sha256_fingerprint("ABCD").is_err());
        assert!(normalize_sha256_fingerprint(&VALID_FP_UPPER_PLAIN.replace('A', "G")).is_err());

        assert!(validate_android_package_name("com.example.app_1").is_ok());
        assert!(validate_android_package_name("").is_err());
        assert!(validate_android_package_name("nodots").is_err());
        assert!(validate_android_package_name("com..example").is_err());
        assert!(validate_android_package_name(".com.example").is_err());
        assert!(validate_android_package_name("com.example-bad").is_err());
        assert!(validate_android_package_name("com.example app").is_err());
    }

    #[test]
    fn resolve_verify_list_get_and_bind_android_autofill_flow() {
        use secrecy::ExposeSecret;
        use uuid::Uuid;

        let tmp = std::env::temp_dir().join(format!("zv-af-test-{}", Uuid::new_v4()));
        let pkg = "com.zerovault.app";
        let cfg_dir = tmp.join(pkg);
        std::fs::create_dir_all(&cfg_dir).expect("mkdir");
        let db_path = cfg_dir.join("zerovault.vaultdb");

        let (meta, vault_key) = db::create_vault_db(&db_path, "StrongPass#2026!").expect("create");
        let mut settings_data = crate::models::AppSettings {
            recent_vault_path: Some(db_path.to_string_lossy().into_owned()),
            auto_lock_minutes: 7,
            ..Default::default()
        };
        settings::sanitize_settings(&mut settings_data);
        settings::save_settings(&cfg_dir.join(SETTINGS_FILE_NAME), &settings_data)
            .expect("save settings");

        // Resolve location + traversal check
        let (found_path, timeout) =
            resolve_android_vault_location(&tmp, pkg).expect("resolve location");
        assert_eq!(found_path, db_path);
        assert_eq!(timeout, 7);
        assert!(resolve_android_vault_location(&tmp, "../evil").is_none());

        // Insert a login and a note
        let conn = db::open_connection(&db_path).expect("open conn");
        let login_detail = db::upsert_item(
            &conn,
            &meta.vault_id,
            &vault_key,
            None,
            &VaultItemPayload {
                kind: ItemKind::Login,
                title: "Mi Argentina".to_string(),
                username: Some("20999999991".to_string()),
                password: Some("SuperSecret!99".to_string()),
                urls: Some(vec!["https://id.argentina.gob.ar".to_string()]),
                totp: Some(TotpConfig {
                    secret: "JBSWY3DPEHPK3PXP".to_string(),
                    algorithm: TotpAlgorithm::SHA1,
                    digits: 6,
                    period: 30,
                    issuer: Some("Argentina".to_string()),
                }),
                ..Default::default()
            },
        )
        .expect("insert login");
        let _note = db::upsert_item(
            &conn,
            &meta.vault_id,
            &vault_key,
            None,
            &VaultItemPayload {
                kind: ItemKind::Note,
                title: "Nota privada".to_string(),
                notes: "contenido".to_string(),
                ..Default::default()
            },
        )
        .expect("insert note");
        drop(conn);

        // Verify valid key unlocks, wrong key & wrong vault_id fail
        let key_b64 = sync_engine::b64_encode(&vault_key.expose_secret().0);
        let (verified_id, verified_key) =
            verify_and_decode_vault_key_for_db(&db_path, &meta.vault_id, &key_b64)
                .expect("valid key");
        assert_eq!(verified_id, meta.vault_id);

        let bad_key_b64 = sync_engine::b64_encode(&[0xABu8; VAULT_KEY_LEN]);
        assert!(
            verify_and_decode_vault_key_for_db(&db_path, &meta.vault_id, &bad_key_b64).is_err()
        );
        assert!(verify_and_decode_vault_key_for_db(&db_path, "wrong-vault-id", &key_b64).is_err());

        // List active logins excludes Note & includes Mi Argentina
        let conn = db::open_connection(&db_path).expect("reopen");
        let picks =
            list_active_login_pick_items(&conn, &verified_id, &verified_key).expect("list picks");
        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].id, login_detail.id);
        assert_eq!(picks[0].title, "Mi Argentina");
        assert!(picks[0].has_totp);

        // Get single login returns credentials + live 6-digit TOTP
        let single =
            get_single_login_candidate(&conn, &verified_id, &verified_key, &login_detail.id)
                .expect("single");
        assert_eq!(single.username.as_deref(), Some("20999999991"));
        assert_eq!(single.password.as_deref(), Some("SuperSecret!99"));
        assert_eq!(single.totp_code.as_deref().map(str::len), Some(6));

        // Bind native app (miArgentina) + refuse Chrome
        assert!(bind_android_app_to_login(
            &conn,
            &verified_id,
            &verified_key,
            &login_detail.id,
            "com.android.chrome",
            CHROME_FP,
        )
        .is_err());

        assert!(bind_android_app_to_login(
            &conn,
            &verified_id,
            &verified_key,
            &login_detail.id,
            "ar.gob.argentinagobar",
            VALID_FP,
        )
        .expect("bind native app"));
        // Idempotent second call does not duplicate
        assert!(bind_android_app_to_login(
            &conn,
            &verified_id,
            &verified_key,
            &login_detail.id,
            "ar.gob.argentinagobar",
            VALID_FP_UPPER_PLAIN,
        )
        .expect("bind idempotent"));

        let items = db::load_all_items(&conn, &verified_id, &verified_key).expect("reload");
        let matched = query_autofill_candidates(
            true,
            &items,
            &AndroidAutofillQuery {
                package_name: "ar.gob.argentinagobar".to_string(),
                sha256_cert_fingerprint: VALID_FP_UPPER_PLAIN.to_string(),
                web_domain: None,
            },
        )
        .expect("query bound native app");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id, login_detail.id);
        let bound_item = items.iter().find(|i| i.id == login_detail.id).unwrap();
        assert_eq!(bound_item.payload.android_apps.as_ref().unwrap().len(), 1);

        // Bind web URL validates scheme, avoids redundant same-site URL, and persists new origins
        assert!(bind_web_url_to_login(
            &conn,
            &verified_id,
            &verified_key,
            &login_detail.id,
            "javascript:alert(1)",
        )
        .is_err());
        // Already covered by `https://id.argentina.gob.ar` (same eTLD+1): no redundant entry.
        assert!(bind_web_url_to_login(
            &conn,
            &verified_id,
            &verified_key,
            &login_detail.id,
            "https://mi.argentina.gob.ar/ingresar",
        )
        .expect("bind already-covered subdomain"));
        let after_same = db::get_item_detail(&conn, &verified_id, &verified_key, &login_detail.id)
            .expect("detail");
        assert_eq!(after_same.payload.urls.as_ref().unwrap().len(), 1);

        // Distinct origin is normalized and persisted.
        assert!(bind_web_url_to_login(
            &conn,
            &verified_id,
            &verified_key,
            &login_detail.id,
            "https://portal.miargentina.org/ingresar?next=home",
        )
        .expect("bind new web origin"));
        let reloaded = db::get_item_detail(&conn, &verified_id, &verified_key, &login_detail.id)
            .expect("detail");
        assert!(reloaded
            .payload
            .urls
            .as_ref()
            .unwrap()
            .contains(&"https://portal.miargentina.org".to_string()));

        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unbind_android_app_removes_only_matching_binding_and_rejects_browsers() {
        use uuid::Uuid;

        let tmp = std::env::temp_dir().join(format!("zv-af-unbind-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let db_path = tmp.join("zerovault.vaultdb");

        let (meta, vault_key) = db::create_vault_db(&db_path, "StrongPass#2026!").expect("create");
        let conn = db::open_connection(&db_path).expect("open conn");

        let login = db::upsert_item(
            &conn,
            &meta.vault_id,
            &vault_key,
            None,
            &VaultItemPayload {
                kind: ItemKind::Login,
                title: "Mi App".to_string(),
                username: Some("user@example.com".to_string()),
                password: Some("Secret!123".to_string()),
                android_apps: Some(vec![
                    AndroidAppBinding {
                        package_name: "ar.com.app.one".to_string(),
                        sha256_cert_fingerprint: VALID_FP.to_string(),
                    },
                    AndroidAppBinding {
                        package_name: "ar.com.app.two".to_string(),
                        sha256_cert_fingerprint: WRONG_FP.to_string(),
                    },
                ]),
                ..Default::default()
            },
        )
        .expect("insert login");

        // Verified browser cannot be unbound as native app.
        assert!(unbind_android_app_from_login(
            &conn,
            &meta.vault_id,
            &vault_key,
            &login.id,
            "com.android.chrome",
            CHROME_FP,
        )
        .is_err());

        // Wrong SHA-256 fingerprint leaves both bindings untouched and returns false.
        assert!(!unbind_android_app_from_login(
            &conn,
            &meta.vault_id,
            &vault_key,
            &login.id,
            "ar.com.app.one",
            WRONG_FP,
        )
        .expect("wrong cert unbind"));
        let still_two =
            db::get_item_detail(&conn, &meta.vault_id, &vault_key, &login.id).expect("detail");
        assert_eq!(still_two.payload.android_apps.as_ref().unwrap().len(), 2);

        // Matching package + normalized SHA-256 removes only that binding.
        assert!(unbind_android_app_from_login(
            &conn,
            &meta.vault_id,
            &vault_key,
            &login.id,
            "ar.com.app.one",
            VALID_FP_UPPER_PLAIN,
        )
        .expect("unbind first"));
        let after_one =
            db::get_item_detail(&conn, &meta.vault_id, &vault_key, &login.id).expect("detail");
        let remaining = after_one.payload.android_apps.as_ref().unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].package_name, "ar.com.app.two");

        // Second call is idempotent and returns false.
        assert!(!unbind_android_app_from_login(
            &conn,
            &meta.vault_id,
            &vault_key,
            &login.id,
            "ar.com.app.one",
            VALID_FP_UPPER_PLAIN,
        )
        .expect("unbind idempotent"));

        // Removing the last binding clears android_apps to None and stops Autofill matching.
        assert!(unbind_android_app_from_login(
            &conn,
            &meta.vault_id,
            &vault_key,
            &login.id,
            "ar.com.app.two",
            WRONG_FP,
        )
        .expect("unbind second"));
        let after_all =
            db::get_item_detail(&conn, &meta.vault_id, &vault_key, &login.id).expect("detail");
        assert!(after_all.payload.android_apps.is_none());

        let items = db::load_all_items(&conn, &meta.vault_id, &vault_key).expect("reload");
        let matched = query_autofill_candidates(
            true,
            &items,
            &AndroidAutofillQuery {
                package_name: "ar.com.app.one".to_string(),
                sha256_cert_fingerprint: VALID_FP_UPPER_PLAIN.to_string(),
                web_domain: None,
            },
        )
        .expect("query after unbind");
        assert!(matched.is_empty());

        drop(conn);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
