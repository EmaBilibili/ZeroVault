use chrono::Utc;
use tauri::{AppHandle, State};
use url::Url;

use crate::error::{AppError, AppResult};
use crate::models::{
    AndroidAppBinding, ItemKind, PasswordHistoryEntry, UrlMatchMode, VaultItemDetail,
    VaultItemPayload, VaultItemSummary,
};
use crate::services::{android_autofill, autotype, db, domain_match};
use crate::state::{self, AppState, VaultSession};

/// Validates and trims URLs, allowing strictly `http` and `https` schemes.
pub(crate) fn validate_and_normalize_urls(
    urls: Option<Vec<String>>,
) -> AppResult<Option<Vec<String>>> {
    let Some(list) = urls else {
        return Ok(None);
    };
    let mut normalized = Vec::with_capacity(list.len());
    for raw in list {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = Url::parse(trimmed).map_err(|_| AppError::InvalidUrl)?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(AppError::InvalidUrl);
        }
        normalized.push(trimmed.to_string());
    }
    if normalized.is_empty() {
        Ok(None)
    } else {
        Ok(Some(normalized))
    }
}

/// Rotates login password history and updates `password_updated_at` when a Login password changes.
pub(crate) fn apply_password_history(
    existing: Option<&VaultItemPayload>,
    updated: &mut VaultItemPayload,
    history_limit: usize,
    now_unix: i64,
) {
    if updated.kind != ItemKind::Login {
        return;
    }

    let new_pw = updated.password.as_deref().filter(|p| !p.is_empty());

    match existing {
        Some(prev) if prev.kind == ItemKind::Login => {
            let old_pw = prev.password.as_deref().filter(|p| !p.is_empty());
            let mut history = prev.password_history.clone().unwrap_or_default();

            if old_pw != new_pw {
                if let Some(old_value) = old_pw {
                    if history_limit > 0 {
                        history.insert(
                            0,
                            PasswordHistoryEntry {
                                password: old_value.to_string(),
                                changed_at: now_unix,
                            },
                        );
                    }
                }
                updated.password_updated_at = Some(now_unix);
            } else {
                updated.password_updated_at = prev.password_updated_at;
            }

            if history_limit == 0 {
                updated.password_history = None;
            } else {
                history.truncate(history_limit);
                updated.password_history = if history.is_empty() {
                    None
                } else {
                    Some(history)
                };
            }
        }
        _ => {
            if new_pw.is_some() && updated.password_updated_at.is_none() {
                updated.password_updated_at = Some(now_unix);
            }
            if history_limit == 0 {
                updated.password_history = None;
            } else if let Some(ref mut hist) = updated.password_history {
                hist.truncate(history_limit);
            }
        }
    }
}

/// Validates and trims URL match regex patterns for `UrlMatchMode::Regex` logins.
pub(crate) fn validate_and_normalize_regex_urls(
    urls: Option<Vec<String>>,
) -> AppResult<Option<Vec<String>>> {
    let Some(list) = urls else {
        return Ok(None);
    };
    let mut normalized = Vec::with_capacity(list.len());
    for raw in list {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        domain_match::validate_match_regex(trimmed)?;
        normalized.push(trimmed.to_string());
    }
    if normalized.is_empty() {
        Ok(None)
    } else {
        Ok(Some(normalized))
    }
}

/// Validates Android package names and normalizes SHA-256 signing certificate fingerprints.
pub(crate) fn validate_and_normalize_android_apps(
    apps: Option<Vec<AndroidAppBinding>>,
) -> AppResult<Option<Vec<AndroidAppBinding>>> {
    let Some(list) = apps else {
        return Ok(None);
    };
    let mut normalized = Vec::with_capacity(list.len());
    for app in list {
        let package_name = app.package_name.trim().to_string();
        let fingerprint_raw = app.sha256_cert_fingerprint.trim();
        if package_name.is_empty() && fingerprint_raw.is_empty() {
            continue;
        }
        android_autofill::validate_android_package_name(&package_name)?;
        let sha256_cert_fingerprint =
            android_autofill::normalize_sha256_fingerprint(fingerprint_raw)?;
        normalized.push(AndroidAppBinding {
            package_name,
            sha256_cert_fingerprint,
        });
    }
    if normalized.is_empty() {
        Ok(None)
    } else {
        Ok(Some(normalized))
    }
}

/// Strips passkey PKCS#8 private key material before returning an item over WebView IPC.
pub(crate) fn redact_passkey_private_keys(detail: &mut VaultItemDetail) {
    if let Some(passkeys) = detail.payload.passkeys.as_mut() {
        for pk in passkeys {
            pk.redact_private_key();
        }
    }
}

fn validate_and_prepare_payload(
    mut payload: VaultItemPayload,
    existing: Option<&VaultItemPayload>,
    history_limit: usize,
    now_unix: i64,
) -> AppResult<VaultItemPayload> {
    let title = payload.title.trim().to_string();
    if title.is_empty() {
        return Err(AppError::InvalidInput {
            message: "Item title cannot be empty".to_string(),
        });
    }
    payload.title = title;
    payload.urls =
        if payload.kind == ItemKind::Login && payload.url_match_mode == Some(UrlMatchMode::Regex) {
            validate_and_normalize_regex_urls(payload.urls.take())?
        } else {
            validate_and_normalize_urls(payload.urls.take())?
        };
    payload.android_apps = validate_and_normalize_android_apps(payload.android_apps.take())?;
    payload.auto_type_sequence = match payload.auto_type_sequence.take() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                autotype::validate_sequence(trimmed)?;
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    // Preserve existing passkeys server-side; never let WebView IPC overwrite, wipe,
    // or inject raw passkey private key material.
    payload.passkeys = existing.and_then(|prev| prev.passkeys.clone());
    apply_password_history(existing, &mut payload, history_limit, now_unix);
    Ok(payload)
}

#[tauri::command]
pub fn list_item_summaries(
    state: State<'_, AppState>,
    include_trashed: bool,
) -> AppResult<Vec<VaultItemSummary>> {
    let guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
    let VaultSession::Unlocked(vault) = &*guard else {
        return Err(AppError::VaultLocked);
    };

    let mut summaries: Vec<VaultItemSummary> = vault
        .item_index
        .values()
        .filter(|s| include_trashed || s.deleted_at.is_none())
        .cloned()
        .collect();
    summaries.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    Ok(summaries)
}

#[tauri::command]
pub fn get_item_detail(state: State<'_, AppState>, id: String) -> AppResult<VaultItemDetail> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let mut detail = db::get_item_detail(&conn, &vault_id, &vault_key, &id)?;
    redact_passkey_private_keys(&mut detail);
    Ok(detail)
}

#[tauri::command]
pub fn upsert_item(
    app: AppHandle,
    state: State<'_, AppState>,
    id: Option<String>,
    payload: VaultItemPayload,
) -> AppResult<VaultItemDetail> {
    let (vault_id, vault_path, vault_key) = state::snapshot_unlocked(&state)?;
    let history_limit = state
        .settings
        .lock()
        .map_err(|_| AppError::CryptoFailure)?
        .password_history_limit;

    let conn = db::open_connection(&vault_path)?;
    let existing = match id.as_deref().filter(|s| !s.trim().is_empty()) {
        Some(existing_id) => match db::get_item_detail(&conn, &vault_id, &vault_key, existing_id) {
            Ok(detail) => Some(detail.payload),
            Err(AppError::ItemNotFound) => None,
            Err(err) => return Err(err),
        },
        None => None,
    };

    let prepared = validate_and_prepare_payload(
        payload,
        existing.as_ref(),
        history_limit,
        Utc::now().timestamp(),
    )?;
    let mut saved = db::upsert_item(&conn, &vault_id, &vault_key, id.as_deref(), &prepared)?;
    let summary = db::summarize_item(
        &saved.id,
        &saved.payload,
        saved.updated_at,
        saved.deleted_at,
    );

    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            vault.item_index.insert(saved.id.clone(), summary);
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    redact_passkey_private_keys(&mut saved);
    Ok(saved)
}

#[tauri::command]
pub fn trash_item(app: AppHandle, state: State<'_, AppState>, id: String) -> AppResult<()> {
    let (_vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    db::trash_item(&conn, &id)?;
    let now = Utc::now().timestamp();

    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            if let Some(summary) = vault.item_index.get_mut(&id) {
                summary.deleted_at = Some(now);
                summary.updated_at = now;
            }
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    Ok(())
}

#[tauri::command]
pub fn restore_item(app: AppHandle, state: State<'_, AppState>, id: String) -> AppResult<()> {
    let (_vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    db::restore_item(&conn, &id)?;
    let now = Utc::now().timestamp();

    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            if let Some(summary) = vault.item_index.get_mut(&id) {
                summary.deleted_at = None;
                summary.updated_at = now;
            }
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    Ok(())
}

#[tauri::command]
pub fn delete_item_forever(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> AppResult<()> {
    let (_vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    db::delete_item_forever(&conn, &id)?;

    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            vault.item_index.remove(&id);
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    Ok(())
}

#[tauri::command]
pub fn empty_trash(app: AppHandle, state: State<'_, AppState>) -> AppResult<usize> {
    let (_vault_id, vault_path, _vault_key) = state::snapshot_unlocked(&state)?;
    let conn = db::open_connection(&vault_path)?;
    let deleted = db::empty_trash(&conn)?;

    {
        let mut guard = state.session.lock().map_err(|_| AppError::CryptoFailure)?;
        if let VaultSession::Unlocked(vault) = &mut *guard {
            vault.item_index.retain(|_, s| s.deleted_at.is_none());
        }
    }

    state::reset_autolock_timer(&app, &state);
    state::emit_vault_changed(&app);
    Ok(deleted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_login(password: Option<&str>) -> VaultItemPayload {
        VaultItemPayload {
            kind: ItemKind::Login,
            title: "Example".to_string(),
            favorite: false,
            folder_id: None,
            tags: Vec::new(),
            notes: String::new(),
            custom_fields: Vec::new(),
            username: Some("alice".to_string()),
            password: password.map(str::to_string),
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
    fn url_validation_allows_only_http_and_https() {
        assert_eq!(
            validate_and_normalize_urls(Some(vec![
                "  https://example.com/login  ".to_string(),
                "http://localhost:8080".to_string(),
                "   ".to_string(),
            ]))
            .expect("valid urls"),
            Some(vec![
                "https://example.com/login".to_string(),
                "http://localhost:8080".to_string(),
            ])
        );

        assert!(matches!(
            validate_and_normalize_urls(Some(vec!["javascript:alert(1)".to_string()])),
            Err(AppError::InvalidUrl)
        ));
        assert!(matches!(
            validate_and_normalize_urls(Some(vec!["file:///etc/passwd".to_string()])),
            Err(AppError::InvalidUrl)
        ));
        assert!(matches!(
            validate_and_normalize_urls(Some(vec!["data:text/html,hi".to_string()])),
            Err(AppError::InvalidUrl)
        ));
        assert!(matches!(
            validate_and_normalize_urls(Some(vec!["not a url".to_string()])),
            Err(AppError::InvalidUrl)
        ));
    }

    #[test]
    fn password_history_rotates_and_caps_at_limit() {
        let mut p1 = base_login(Some("pw-1"));
        apply_password_history(None, &mut p1, 2, 100);
        assert_eq!(p1.password_updated_at, Some(100));
        assert!(p1.password_history.is_none());

        // Same password keeps timestamp and does not add history.
        let mut p1_same = base_login(Some("pw-1"));
        apply_password_history(Some(&p1), &mut p1_same, 2, 150);
        assert_eq!(p1_same.password_updated_at, Some(100));
        assert!(p1_same.password_history.is_none());

        // Rotate pw-1 -> pw-2
        let mut p2 = base_login(Some("pw-2"));
        apply_password_history(Some(&p1), &mut p2, 2, 200);
        assert_eq!(p2.password_updated_at, Some(200));
        let h2 = p2.password_history.as_ref().expect("history after pw-2");
        assert_eq!(h2.len(), 1);
        assert_eq!(h2[0].password, "pw-1");
        assert_eq!(h2[0].changed_at, 200);

        // Rotate pw-2 -> pw-3
        let mut p3 = base_login(Some("pw-3"));
        apply_password_history(Some(&p2), &mut p3, 2, 300);
        let h3 = p3.password_history.as_ref().expect("history after pw-3");
        assert_eq!(h3.len(), 2);
        assert_eq!(h3[0].password, "pw-2");
        assert_eq!(h3[1].password, "pw-1");

        // Rotate pw-3 -> pw-4 (limit 2 drops pw-1)
        let mut p4 = base_login(Some("pw-4"));
        apply_password_history(Some(&p3), &mut p4, 2, 400);
        let h4 = p4.password_history.as_ref().expect("history after pw-4");
        assert_eq!(h4.len(), 2);
        assert_eq!(h4[0].password, "pw-3");
        assert_eq!(h4[1].password, "pw-2");

        // Limit 0 clears history
        let mut p5 = base_login(Some("pw-5"));
        apply_password_history(Some(&p4), &mut p5, 0, 500);
        assert!(p5.password_history.is_none());
        assert_eq!(p5.password_updated_at, Some(500));
    }

    #[test]
    fn regex_url_validation_accepts_valid_and_rejects_invalid_patterns() {
        let mut valid = base_login(Some("pw"));
        valid.url_match_mode = Some(UrlMatchMode::Regex);
        valid.urls = Some(vec![
            r"  ^https://([a-z0-9-]+\.)?corp\.example\.com/  ".to_string(),
            "   ".to_string(),
        ]);
        let prepared = validate_and_prepare_payload(valid, None, 10, 1_700_000_000)
            .expect("valid regex payload");
        assert_eq!(
            prepared.urls,
            Some(vec![
                r"^https://([a-z0-9-]+\.)?corp\.example\.com/".to_string()
            ])
        );

        let mut invalid = base_login(Some("pw"));
        invalid.url_match_mode = Some(UrlMatchMode::Regex);
        invalid.urls = Some(vec!["[unclosed".to_string()]);
        assert!(matches!(
            validate_and_prepare_payload(invalid, None, 10, 1_700_000_000),
            Err(AppError::InvalidInput { .. })
        ));

        let mut oversized = base_login(Some("pw"));
        oversized.url_match_mode = Some(UrlMatchMode::Regex);
        oversized.urls = Some(vec!["a".repeat(crate::config::MAX_URL_MATCH_REGEX_LEN + 1)]);
        assert!(matches!(
            validate_and_prepare_payload(oversized, None, 10, 1_700_000_000),
            Err(AppError::InvalidInput { .. })
        ));

        // Non-regex mode still enforces http/https URLs.
        let mut non_regex = base_login(Some("pw"));
        non_regex.url_match_mode = Some(UrlMatchMode::BaseDomain);
        non_regex.urls = Some(vec![r"^https://example\.com".to_string()]);
        assert!(matches!(
            validate_and_prepare_payload(non_regex, None, 10, 1_700_000_000),
            Err(AppError::InvalidUrl)
        ));
    }

    #[test]
    fn android_apps_validation_normalizes_fingerprint_and_rejects_bad_entries() {
        let mut valid = base_login(Some("pw"));
        valid.android_apps = Some(vec![
            AndroidAppBinding {
                package_name: "  ar.com.mybank.app  ".to_string(),
                sha256_cert_fingerprint:
                    "aa:bb:cc:dd ee-ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
                        .to_string(),
            },
            AndroidAppBinding {
                package_name: "   ".to_string(),
                sha256_cert_fingerprint: "   ".to_string(),
            },
        ]);
        let prepared = validate_and_prepare_payload(valid, None, 10, 1_700_000_000)
            .expect("valid android app binding");
        assert_eq!(
            prepared.android_apps,
            Some(vec![AndroidAppBinding {
                package_name: "ar.com.mybank.app".to_string(),
                sha256_cert_fingerprint:
                    "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899".to_string(),
            }])
        );

        let mut bad_pkg = base_login(Some("pw"));
        bad_pkg.android_apps = Some(vec![AndroidAppBinding {
            package_name: "nodots".to_string(),
            sha256_cert_fingerprint:
                "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899".to_string(),
        }]);
        assert!(matches!(
            validate_and_prepare_payload(bad_pkg, None, 10, 1_700_000_000),
            Err(AppError::InvalidInput { .. })
        ));

        let mut bad_fp = base_login(Some("pw"));
        bad_fp.android_apps = Some(vec![AndroidAppBinding {
            package_name: "com.example.app".to_string(),
            sha256_cert_fingerprint: "DEADBEEF".to_string(),
        }]);
        assert!(matches!(
            validate_and_prepare_payload(bad_fp, None, 10, 1_700_000_000),
            Err(AppError::InvalidInput { .. })
        ));
    }

    #[test]
    fn passkey_private_keys_are_redacted_and_preserved_server_side() {
        use crate::models::{PasskeyAlgorithm, PasskeyCredential};

        let stored_pk = PasskeyCredential {
            id: "pk-1".to_string(),
            credential_id_b64url: "cred-1".to_string(),
            rp_id: "example.com".to_string(),
            rp_name: "Example".to_string(),
            user_id_b64url: "uid-1".to_string(),
            user_name: "alice".to_string(),
            user_display_name: "Alice".to_string(),
            algorithm: PasskeyAlgorithm::Es256,
            private_key_pkcs8_b64url: "SECRET-PKCS8-REAL".to_string(),
            public_key_spki_b64url: "pub-spki".to_string(),
            sign_count: 3,
            created_at: 100,
            last_used_at: Some(200),
        };

        let mut injected_pk = stored_pk.clone();
        injected_pk.private_key_pkcs8_b64url = "ATTACKER-INJECTED".to_string();

        // On new item, WebView cannot inject passkeys.
        let mut new_payload = base_login(Some("pw"));
        new_payload.passkeys = Some(vec![injected_pk.clone()]);
        let prepared_new =
            validate_and_prepare_payload(new_payload, None, 10, 300).expect("new item");
        assert!(prepared_new.passkeys.is_none());

        // On existing item, server-side passkeys are preserved even if WebView wipes or alters them.
        let mut existing = base_login(Some("pw"));
        existing.passkeys = Some(vec![stored_pk.clone()]);
        let mut edited = base_login(Some("pw"));
        edited.passkeys = Some(vec![injected_pk]);
        let prepared_edit =
            validate_and_prepare_payload(edited, Some(&existing), 10, 300).expect("edit item");
        assert_eq!(
            prepared_edit.passkeys.as_ref().unwrap()[0].private_key_pkcs8_b64url,
            "SECRET-PKCS8-REAL"
        );

        let mut detail = VaultItemDetail {
            id: "item-1".to_string(),
            payload: prepared_edit,
            created_at: 100,
            updated_at: 300,
            deleted_at: None,
        };
        redact_passkey_private_keys(&mut detail);
        assert_eq!(
            detail.payload.passkeys.as_ref().unwrap()[0].private_key_pkcs8_b64url,
            ""
        );
    }
}
