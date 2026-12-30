//! Signature-verified Android Autofill candidate resolution core.
//!
//! Security invariants:
//! - Never returns any candidate data when the vault is locked (`AppError::VaultLocked`).
//! - Verifies native Android apps by exact `package_name` AND constant-time SHA-256
//!   signing certificate fingerprint comparison so spoofed APKs cannot steal logins.
//! - Verifies mobile browser `web_domain` queries through `domain_match::item_matches_url`
//!   only when `(package_name, sha256_cert_fingerprint)` matches the pinned
//!   [`VERIFIED_BROWSERS`] allowlist so arbitrary APKs cannot spoof `setWebDomain`.

use subtle::ConstantTimeEq;

use crate::error::{AppError, AppResult};
use crate::models::{AndroidAutofillCandidate, AndroidAutofillQuery, ItemKind, VaultItemDetail};
use crate::services::domain_match;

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
}
