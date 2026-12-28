//! Strict anti-phishing URL and domain matching engine for browser extension
//! autofill and mobile browser autofill verification.

use std::net::IpAddr;

use regex::{Regex, RegexBuilder};
use url::Url;

use crate::config::MAX_URL_MATCH_REGEX_LEN;
use crate::error::{AppError, AppResult};
use crate::models::{ItemKind, UrlMatchMode, VaultItemPayload};

/// Common two-label public suffixes (eTLD) so eTLD+1 extraction never collapses
/// distinct registrations such as `bank.com.ar` and `evil.com.ar`.
const MULTIPART_PUBLIC_SUFFIXES: &[&str] = &[
    // United Kingdom
    "co.uk", "org.uk", "gov.uk", "ac.uk", "net.uk", "me.uk", "plc.uk", "ltd.uk",
    // Argentina
    "com.ar", "org.ar", "gov.ar", "gob.ar", "edu.ar", "net.ar", "tur.ar", "int.ar", "mil.ar",
    // Brazil
    "com.br", "org.br", "net.br", "gov.br", "edu.br", "art.br", // Australia
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", // Japan
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ed.jp", // New Zealand
    "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz", // Mexico
    "com.mx", "org.mx", "net.mx", "gob.mx", "edu.mx", // Spain
    "com.es", "nom.es", "org.es", "gob.es", "edu.es", // India
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "gen.in", "ind.in", // China
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", // Turkey
    "com.tr", "org.tr", "net.tr", "gov.tr", "edu.tr", // South Africa
    "co.za", "org.za", "net.za", "gov.za", "ac.za", // Singapore
    "com.sg", "org.sg", "net.sg", "gov.sg", "edu.sg",
    // Other widely used multi-part suffixes
    "com.co", "org.co", "gov.co", "com.pe", "com.cl", "com.uy", "com.ve", "com.ec", "com.py",
    "com.bo", "co.kr", "or.kr", "co.il", "org.il", "co.id", "com.my", "com.ph", "com.tw", "com.hk",
    "org.hk", "com.ua", "com.ru", "com.pl", "com.pt", "com.eg", "com.ng", "com.sa", "com.ae",
    "co.th", "com.vn", "eu.org",
];

/// Normalizes a hostname by trimming whitespace, stripping trailing dots,
/// lowercasing, and rejecting invalid characters.
fn normalize_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    let lowered = trimmed.to_ascii_lowercase();
    if lowered.bytes().any(|b| {
        b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b'/' | b'@' | b'?' | b'#')
    }) {
        return None;
    }
    Some(lowered)
}

/// Strips optional `[` `]` brackets around an IPv6 literal and checks whether
/// the host represents an IP address or `localhost` (which must never be
/// subdomain-wildcarded).
fn is_ip_or_localhost(normalized_host: &str) -> bool {
    let bare = normalized_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized_host);
    bare.parse::<IpAddr>().is_ok()
        || normalized_host == "localhost"
        || normalized_host.ends_with(".localhost")
}

/// Extracts the registrable base domain (eTLD+1) from a hostname.
///
/// - Lowercases and strips trailing dots.
/// - Treats IPv4, IPv6, and `localhost` (including `*.localhost`) as exact hosts.
/// - Recognizes common multi-part public suffixes (e.g. `.co.uk`, `.com.ar`).
/// - Returns `None` for empty/malformed hosts or bare multi-part public suffixes.
pub fn extract_base_domain(host: &str) -> Option<String> {
    let normalized = normalize_host(host)?;

    let unbracketed = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&normalized);
    if unbracketed.parse::<IpAddr>().is_ok() {
        return Some(unbracketed.to_string());
    }
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return Some(normalized);
    }

    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.iter().any(|l| l.is_empty()) {
        return None;
    }
    if labels.len() == 1 {
        return Some(labels[0].to_string());
    }

    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    if MULTIPART_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
        if labels.len() < 3 {
            // Bare public suffix (e.g. `com.ar`) must never match unrelated domains.
            return None;
        }
        return Some(format!(
            "{}.{}.{}",
            labels[labels.len() - 3],
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        ));
    }

    Some(last_two)
}

/// Validates and compiles a user-supplied URL match regex with length and
/// compiled-automaton size limits to prevent resource exhaustion.
pub fn validate_match_regex(pattern: &str) -> AppResult<Regex> {
    if pattern.is_empty() {
        return Err(AppError::InvalidInput {
            message: "URL match regex cannot be empty".to_string(),
        });
    }
    if pattern.len() > MAX_URL_MATCH_REGEX_LEN {
        return Err(AppError::InvalidInput {
            message: format!(
                "URL match regex exceeds maximum length of {MAX_URL_MATCH_REGEX_LEN} bytes"
            ),
        });
    }
    RegexBuilder::new(pattern)
        .size_limit(1 << 20)
        .build()
        .map_err(|e| AppError::InvalidInput {
            message: format!("Invalid URL match regex: {e}"),
        })
}

/// Returns `true` if `active_url` strictly matches `saved_url` under `mode`.
///
/// Security invariants:
/// - Rejects non-`http`/`https` active schemes.
/// - Rejects userinfo (`@`) spoofing in `active_url`.
/// - Always rejects HTTPS→HTTP downgrades.
pub fn url_matches(saved_url: &str, active_url: &str, mode: UrlMatchMode) -> bool {
    if mode == UrlMatchMode::Never {
        return false;
    }

    let Ok(active) = Url::parse(active_url.trim()) else {
        return false;
    };
    if !matches!(active.scheme(), "http" | "https") {
        return false;
    }
    // Block userinfo spoofing such as `https://github.com@evil.xyz`.
    if !active.username().is_empty() || active.password().is_some() {
        return false;
    }
    let Some(active_host) = active.host_str().and_then(normalize_host) else {
        return false;
    };

    if mode == UrlMatchMode::Regex {
        let Ok(re) = validate_match_regex(saved_url.trim()) else {
            return false;
        };
        return re.is_match(active.as_str());
    }

    let Ok(saved) = Url::parse(saved_url.trim()) else {
        return false;
    };
    if !matches!(saved.scheme(), "http" | "https") {
        return false;
    }
    // Never autofill an HTTP page for a credential saved over HTTPS.
    if saved.scheme() == "https" && active.scheme() == "http" {
        return false;
    }
    let Some(saved_host) = saved.host_str().and_then(normalize_host) else {
        return false;
    };

    match mode {
        UrlMatchMode::BaseDomain => {
            if is_ip_or_localhost(&saved_host) || is_ip_or_localhost(&active_host) {
                return saved_host == active_host;
            }
            matches!(
                (extract_base_domain(&saved_host), extract_base_domain(&active_host)),
                (Some(s), Some(a)) if s == a
            )
        }
        UrlMatchMode::ExactHost => saved_host == active_host,
        UrlMatchMode::ExactOrigin => {
            saved.scheme() == active.scheme()
                && saved_host == active_host
                && saved.port_or_known_default() == active.port_or_known_default()
        }
        UrlMatchMode::Regex | UrlMatchMode::Never => unreachable!(),
    }
}

/// Returns `true` when an active `Login` item matches `active_url` according to
/// its configured `url_match_mode` (defaulting to `UrlMatchMode::BaseDomain`).
pub fn item_matches_url(payload: &VaultItemPayload, active_url: &str) -> bool {
    if payload.kind != ItemKind::Login {
        return false;
    }
    let mode = payload.url_match_mode.unwrap_or(UrlMatchMode::BaseDomain);
    if mode == UrlMatchMode::Never {
        return false;
    }
    let Some(urls) = payload.urls.as_deref() else {
        return false;
    };
    urls.iter()
        .any(|saved| url_matches(saved, active_url, mode))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login_payload(urls: Vec<&str>, mode: Option<UrlMatchMode>) -> VaultItemPayload {
        VaultItemPayload {
            kind: ItemKind::Login,
            title: "Test Login".to_string(),
            urls: Some(urls.into_iter().map(str::to_string).collect()),
            url_match_mode: mode,
            ..Default::default()
        }
    }

    #[test]
    fn base_domain_matches_subdomain_and_exact_host_rejects() {
        assert!(url_matches(
            "https://github.com/login",
            "https://app.github.com/settings",
            UrlMatchMode::BaseDomain
        ));
        assert!(url_matches(
            "https://github.com",
            "https://github.com.",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://github.com/login",
            "https://app.github.com/settings",
            UrlMatchMode::ExactHost
        ));
        assert!(url_matches(
            "https://app.github.com/login",
            "https://app.github.com/dashboard",
            UrlMatchMode::ExactHost
        ));
    }

    #[test]
    fn phishing_lookalike_domains_are_rejected() {
        assert!(!url_matches(
            "https://github.com",
            "https://github.com.estafa.xyz/login",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://github.com",
            "https://mi-github.com",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://github.com",
            "https://evil-github.com",
            UrlMatchMode::BaseDomain
        ));
    }

    #[test]
    fn userinfo_at_spoofing_is_rejected() {
        assert!(!url_matches(
            "https://github.com",
            "https://github.com@evil.xyz/login",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://github.com",
            "https://user:pass@github.com/login",
            UrlMatchMode::ExactOrigin
        ));
        assert!(!url_matches(
            "https://github.com",
            "https://github.com@evil.xyz/login",
            UrlMatchMode::Regex
        ));
    }

    #[test]
    fn https_to_http_downgrade_is_always_rejected() {
        assert!(!url_matches(
            "https://github.com",
            "http://github.com",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://github.com",
            "http://app.github.com",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://github.com",
            "http://github.com",
            UrlMatchMode::ExactHost
        ));
        assert!(!url_matches(
            "https://github.com",
            "http://github.com",
            UrlMatchMode::ExactOrigin
        ));
    }

    #[test]
    fn http_to_https_upgrade_is_allowed_in_host_and_base_modes() {
        assert!(url_matches(
            "http://example.com",
            "https://example.com/login",
            UrlMatchMode::BaseDomain
        ));
        assert!(url_matches(
            "http://example.com",
            "https://example.com/login",
            UrlMatchMode::ExactHost
        ));
        assert!(!url_matches(
            "http://example.com",
            "https://example.com/login",
            UrlMatchMode::ExactOrigin
        ));
    }

    #[test]
    fn compound_etld_matching_and_rejection() {
        assert_eq!(
            extract_base_domain("login.bank.com.ar").as_deref(),
            Some("bank.com.ar")
        );
        assert_eq!(
            extract_base_domain("sub.example.co.uk.").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(extract_base_domain("com.ar"), None);

        assert!(url_matches(
            "https://bank.com.ar",
            "https://login.bank.com.ar/auth",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://bank.com.ar",
            "https://evil.com.ar/auth",
            UrlMatchMode::BaseDomain
        ));
        assert!(url_matches(
            "https://service.co.uk",
            "https://portal.service.co.uk",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://service.co.uk",
            "https://phish.co.uk",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://com.ar",
            "https://evil.com.ar",
            UrlMatchMode::BaseDomain
        ));
    }

    #[test]
    fn exact_origin_checks_scheme_host_and_port() {
        assert!(url_matches(
            "https://vault.example.com:443/a",
            "https://vault.example.com/b",
            UrlMatchMode::ExactOrigin
        ));
        assert!(!url_matches(
            "https://vault.example.com",
            "https://vault.example.com:8443",
            UrlMatchMode::ExactOrigin
        ));
        assert!(!url_matches(
            "http://localhost:3000",
            "http://localhost:8080",
            UrlMatchMode::ExactOrigin
        ));
        assert!(url_matches(
            "http://localhost:3000/login",
            "http://localhost:3000/app",
            UrlMatchMode::ExactOrigin
        ));
    }

    #[test]
    fn regex_mode_valid_invalid_and_oversized() {
        let valid = validate_match_regex(r"^https://([a-z0-9-]+\.)?corp\.example\.com/");
        assert!(valid.is_ok());
        assert!(url_matches(
            r"^https://([a-z0-9-]+\.)?corp\.example\.com/",
            "https://sso.corp.example.com/login",
            UrlMatchMode::Regex
        ));
        assert!(!url_matches(
            r"^https://([a-z0-9-]+\.)?corp\.example\.com/",
            "https://corp.example.com.evil.xyz/login",
            UrlMatchMode::Regex
        ));

        assert!(validate_match_regex("").is_err());
        assert!(validate_match_regex("[unclosed").is_err());
        let oversized = "a".repeat(MAX_URL_MATCH_REGEX_LEN + 1);
        assert!(validate_match_regex(&oversized).is_err());
        assert!(!url_matches(
            &oversized,
            "https://example.com",
            UrlMatchMode::Regex
        ));
        assert!(!url_matches(
            "[unclosed",
            "https://example.com",
            UrlMatchMode::Regex
        ));
    }

    #[test]
    fn never_mode_always_returns_false() {
        assert!(!url_matches(
            "https://github.com",
            "https://github.com",
            UrlMatchMode::Never
        ));
        let item = login_payload(vec!["https://github.com"], Some(UrlMatchMode::Never));
        assert!(!item_matches_url(&item, "https://github.com"));
    }

    #[test]
    fn non_http_active_schemes_are_rejected() {
        assert!(!url_matches(
            "https://github.com",
            "javascript:alert(1)",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://github.com",
            "file:///etc/passwd",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "https://github.com",
            "data:text/html,<form>",
            UrlMatchMode::BaseDomain
        ));
    }

    #[test]
    fn ip_and_localhost_never_subdomain_wildcard() {
        assert_eq!(
            extract_base_domain("127.0.0.1").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(extract_base_domain("[::1]").as_deref(), Some("::1"));
        assert_eq!(
            extract_base_domain("localhost").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            extract_base_domain("evil.localhost").as_deref(),
            Some("evil.localhost")
        );

        assert!(url_matches(
            "http://192.168.1.10/login",
            "http://192.168.1.10/admin",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "http://192.168.1.10/login",
            "http://192.168.1.11/admin",
            UrlMatchMode::BaseDomain
        ));
        assert!(url_matches(
            "http://[::1]:8080/",
            "http://[::1]:8080/home",
            UrlMatchMode::BaseDomain
        ));
        assert!(!url_matches(
            "http://localhost:3000",
            "http://evil.localhost:3000",
            UrlMatchMode::BaseDomain
        ));
    }

    #[test]
    fn item_matches_url_honors_kind_and_default_mode() {
        let login = login_payload(vec!["https://example.com"], None);
        assert!(item_matches_url(&login, "https://sub.example.com/login"));
        assert!(!item_matches_url(&login, "https://example.com.evil.xyz"));

        let note = VaultItemPayload {
            kind: ItemKind::Note,
            urls: Some(vec!["https://example.com".to_string()]),
            ..Default::default()
        };
        assert!(!item_matches_url(&note, "https://example.com"));

        let no_urls = VaultItemPayload {
            kind: ItemKind::Login,
            urls: None,
            ..Default::default()
        };
        assert!(!item_matches_url(&no_urls, "https://example.com"));
    }
}
