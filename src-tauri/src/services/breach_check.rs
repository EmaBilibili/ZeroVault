//! Opt-in *k-anonymity* breached password check via Have I Been Pwned Pwned Passwords API (`v0.5`).
//!
//! Privacy & security invariants:
//! - Strictly disabled by default (`enabled == false` immediately returns
//!   [`AppError::BreachCheckDisabled`] without opening any socket).
//! - Only the first 5 uppercase hexadecimal characters of each password's SHA-1 hash
//!   are sent to `https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`.
//! - Plaintext passwords and full SHA-1 hashes never leave the device and never appear in errors.
//! - Uses `rustls` with `webpki-roots` for standard TLS certificate verification.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::time::Duration;

use chrono::Utc;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::{header, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use sha1::{Digest, Sha1};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::models::{BreachCheckReport, BreachedItemRef, ItemKind, VaultItemDetail};
use crate::services::sync_tls;

const HIBP_HOST: &str = "api.pwnedpasswords.com";
const HIBP_PORT: u16 = 443;
const HIBP_USER_AGENT: &str = "ZeroVault/0.5";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HIBP_RESPONSE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const K_ANONYMITY_PREFIX_LEN: usize = 5;

/// Computes the uppercase hexadecimal SHA-1 digest of `password`.
pub fn sha1_hex_upper(password: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();

    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02X}");
    }
    out
}

/// Splits a SHA-1 hex string into its 5-character *k-anonymity* prefix and remaining suffix.
pub fn split_k_anonymity(sha1_hex: &str) -> (&str, &str) {
    let split_at = if sha1_hex.len() >= K_ANONYMITY_PREFIX_LEN
        && sha1_hex.is_char_boundary(K_ANONYMITY_PREFIX_LEN)
    {
        K_ANONYMITY_PREFIX_LEN
    } else {
        sha1_hex
            .char_indices()
            .nth(K_ANONYMITY_PREFIX_LEN)
            .map_or(sha1_hex.len(), |(idx, _)| idx)
    };
    (&sha1_hex[..split_at], &sha1_hex[split_at..])
}

/// Parses an HIBP Pwned Passwords range response body looking for `suffix_upper`.
///
/// Matches suffixes case-insensitively, ignores malformed lines, and ignores `:0`
/// padding entries inserted when `Add-Padding: true` is sent.
pub fn parse_hibp_range_response(body: &str, suffix_upper: &str) -> Option<u64> {
    let target = suffix_upper.trim();
    if target.is_empty() {
        return None;
    }

    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((suffix, count_str)) = line.split_once(':') else {
            continue;
        };
        if !suffix.trim().eq_ignore_ascii_case(target) {
            continue;
        }
        let Ok(count) = count_str.trim().parse::<u64>() else {
            continue;
        };
        if count > 0 {
            return Some(count);
        }
        return None;
    }
    None
}

async fn fetch_hibp_range(connector: &TlsConnector, prefix: &str) -> AppResult<String> {
    if prefix.len() != K_ANONYMITY_PREFIX_LEN || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::BreachCheckFailed {
            message: "Invalid hash prefix".to_string(),
        });
    }

    let addr = format!("{HIBP_HOST}:{HIBP_PORT}");
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| AppError::BreachCheckFailed {
            message: "Connection timed out".to_string(),
        })?
        .map_err(|_| AppError::BreachCheckFailed {
            message: "Failed to connect to breach check service".to_string(),
        })?;

    let server_name =
        ServerName::try_from(HIBP_HOST.to_string()).map_err(|_| AppError::BreachCheckFailed {
            message: "Invalid TLS server name".to_string(),
        })?;

    let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| AppError::BreachCheckFailed {
            message: "TLS handshake timed out".to_string(),
        })?
        .map_err(|_| AppError::BreachCheckFailed {
            message: "TLS handshake failed".to_string(),
        })?;

    let io = TokioIo::new(tls_stream);
    let (mut sender, conn) =
        http1::handshake(io)
            .await
            .map_err(|_| AppError::BreachCheckFailed {
                message: "HTTP handshake failed".to_string(),
            })?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/range/{prefix}"))
        .header(header::HOST, HIBP_HOST)
        .header(header::USER_AGENT, HIBP_USER_AGENT)
        .header(header::ACCEPT, "text/plain")
        .header(header::CONNECTION, "close")
        .header("Add-Padding", "true")
        .body(Empty::<Bytes>::new())
        .map_err(|_| AppError::BreachCheckFailed {
            message: "Failed to build HTTP request".to_string(),
        })?;

    let resp = tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| AppError::BreachCheckFailed {
            message: "Request timed out".to_string(),
        })?
        .map_err(|_| AppError::BreachCheckFailed {
            message: "Failed to receive response".to_string(),
        })?;

    let status = resp.status();
    if status != StatusCode::OK {
        return Err(AppError::BreachCheckFailed {
            message: format!("Service returned HTTP {}", status.as_u16()),
        });
    }

    let collected = tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(resp.into_body(), MAX_HIBP_RESPONSE_BYTES).collect(),
    )
    .await
    .map_err(|_| AppError::BreachCheckFailed {
        message: "Reading response timed out".to_string(),
    })?
    .map_err(|_| AppError::BreachCheckFailed {
        message: "Failed to read response body".to_string(),
    })?;

    String::from_utf8(collected.to_bytes().to_vec()).map_err(|_| AppError::BreachCheckFailed {
        message: "Invalid UTF-8 in response body".to_string(),
    })
}

/// Checks active login passwords against Have I Been Pwned using *k-anonymity*.
///
/// Immediately returns [`AppError::BreachCheckDisabled`] when `enabled` is `false`,
/// guaranteeing zero network activity unless the user explicitly opts in.
pub async fn check_passwords_hibp(
    enabled: bool,
    items: &[VaultItemDetail],
) -> AppResult<BreachCheckReport> {
    if !enabled {
        return Err(AppError::BreachCheckDisabled);
    }

    struct LoginCandidate<'a> {
        item: &'a VaultItemDetail,
        prefix: String,
        suffix: Zeroizing<String>,
    }

    let mut candidates: Vec<LoginCandidate<'_>> = Vec::new();
    let mut unique_prefixes: BTreeMap<String, ()> = BTreeMap::new();

    for item in items {
        if item.deleted_at.is_some() || item.payload.kind != ItemKind::Login {
            continue;
        }
        let Some(password) = item.payload.password.as_deref() else {
            continue;
        };
        if password.is_empty() {
            continue;
        }

        let digest = Zeroizing::new(sha1_hex_upper(password));
        let (prefix, suffix) = split_k_anonymity(&digest);
        let prefix_owned = prefix.to_string();
        let suffix_owned = Zeroizing::new(suffix.to_string());
        unique_prefixes.insert(prefix_owned.clone(), ());
        candidates.push(LoginCandidate {
            item,
            prefix: prefix_owned,
            suffix: suffix_owned,
        });
    }

    let checked_logins = candidates.len();
    let checked_at = Utc::now().timestamp();

    if unique_prefixes.is_empty() {
        return Ok(BreachCheckReport {
            checked_logins: 0,
            breached: Vec::new(),
            checked_at,
        });
    }

    let tls_config =
        sync_tls::build_webpki_client_config().map_err(|_| AppError::BreachCheckFailed {
            message: "Failed to initialize TLS configuration".to_string(),
        })?;
    let connector = TlsConnector::from(tls_config);

    let mut prefix_responses: HashMap<String, String> =
        HashMap::with_capacity(unique_prefixes.len());
    for prefix in unique_prefixes.into_keys() {
        let body = fetch_hibp_range(&connector, &prefix).await?;
        prefix_responses.insert(prefix, body);
    }

    let mut breached: Vec<BreachedItemRef> = Vec::new();
    for candidate in candidates {
        if let Some(body) = prefix_responses.get(&candidate.prefix) {
            if let Some(breach_count) = parse_hibp_range_response(body, &candidate.suffix) {
                breached.push(BreachedItemRef {
                    id: candidate.item.id.clone(),
                    title: candidate.item.payload.title.clone(),
                    username: candidate.item.payload.username.clone(),
                    breach_count,
                });
            }
        }
    }

    breached.sort_by(|a, b| {
        b.breach_count
            .cmp(&a.breach_count)
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.id.cmp(&b.id))
    });

    Ok(BreachCheckReport {
        checked_logins,
        breached,
        checked_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::VaultItemPayload;

    fn sample_login(
        id: &str,
        title: &str,
        password: Option<&str>,
        deleted_at: Option<i64>,
    ) -> VaultItemDetail {
        VaultItemDetail {
            id: id.to_string(),
            payload: VaultItemPayload {
                kind: ItemKind::Login,
                title: title.to_string(),
                username: Some("alice@example.com".to_string()),
                password: password.map(str::to_string),
                ..Default::default()
            },
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            deleted_at,
        }
    }

    #[test]
    fn sha1_and_k_anonymity_split_match_known_vector() {
        let hash = sha1_hex_upper("password");
        assert_eq!(hash, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let (prefix, suffix) = split_k_anonymity(&hash);
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
    }

    #[test]
    fn parse_hibp_range_response_handles_hits_misses_padding_and_malformed_lines() {
        let body = "\
MALFORMED_LINE_NO_COLON\r\n\
003D68EB55068C33ACE09247EE4C639306B:3\r\n\
1E4C9B93F3F0682250B6CF8331B7EE68FD8:10498212\r\n\
ABCDEF0123456789ABCDEF0123456789ABC:0\r\n\
DEADBEEF000000000000000000000000000:not_a_number\r\n\
\r\n";

        assert_eq!(
            parse_hibp_range_response(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"),
            Some(10_498_212)
        );
        // Case-insensitive match
        assert_eq!(
            parse_hibp_range_response(body, "1e4c9b93f3f0682250b6cf8331b7ee68fd8"),
            Some(10_498_212)
        );
        // `:0` padding entry must be ignored
        assert_eq!(
            parse_hibp_range_response(body, "ABCDEF0123456789ABCDEF0123456789ABC"),
            None
        );
        // Malformed count must be ignored
        assert_eq!(
            parse_hibp_range_response(body, "DEADBEEF000000000000000000000000000"),
            None
        );
        // Absent suffix returns None
        assert_eq!(
            parse_hibp_range_response(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"),
            None
        );
        // Empty suffix returns None
        assert_eq!(parse_hibp_range_response(body, ""), None);
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build tokio runtime")
            .block_on(future)
    }

    #[test]
    fn check_passwords_hibp_returns_disabled_without_network() {
        let items = vec![sample_login("1", "Example", Some("password"), None)];
        let err =
            block_on(check_passwords_hibp(false, &items)).expect_err("must reject when disabled");
        assert!(matches!(err, AppError::BreachCheckDisabled));
    }

    #[test]
    fn check_passwords_hibp_skips_network_when_no_active_login_passwords() {
        let items = vec![
            sample_login("1", "Trashed", Some("password"), Some(1_700_000_010)),
            sample_login("2", "Empty", Some(""), None),
            sample_login("3", "Missing", None, None),
        ];
        let report = block_on(check_passwords_hibp(true, &items))
            .expect("empty eligible set should succeed offline");
        assert_eq!(report.checked_logins, 0);
        assert!(report.breached.is_empty());
    }
}
