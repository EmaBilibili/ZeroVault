//! Signed GitHub Releases auto-updater (`Ed25519` + `SHA-256`) for desktop and Android.
//!
//! Security invariants:
//! - Strictly opt-in: no background network calls occur unless the user configures a
//!   `owner/repo` slug and enables auto-check or clicks "Check now".
//! - Uses `rustls` with `webpki-roots` (TLS 1.2/1.3, real certificate verification).
//! - Allowlists only `https://` requests and redirects to official GitHub release hosts
//!   (`github.com`, `objects.githubusercontent.com`, `github-releases.githubusercontent.com`,
//!   `release-assets.githubusercontent.com`), capping redirects at `UPDATE_MAX_REDIRECTS`.
//! - Enforces hard body caps (`UPDATE_MANIFEST_MAX_BYTES`, `UPDATE_ASSET_MAX_BYTES`).
//! - Never offers downgrades (strict `major.minor.patch` semver comparison).
//! - Verifies the Ed25519 signature (`verify_strict`) over the canonical message
//!   `"zerovault-update-v1\n{version}\n{platform}\n{sha256_lowercase}\n{url}"`
//!   both when checking and before installing.
//! - Verifies the exact SHA-256 digest (constant-time) before writing any installer or binary.

use std::fmt::Write as _;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::fs::{self, OpenOptions};
#[cfg(target_os = "android")]
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::path::PathBuf;
use std::time::Duration;

use ed25519_dalek::{Signature, VerifyingKey};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::{header, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tauri::AppHandle;
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "android"))]
use tauri::Manager;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
#[cfg(any(target_os = "linux", target_os = "windows", target_os = "android"))]
use uuid::Uuid;

use crate::config::{
    UPDATE_ASSET_MAX_BYTES, UPDATE_MANIFEST_MAX_BYTES, UPDATE_MAX_REDIRECTS,
    UPDATE_SIGNING_PUBKEY_HEX,
};
use crate::error::{AppError, AppResult};
use crate::models::{UpdateCheckResult, UpdateInstallResult, UpdateManifest, UpdatePlatformAsset};
use crate::services::sync_tls;

pub const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "github-releases.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MANIFEST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const ASSET_REQUEST_TIMEOUT: Duration = Duration::from_secs(180);
const SHA256_HEX_LEN: usize = 64;
const ED25519_PUBKEY_LEN: usize = 32;
const ED25519_SIG_LEN: usize = 64;

/// Returns the platform identifier key used inside `latest.json` manifests.
pub fn current_platform_key() -> &'static str {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        "android-arm64"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "linux-x86_64"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "windows-x86_64"
    }
    #[cfg(not(any(
        all(target_os = "android", target_arch = "aarch64"),
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "x86_64"),
    )))]
    {
        "unsupported"
    }
}

/// Validates a GitHub `owner/repo` slug strictly matching `[A-Za-z0-9._-]+/[A-Za-z0-9._-]+`,
/// rejecting `.`, `..`, embedded `..`, extra slashes, schemes, whitespace, or control chars.
pub fn validate_repo_slug(raw: &str) -> AppResult<String> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err(AppError::InvalidInput {
            message: "Update repository must match owner/repo format".to_string(),
        });
    };
    if repo.contains('/') {
        return Err(AppError::InvalidInput {
            message: "Update repository must contain exactly one '/'".to_string(),
        });
    }
    for segment in [owner, repo] {
        if segment.is_empty()
            || segment.len() > 100
            || segment == "."
            || segment == ".."
            || segment.contains("..")
            || !segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(AppError::InvalidInput {
                message: "Update repository contains invalid characters".to_string(),
            });
        }
    }
    Ok(format!("{owner}/{repo}"))
}

/// Returns the HTTPS manifest URL for the latest GitHub release of `repo`.
pub fn manifest_url_for_repo(repo: &str) -> AppResult<String> {
    let slug = validate_repo_slug(repo)?;
    Ok(format!(
        "https://github.com/{slug}/releases/latest/download/latest.json"
    ))
}

/// Validates that `raw` is an `https://` URL pointing strictly to one of
/// [`ALLOWED_UPDATE_HOSTS`] on default port 443, without userinfo or path traversal (`..`).
pub fn validate_update_url(raw: &str) -> AppResult<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(AppError::InvalidUrl);
    }

    let parsed = Url::parse(trimmed).map_err(|_| AppError::InvalidUrl)?;
    if parsed.scheme() != "https" {
        return Err(AppError::InvalidUrl);
    }

    let after_scheme = trimmed
        .get("https://".len()..)
        .ok_or(AppError::InvalidUrl)?;
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.contains('@') || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::InvalidUrl);
    }

    if let Some(port) = parsed.port() {
        if port != 443 {
            return Err(AppError::InvalidUrl);
        }
    }

    let host = parsed
        .host_str()
        .ok_or(AppError::InvalidUrl)?
        .to_ascii_lowercase();
    if !ALLOWED_UPDATE_HOSTS.contains(&host.as_str()) {
        return Err(AppError::InvalidUrl);
    }

    let path_lower = parsed.path().to_ascii_lowercase();
    if path_lower.contains("%2e%2e")
        || path_lower.contains('\\')
        || path_lower.split('/').any(|seg| seg == "..")
    {
        return Err(AppError::InvalidUrl);
    }

    // Also guard against raw un-normalized `..` segments before Url::parse resolved them.
    let raw_after_authority = &after_scheme[authority_end..];
    let raw_path = raw_after_authority
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if raw_path.contains("%2e%2e")
        || raw_path.contains('\\')
        || raw_path.split('/').any(|seg| seg == "..")
    {
        return Err(AppError::InvalidUrl);
    }

    Ok(parsed)
}

/// Strictly parses `major.minor.patch` (allowing an optional single leading `v` or `V`).
pub fn parse_semver(raw: &str) -> AppResult<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let without_prefix = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);

    let mut parts = without_prefix.split('.');
    let Some(major_s) = parts.next() else {
        return Err(AppError::InvalidInput {
            message: "Invalid semantic version".to_string(),
        });
    };
    let Some(minor_s) = parts.next() else {
        return Err(AppError::InvalidInput {
            message: "Invalid semantic version".to_string(),
        });
    };
    let Some(patch_s) = parts.next() else {
        return Err(AppError::InvalidInput {
            message: "Invalid semantic version".to_string(),
        });
    };
    if parts.next().is_some() {
        return Err(AppError::InvalidInput {
            message: "Invalid semantic version".to_string(),
        });
    }

    let parse_part = |s: &str| -> AppResult<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AppError::InvalidInput {
                message: "Invalid semantic version component".to_string(),
            });
        }
        s.parse::<u64>().map_err(|_| AppError::InvalidInput {
            message: "Semantic version component out of range".to_string(),
        })
    };

    Ok((
        parse_part(major_s)?,
        parse_part(minor_s)?,
        parse_part(patch_s)?,
    ))
}

/// Returns `true` only when `candidate` is strictly newer than `current` (`major.minor.patch`).
/// Never allows downgrades or equal-version reinstalls.
pub fn is_newer_version(current: &str, candidate: &str) -> AppResult<bool> {
    Ok(parse_semver(candidate)? > parse_semver(current)?)
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Verifies `bytes` against `expected_hex` SHA-256 digest in constant time.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> bool {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != SHA256_HEX_LEN || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let actual = sha256_hex_lower(bytes);
    bool::from(actual.as_bytes().ct_eq(expected.as_bytes()))
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Builds the canonical message signed with Ed25519 for a release asset.
pub fn canonical_signature_message(
    version: &str,
    platform: &str,
    sha256_hex: &str,
    url: &str,
) -> String {
    let sha_lower = sha256_hex.trim().to_ascii_lowercase();
    format!("zerovault-update-v1\n{version}\n{platform}\n{sha_lower}\n{url}")
}

/// Verifies an asset's Ed25519 signature against `pubkey_hex` (32-byte raw key, hex).
/// Returns `Ok(false)` for malformed or mismatched signatures.
pub fn verify_asset_signature_with_pubkey(
    pubkey_hex: &str,
    version: &str,
    platform: &str,
    asset: &UpdatePlatformAsset,
) -> AppResult<bool> {
    let pub_bytes = decode_hex(pubkey_hex).ok_or(AppError::CryptoFailure)?;
    let pub_arr: [u8; ED25519_PUBKEY_LEN] =
        pub_bytes.try_into().map_err(|_| AppError::CryptoFailure)?;
    let verifying_key = VerifyingKey::from_bytes(&pub_arr).map_err(|_| AppError::CryptoFailure)?;

    let sha_norm = asset.sha256.trim().to_ascii_lowercase();
    if sha_norm.len() != SHA256_HEX_LEN || !sha_norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }

    let Some(sig_bytes) = decode_hex(&asset.signature) else {
        return Ok(false);
    };
    let Ok(sig_arr): Result<[u8; ED25519_SIG_LEN], _> = sig_bytes.try_into() else {
        return Ok(false);
    };
    let signature = Signature::from_bytes(&sig_arr);

    let msg = canonical_signature_message(version.trim(), platform, &sha_norm, asset.url.trim());
    Ok(verifying_key
        .verify_strict(msg.as_bytes(), &signature)
        .is_ok())
}

/// Verifies an asset's Ed25519 signature using the embedded [`UPDATE_SIGNING_PUBKEY_HEX`].
pub fn verify_asset_signature(
    version: &str,
    platform: &str,
    asset: &UpdatePlatformAsset,
) -> AppResult<bool> {
    verify_asset_signature_with_pubkey(UPDATE_SIGNING_PUBKEY_HEX, version, platform, asset)
}

async fn fetch_https_bytes(
    connector: &TlsConnector,
    initial_url: &str,
    max_bytes: usize,
    request_timeout: Duration,
) -> AppResult<Vec<u8>> {
    let mut current_url = validate_update_url(initial_url)?;
    let user_agent = format!("ZeroVault/{}", env!("CARGO_PKG_VERSION"));

    for hop in 0..=UPDATE_MAX_REDIRECTS {
        let host = current_url
            .host_str()
            .ok_or(AppError::InvalidUrl)?
            .to_string();
        let port = current_url.port_or_known_default().unwrap_or(443);
        let addr = format!("{host}:{port}");

        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| AppError::SyncError {
                message: "Update server connection timed out".to_string(),
            })?
            .map_err(|_| AppError::SyncError {
                message: "Could not connect to GitHub Releases".to_string(),
            })?;

        let server_name = ServerName::try_from(host.clone()).map_err(|_| AppError::InvalidUrl)?;

        let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| AppError::SyncError {
                message: "Update TLS handshake timed out".to_string(),
            })?
            .map_err(|_| AppError::SyncError {
                message: "Update TLS handshake failed".to_string(),
            })?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = http1::handshake(io)
            .await
            .map_err(|_| AppError::SyncError {
                message: "Update HTTP handshake failed".to_string(),
            })?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        let target = match current_url.query() {
            Some(q) => format!("{}?{q}", current_url.path()),
            None => current_url.path().to_string(),
        };

        let req = Request::builder()
            .method(Method::GET)
            .uri(target)
            .header(header::HOST, &host)
            .header(header::USER_AGENT, &user_agent)
            .header(header::ACCEPT, "*/*")
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|_| AppError::InvalidUrl)?;

        let resp = tokio::time::timeout(request_timeout, sender.send_request(req))
            .await
            .map_err(|_| AppError::SyncError {
                message: "Update request timed out".to_string(),
            })?
            .map_err(|_| AppError::SyncError {
                message: "Failed to receive update response".to_string(),
            })?;

        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            if hop == UPDATE_MAX_REDIRECTS {
                return Err(AppError::SyncError {
                    message: "Too many redirects while fetching update".to_string(),
                });
            }
            let loc_str = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| AppError::SyncError {
                    message: "Redirect response missing Location header".to_string(),
                })?;
            let joined = if loc_str.starts_with("http://") || loc_str.starts_with("https://") {
                loc_str.to_string()
            } else {
                current_url
                    .join(loc_str)
                    .map_err(|_| AppError::InvalidUrl)?
                    .to_string()
            };
            current_url = validate_update_url(&joined)?;
            continue;
        }

        if status == StatusCode::NOT_FOUND {
            return Err(AppError::SyncError {
                message: "No signed release manifest (latest.json) found in repository".to_string(),
            });
        }
        if status != StatusCode::OK {
            return Err(AppError::SyncError {
                message: format!("Update server returned HTTP {}", status.as_u16()),
            });
        }

        let collected = tokio::time::timeout(
            request_timeout,
            Limited::new(resp.into_body(), max_bytes).collect(),
        )
        .await
        .map_err(|_| AppError::SyncError {
            message: "Reading update response timed out".to_string(),
        })?
        .map_err(|_| AppError::SyncError {
            message: "Update download exceeded allowed size limit or failed".to_string(),
        })?;

        return Ok(collected.to_bytes().to_vec());
    }

    Err(AppError::SyncError {
        message: "Too many redirects while fetching update".to_string(),
    })
}

async fn fetch_manifest(
    connector: &TlsConnector,
    repo: &str,
) -> AppResult<(String, UpdateManifest)> {
    let slug = validate_repo_slug(repo)?;
    let url = manifest_url_for_repo(&slug)?;
    let bytes = fetch_https_bytes(
        connector,
        &url,
        UPDATE_MANIFEST_MAX_BYTES,
        MANIFEST_REQUEST_TIMEOUT,
    )
    .await?;
    let manifest: UpdateManifest =
        serde_json::from_slice(&bytes).map_err(|_| AppError::SerializationError)?;
    let _ = parse_semver(&manifest.version)?;
    Ok((slug, manifest))
}

/// Checks GitHub Releases for a newer signed version for the current platform.
pub async fn check_for_updates(repo: &str) -> AppResult<UpdateCheckResult> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let platform = current_platform_key().to_string();

    let tls_config = sync_tls::build_webpki_client_config().map_err(|_| AppError::SyncError {
        message: "Failed to initialize TLS configuration".to_string(),
    })?;
    let connector = TlsConnector::from(tls_config);

    let (slug, manifest) = fetch_manifest(&connector, repo).await?;
    let newer = is_newer_version(&current_version, &manifest.version)?;
    let asset = manifest.platforms.get(&platform);

    let (asset_url, asset_sha256, signature_valid) = if let Some(entry) = asset {
        let url_ok = validate_update_url(&entry.url).is_ok();
        let sig_ok = url_ok && verify_asset_signature(&manifest.version, &platform, entry)?;
        (
            Some(entry.url.clone()),
            Some(entry.sha256.trim().to_ascii_lowercase()),
            sig_ok,
        )
    } else {
        (None, None, false)
    };

    Ok(UpdateCheckResult {
        current_version,
        latest_version: Some(manifest.version.trim().to_string()),
        update_available: newer && asset.is_some() && signature_valid,
        platform,
        repo: slug,
        notes: manifest.notes,
        pub_date: manifest.pub_date,
        asset_url,
        asset_sha256,
        signature_valid,
    })
}

/// Downloads the signed release asset for the current platform, verifies BOTH its
/// Ed25519 signature and exact SHA-256 digest before touching disk, and installs it.
pub async fn download_and_install_update(
    app: &AppHandle,
    repo: &str,
) -> AppResult<UpdateInstallResult> {
    let current_version = env!("CARGO_PKG_VERSION");
    let platform = current_platform_key();
    if platform == "unsupported" {
        return Err(AppError::InvalidInput {
            message: "Automatic updates are not supported on this platform".to_string(),
        });
    }

    let tls_config = sync_tls::build_webpki_client_config().map_err(|_| AppError::SyncError {
        message: "Failed to initialize TLS configuration".to_string(),
    })?;
    let connector = TlsConnector::from(tls_config);

    let (_slug, manifest) = fetch_manifest(&connector, repo).await?;
    if !is_newer_version(current_version, &manifest.version)? {
        return Err(AppError::InvalidInput {
            message: format!("ZeroVault v{current_version} is already up to date"),
        });
    }

    let asset = manifest
        .platforms
        .get(platform)
        .ok_or_else(|| AppError::InvalidInput {
            message: format!("No update asset published for platform {platform}"),
        })?;

    // Strictly validate URL and Ed25519 signature BEFORE downloading.
    let _validated_url = validate_update_url(&asset.url)?;
    if !verify_asset_signature(&manifest.version, platform, asset)? {
        return Err(AppError::CryptoFailure);
    }

    let bytes = fetch_https_bytes(
        &connector,
        &asset.url,
        UPDATE_ASSET_MAX_BYTES,
        ASSET_REQUEST_TIMEOUT,
    )
    .await?;

    // Strictly verify exact SHA-256 digest BEFORE writing any file to disk.
    if !verify_sha256(&bytes, &asset.sha256) {
        return Err(AppError::CryptoFailure);
    }

    let clean_version = manifest
        .version
        .trim()
        .strip_prefix('v')
        .or_else(|| manifest.version.trim().strip_prefix('V'))
        .unwrap_or(manifest.version.trim())
        .to_string();

    install_verified_bytes(app, platform, &clean_version, &bytes)
}

#[cfg(target_os = "linux")]
fn write_executable_file(path: &std::path::Path, bytes: &[u8]) -> AppResult<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| AppError::IoError)?;
    file.write_all(bytes).map_err(|_| AppError::IoError)?;
    let mut perms = file
        .metadata()
        .map_err(|_| AppError::IoError)?
        .permissions();
    perms.set_mode(0o755);
    file.set_permissions(perms).map_err(|_| AppError::IoError)?;
    file.sync_all().map_err(|_| AppError::IoError)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn save_fallback_download(app: &AppHandle, filename: &str, bytes: &[u8]) -> AppResult<PathBuf> {
    let target_dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().app_cache_dir())
        .map_err(|_| AppError::IoError)?;
    fs::create_dir_all(&target_dir).map_err(|_| AppError::IoError)?;
    let dest = target_dir.join(filename);
    if dest.exists() {
        let _ = fs::remove_file(&dest);
    }
    write_executable_file(&dest, bytes)?;
    Ok(dest)
}

#[cfg(target_os = "linux")]
fn install_verified_bytes(
    app: &AppHandle,
    platform: &str,
    version: &str,
    bytes: &[u8],
) -> AppResult<UpdateInstallResult> {
    let exe_path = std::env::current_exe().map_err(|_| AppError::IoError)?;
    let parent = exe_path.parent().ok_or(AppError::IoError)?;
    let tmp_path = parent.join(format!(".zerovault-update-{}.tmp", Uuid::new_v4()));

    let atomic_replace = (|| -> AppResult<()> {
        write_executable_file(&tmp_path, bytes)?;
        fs::rename(&tmp_path, &exe_path).map_err(|_| AppError::IoError)?;
        Ok(())
    })();

    if atomic_replace.is_ok() {
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            handle.restart();
        });
        return Ok(UpdateInstallResult {
            installed: true,
            platform: platform.to_string(),
            version: version.to_string(),
            message: format!(
                "Actualización v{version} verificada e instalada. Reiniciando ZeroVault…"
            ),
        });
    }

    let _ = fs::remove_file(&tmp_path);
    let fallback_name = format!("ZeroVault-{version}");
    let saved = save_fallback_download(app, &fallback_name, bytes)?;
    Ok(UpdateInstallResult {
        installed: false,
        platform: platform.to_string(),
        version: version.to_string(),
        message: format!(
            "No hay permisos de escritura sobre {}. El binario verificado se guardó en {} para instalarlo manualmente o mediante tu paquete AUR.",
            exe_path.display(),
            saved.display()
        ),
    })
}

#[cfg(target_os = "windows")]
fn install_verified_bytes(
    app: &AppHandle,
    platform: &str,
    version: &str,
    bytes: &[u8],
) -> AppResult<UpdateInstallResult> {
    let exe_path = std::env::current_exe().map_err(|_| AppError::IoError)?;
    let parent = exe_path.parent().ok_or(AppError::IoError)?;
    let new_path = parent.join(format!(".zerovault-update-{}.new", Uuid::new_v4()));
    let old_path = parent.join(format!(".zerovault-old-{}.bak", Uuid::new_v4()));

    let write_res = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&new_path)
            .map_err(|_| AppError::IoError)?;
        file.write_all(bytes).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        drop(file);
        fs::rename(&exe_path, &old_path).map_err(|_| AppError::IoError)?;
        if fs::rename(&new_path, &exe_path).is_err() {
            let _ = fs::rename(&old_path, &exe_path);
            return Err(AppError::IoError);
        }
        Ok(())
    })();

    if write_res.is_ok() {
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            handle.restart();
        });
        return Ok(UpdateInstallResult {
            installed: true,
            platform: platform.to_string(),
            version: version.to_string(),
            message: format!(
                "Actualización v{version} verificada e instalada. Reiniciando ZeroVault…"
            ),
        });
    }

    let _ = fs::remove_file(&new_path);
    let target_dir = app
        .path()
        .download_dir()
        .or_else(|_| app.path().app_cache_dir())
        .map_err(|_| AppError::IoError)?;
    fs::create_dir_all(&target_dir).map_err(|_| AppError::IoError)?;
    let dest = target_dir.join(format!("ZeroVault-{version}.exe"));
    fs::write(&dest, bytes).map_err(|_| AppError::IoError)?;
    Ok(UpdateInstallResult {
        installed: false,
        platform: platform.to_string(),
        version: version.to_string(),
        message: format!(
            "No se pudo reemplazar el ejecutable actual. El instalador verificado se guardó en {}.",
            dest.display()
        ),
    })
}

#[cfg(target_os = "android")]
pub struct AndroidApkInstaller<R: tauri::Runtime>(tauri::plugin::PluginHandle<R>);

#[cfg(target_os = "android")]
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct AndroidInstallResponse {
    permission_required: bool,
}

#[cfg(target_os = "android")]
pub fn init_android_apk_plugin<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("apk-installer")
        .setup(|app, api| {
            let handle = api.register_android_plugin("com.zerovault.app", "ApkInstallerPlugin")?;
            app.manage(AndroidApkInstaller(handle));
            Ok(())
        })
        .build()
}

#[cfg(target_os = "android")]
fn install_verified_bytes(
    app: &AppHandle,
    platform: &str,
    version: &str,
    bytes: &[u8],
) -> AppResult<UpdateInstallResult> {
    let cache_dir = app.path().app_cache_dir().map_err(|_| AppError::IoError)?;
    let updates_dir = cache_dir.join("updates");
    fs::create_dir_all(&updates_dir).map_err(|_| AppError::IoError)?;

    // Remove older cached APK files before writing the newly verified APK.
    if let Ok(entries) = fs::read_dir(&updates_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|ext| ext == "apk") {
                let _ = fs::remove_file(p);
            }
        }
    }

    let apk_path = updates_dir.join(format!("ZeroVault-{version}.apk"));
    let tmp_path = updates_dir.join(format!(".ZeroVault-{version}-{}.tmp", Uuid::new_v4()));
    let write_res = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|_| AppError::IoError)?;
        file.write_all(bytes).map_err(|_| AppError::IoError)?;
        file.sync_all().map_err(|_| AppError::IoError)?;
        drop(file);
        fs::rename(&tmp_path, &apk_path).map_err(|_| AppError::IoError)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let installer = app.state::<AndroidApkInstaller<tauri::Wry>>();
    let resp: AndroidInstallResponse = installer
        .0
        .run_mobile_plugin(
            "installApk",
            serde_json::json!({ "path": apk_path.to_string_lossy() }),
        )
        .map_err(|err| AppError::SyncError {
            message: format!("Could not launch Android package installer: {err}"),
        })?;

    if resp.permission_required {
        return Ok(UpdateInstallResult {
            installed: false,
            platform: platform.to_string(),
            version: version.to_string(),
            message: "Habilitá «Instalar apps desconocidas» para ZeroVault y volvé a tocar «Descargar e instalar».".to_string(),
        });
    }

    Ok(UpdateInstallResult {
        installed: true,
        platform: platform.to_string(),
        version: version.to_string(),
        message: format!(
            "Instalador de Android abierto para ZeroVault v{version}. Confirmá la actualización en pantalla."
        ),
    })
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "android")))]
fn install_verified_bytes(
    _app: &AppHandle,
    _platform: &str,
    _version: &str,
    _bytes: &[u8],
) -> AppResult<UpdateInstallResult> {
    Err(AppError::InvalidInput {
        message: "Automatic updates are not supported on this platform".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn bytes_to_hex_lower(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    #[test]
    fn semver_comparison_handles_upgrades_downgrades_and_multidigit() {
        assert!(is_newer_version("0.5.0", "0.5.1").expect("compare patch"));
        assert!(!is_newer_version("0.5.0", "0.4.9").expect("no downgrade"));
        assert!(!is_newer_version("0.5.0", "0.5.0").expect("no equal reinstall"));
        assert!(is_newer_version("0.6.0", "0.10.0").expect("multidigit minor"));
        assert!(is_newer_version("v0.5.0", "v1.0.0").expect("leading v prefix"));
        assert!(!is_newer_version("1.2.3", "0.99.99").expect("major downgrade blocked"));

        assert!(parse_semver("0.5").is_err());
        assert!(parse_semver("0.5.0.1").is_err());
        assert!(parse_semver("0.5.0-beta.1").is_err());
        assert!(parse_semver("").is_err());
        assert!(parse_semver("a.b.c").is_err());
    }

    #[test]
    fn repo_slug_validation_and_https_host_allowlist_are_strict() {
        assert_eq!(
            validate_repo_slug("  octocat/ZeroVault  ").expect("valid repo"),
            "octocat/ZeroVault"
        );
        assert_eq!(
            validate_repo_slug("my_org.1/zero-vault_2.0").expect("valid punctuation"),
            "my_org.1/zero-vault_2.0"
        );
        assert!(validate_repo_slug("").is_err());
        assert!(validate_repo_slug("onlyowner").is_err());
        assert!(validate_repo_slug("a/b/c").is_err());
        assert!(validate_repo_slug("../repo").is_err());
        assert!(validate_repo_slug("owner/..").is_err());
        assert!(validate_repo_slug("owner/re..po").is_err());
        assert!(validate_repo_slug("owner/repo name").is_err());
        assert!(validate_repo_slug("https://github.com/owner/repo").is_err());

        assert_eq!(
            manifest_url_for_repo("octocat/ZeroVault").expect("manifest url"),
            "https://github.com/octocat/ZeroVault/releases/latest/download/latest.json"
        );

        // Allowed hosts
        for allowed in [
            "https://github.com/octocat/ZeroVault/releases/latest/download/latest.json",
            "https://objects.githubusercontent.com/github-production-release-asset/12345",
            "https://github-releases.githubusercontent.com/12345/app.apk",
            "https://release-assets.githubusercontent.com/github-production-release-asset/99",
            "https://GITHUB.COM/octocat/ZeroVault/releases/download/v0.5.1/ZeroVault.apk",
        ] {
            assert!(
                validate_update_url(allowed).is_ok(),
                "should allow {allowed}"
            );
        }

        // Rejected schemes, hosts, ports, userinfo, traversal
        for rejected in [
            "http://github.com/octocat/ZeroVault/releases/latest/download/latest.json",
            "https://evil.example.com/latest.json",
            "https://github.com.evil.example/latest.json",
            "https://sub.github.com/latest.json",
            "https://github.com:8443/octocat/ZeroVault/releases/latest/download/latest.json",
            "https://user:pass@github.com/octocat/ZeroVault/releases/latest/download/latest.json",
            "https://github.com/octocat/ZeroVault/../../etc/passwd",
            "https://github.com/octocat/ZeroVault/%2e%2e/secret",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_update_url(rejected).is_err(),
                "should reject {rejected}"
            );
        }
    }

    #[test]
    fn ed25519_signature_verification_accepts_valid_and_rejects_tampering() {
        let seed = [0x42u8; 32];
        let signing_key = SigningKey::from_bytes(&seed);
        let pubkey_hex = bytes_to_hex_lower(&signing_key.verifying_key().to_bytes());

        let version = "0.5.1";
        let platform = "linux-x86_64";
        let url = "https://github.com/octocat/ZeroVault/releases/download/v0.5.1/ZeroVault-linux";
        let payload = b"verified-zerovault-binary-bytes";
        let sha = sha256_hex_lower(payload);

        let canonical = canonical_signature_message(version, platform, &sha, url);
        let sig = signing_key.sign(canonical.as_bytes());
        let sig_hex = bytes_to_hex_lower(&sig.to_bytes());

        let asset = UpdatePlatformAsset {
            url: url.to_string(),
            sha256: sha.to_ascii_uppercase(),
            signature: sig_hex.clone(),
        };

        assert!(
            verify_asset_signature_with_pubkey(&pubkey_hex, version, platform, &asset)
                .expect("verify valid signature")
        );

        // Tampered version must fail.
        assert!(
            !verify_asset_signature_with_pubkey(&pubkey_hex, "0.5.2", platform, &asset)
                .expect("tampered version")
        );

        // Tampered platform must fail.
        assert!(
            !verify_asset_signature_with_pubkey(&pubkey_hex, version, "android-arm64", &asset)
                .expect("tampered platform")
        );

        // Tampered URL must fail.
        let mut bad_url = asset.clone();
        bad_url.url = "https://github.com/octocat/ZeroVault/releases/download/v0.5.1/evil".into();
        assert!(
            !verify_asset_signature_with_pubkey(&pubkey_hex, version, platform, &bad_url)
                .expect("tampered url")
        );

        // Tampered SHA-256 must fail.
        let mut bad_sha = asset.clone();
        bad_sha.sha256 = sha256_hex_lower(b"evil-bytes");
        assert!(
            !verify_asset_signature_with_pubkey(&pubkey_hex, version, platform, &bad_sha)
                .expect("tampered sha")
        );

        // Corrupted signature byte must fail.
        let mut bad_sig_bytes = sig.to_bytes();
        bad_sig_bytes[0] ^= 0xff;
        let mut bad_sig = asset;
        bad_sig.signature = bytes_to_hex_lower(&bad_sig_bytes);
        assert!(
            !verify_asset_signature_with_pubkey(&pubkey_hex, version, platform, &bad_sig)
                .expect("corrupted sig")
        );
    }

    #[test]
    fn sha256_verification_matches_exact_bytes_and_rejects_corruption() {
        let data = b"zerovault-update-artifact";
        let digest = sha256_hex_lower(data);
        assert_eq!(digest.len(), 64);
        assert!(verify_sha256(data, &digest));
        assert!(verify_sha256(data, &digest.to_ascii_uppercase()));
        assert!(!verify_sha256(b"zerovault-update-artifacT", &digest));
        assert!(!verify_sha256(data, "deadbeef"));
    }
}
