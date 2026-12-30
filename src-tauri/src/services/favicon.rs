//! Opt-in, SSRF-safe, sanitized favicon fetcher with local PNG 64×64 cache (`v0.7.3`).
//!
//! Security & privacy invariants:
//! - Strictly disabled unless `AppSettings.fetch_site_icons == true` (checked by command layer).
//! - Only sends the normalized public hostname (never URL paths, query strings, credentials,
//!   or private/local hosts like `localhost`, `192.168.*`, `10.*`, `*.local`, `*.internal`).
//! - Resolves DNS up front, rejects every non-public IP (loopback, RFC1918, CGNAT, link-local,
//!   multicast, IPv6 ULA / IPv4-mapped private), and connects directly to the validated IP to
//!   prevent DNS-rebinding SSRF.
//! - Uses `rustls` + `webpki-roots` over HTTPS with zero cookies, max 2 redirects (re-validated),
//!   5s timeouts, and 128 KiB body cap.
//! - Re-encodes every downloaded raster image (PNG/ICO/JPEG/WebP) into a clean <=64×64 PNG
//!   (rejecting SVG/HTML/XML and oversized dimensions > 2048×2048).
//! - Caches sanitized PNGs under hashed filenames (`<blake3(domain)>.png`) with `0o600` mode.

use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::{header, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use image::imageops::FilterType;
use image::{ImageFormat, ImageReader};
use rustls::pki_types::ServerName;
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::error::{AppError, AppResult};
use crate::services::sync_tls;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_FAVICON_BYTES: usize = 128 * 1024; // 128 KiB
const MAX_SOURCE_DIMENSION: u32 = 2048;
const TARGET_ICON_SIZE: u32 = 64;
const MAX_REDIRECTS: usize = 2;
const POSITIVE_CACHE_TTL: Duration = Duration::from_secs(30 * 86_400); // 30 days
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(24 * 3_600); // 24 hours
const MAX_CONCURRENT_FETCHES: usize = 4;
const FAVICON_USER_AGENT: &str = "ZeroVault/0.7";
const DDG_ICON_HOST: &str = "icons.duckduckgo.com";

static FETCH_SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();

fn fetch_semaphore() -> &'static Semaphore {
    FETCH_SEMAPHORE.get_or_init(|| Semaphore::new(MAX_CONCURRENT_FETCHES))
}

/// Extracts and validates a public DNS hostname from a URL or bare host string.
/// Returns `None` for IPs, localhost, local/private TLDs, single-label hosts, or malformed inputs.
pub fn normalize_public_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }

    let candidate = if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return None;
        }
        parsed.host_str()?.to_string()
    } else {
        // Strip path/query/fragment/port/userinfo from scheme-less host strings like `www.example.com/login`
        if trimmed.contains('@') || trimmed.chars().any(char::is_whitespace) {
            return None;
        }
        let host_port = trimmed.split(['/', '?', '#']).next()?;
        let host_only = host_port.split(':').next()?;
        host_only.to_string()
    };

    let host = candidate.trim().trim_end_matches('.').to_ascii_lowercase();

    if host.is_empty() || host.len() > 253 || !host.contains('.') {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }

    // Reject reserved/local/private domain suffixes.
    const BLOCKED_SUFFIXES: &[&str] = &[
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home",
        ".home.arpa",
        ".arpa",
        ".localdomain",
        ".corp",
        ".intranet",
        ".onion",
        ".invalid",
        ".test",
        ".example",
    ];
    if host == "localhost" || BLOCKED_SUFFIXES.iter().any(|suffix| host.ends_with(suffix)) {
        return None;
    }

    // Strict RFC 1035/1123 DNS label syntax validation.
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }

    Some(host)
}

/// Returns `true` only if `ip` is a globally routable public IP address (strict SSRF guard).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if a == 0 {
        return false;
    }
    // 100.64.0.0/10 (Shared Address Space / CGNAT / Tailscale)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 (IETF Protocol Assignments)
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 198.18.0.0/15 (Benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 240.0.0.0/4 (Reserved)
    if a >= 240 {
        return false;
    }
    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segs = ip.segments();
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    true
}

/// Decodes raw raster icon bytes (PNG/ICO/JPEG/WebP), validates dimensions <= 2048px,
/// resizes to <= 64×64, and re-encodes as a clean sanitized PNG. Rejects SVG/HTML/XML.
pub fn sanitize_to_png_64(raw_bytes: &[u8]) -> Option<Vec<u8>> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_FAVICON_BYTES {
        return None;
    }

    let reader = ImageReader::new(Cursor::new(raw_bytes))
        .with_guessed_format()
        .ok()?;

    let format = reader.format()?;
    if !matches!(
        format,
        ImageFormat::Png | ImageFormat::Ico | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return None;
    }

    let (w, h) = reader.into_dimensions().ok()?;
    if w == 0 || h == 0 || w > MAX_SOURCE_DIMENSION || h > MAX_SOURCE_DIMENSION {
        return None;
    }

    let decoded = image::load_from_memory_with_format(raw_bytes, format).ok()?;
    let resized = if decoded.width() > TARGET_ICON_SIZE || decoded.height() > TARGET_ICON_SIZE {
        decoded.resize(TARGET_ICON_SIZE, TARGET_ICON_SIZE, FilterType::Lanczos3)
    } else {
        decoded
    };

    let mut png_out = Vec::with_capacity(4096);
    resized
        .write_to(&mut Cursor::new(&mut png_out), ImageFormat::Png)
        .ok()?;
    if png_out.is_empty() || png_out.len() > MAX_FAVICON_BYTES {
        return None;
    }
    Some(png_out)
}

fn encode_base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn png_to_data_url(png_bytes: &[u8]) -> String {
    format!(
        "data:image/png;base64,{}",
        encode_base64_standard(png_bytes)
    )
}

async fn resolve_public_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let addrs = tokio::time::timeout(CONNECT_TIMEOUT, lookup_host((host, port)))
        .await
        .ok()?
        .ok()?;
    for addr in addrs {
        if is_public_ip(addr.ip()) {
            return Some(addr);
        }
    }
    None
}

async fn fetch_https_url_once(url: &Url) -> Option<(StatusCode, Option<String>, Vec<u8>)> {
    if url.scheme() != "https" {
        return None;
    }
    let port = url.port_or_known_default()?;
    if port != 443 {
        return None;
    }
    let host = url.host_str()?;
    let normalized_host = normalize_public_domain(host)?;
    let target_addr = resolve_public_socket_addr(&normalized_host, port).await?;

    let tls_config = sync_tls::build_webpki_client_config().ok()?;
    let connector = TlsConnector::from(tls_config);
    let server_name = ServerName::try_from(normalized_host.clone()).ok()?;

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target_addr))
        .await
        .ok()?
        .ok()?;
    let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .ok()?
        .ok()?;

    let io = TokioIo::new(tls_stream);
    let (mut sender, conn) = tokio::time::timeout(CONNECT_TIMEOUT, http1::handshake(io))
        .await
        .ok()?
        .ok()?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let path_and_query = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };

    let req = Request::builder()
        .method(Method::GET)
        .uri(path_and_query)
        .header(header::HOST, &normalized_host)
        .header(header::USER_AGENT, FAVICON_USER_AGENT)
        .header(
            header::ACCEPT,
            "image/png,image/x-icon,image/webp,*/*;q=0.5",
        )
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .ok()?;

    let resp = tokio::time::timeout(REQUEST_TIMEOUT, sender.send_request(req))
        .await
        .ok()?
        .ok()?;

    let status = resp.status();
    let location = resp
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    if status.is_redirection() {
        return Some((status, location, Vec::new()));
    }
    if status != StatusCode::OK {
        return Some((status, None, Vec::new()));
    }

    let collected = tokio::time::timeout(
        REQUEST_TIMEOUT,
        Limited::new(resp.into_body(), MAX_FAVICON_BYTES).collect(),
    )
    .await
    .ok()?
    .ok()?;
    Some((status, None, collected.to_bytes().to_vec()))
}

async fn fetch_https_sanitized_png(initial_url: &str) -> Option<Vec<u8>> {
    let mut current = Url::parse(initial_url).ok()?;
    for _ in 0..=MAX_REDIRECTS {
        let (status, location, body) = fetch_https_url_once(&current).await?;
        if status.is_redirection() {
            let loc = location?;
            current = current.join(&loc).ok()?;
            continue;
        }
        if status == StatusCode::OK {
            return sanitize_to_png_64(&body);
        }
        return None;
    }
    None
}

fn cache_paths(cache_dir: &Path, domain: &str) -> (PathBuf, PathBuf) {
    let hash = blake3::hash(domain.as_bytes()).to_hex();
    let dir = cache_dir.join("favicons");
    (
        dir.join(format!("{hash}.png")),
        dir.join(format!("{hash}.miss")),
    )
}

fn is_fresh(path: &Path, ttl: Duration) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age < ttl)
        .unwrap_or(false)
}

fn write_cache_file_atomic(path: &Path, bytes: &[u8]) {
    let Some(parent) = path.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let tmp = parent.join(format!(".tmp-{}", uuid::Uuid::new_v4()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    if let Ok(mut file) = opts.open(&tmp) {
        if file.write_all(bytes).is_ok() && file.flush().is_ok() {
            let _ = fs::rename(&tmp, path);
            return;
        }
    }
    let _ = fs::remove_file(&tmp);
}

/// Fetches (or reads from local disk cache) a sanitized 64×64 PNG data URL for `raw_url_or_domain`.
/// Strategy: local cache -> direct `https://<domain>/favicon.ico` -> DuckDuckGo fallback.
pub async fn fetch_or_get_cached_favicon(
    cache_dir: &Path,
    raw_url_or_domain: &str,
) -> AppResult<Option<String>> {
    let Some(domain) = normalize_public_domain(raw_url_or_domain) else {
        return Ok(None);
    };

    let (png_path, miss_path) = cache_paths(cache_dir, &domain);

    if is_fresh(&png_path, POSITIVE_CACHE_TTL) {
        if let Ok(bytes) = fs::read(&png_path) {
            if !bytes.is_empty() && bytes.len() <= MAX_FAVICON_BYTES {
                return Ok(Some(png_to_data_url(&bytes)));
            }
        }
    }
    if is_fresh(&miss_path, NEGATIVE_CACHE_TTL) {
        return Ok(None);
    }

    let _permit = fetch_semaphore()
        .acquire()
        .await
        .map_err(|_| AppError::IoError)?;

    // Re-check cache after acquiring semaphore in case a concurrent caller just populated it.
    if is_fresh(&png_path, POSITIVE_CACHE_TTL) {
        if let Ok(bytes) = fs::read(&png_path) {
            if !bytes.is_empty() && bytes.len() <= MAX_FAVICON_BYTES {
                return Ok(Some(png_to_data_url(&bytes)));
            }
        }
    }

    // Attempt 1: direct site `/favicon.ico` (no third party).
    let direct_url = format!("https://{domain}/favicon.ico");
    let png = match fetch_https_sanitized_png(&direct_url).await {
        Some(bytes) => Some(bytes),
        None => {
            // Attempt 2: DuckDuckGo icon proxy fallback.
            let ddg_url = format!("https://{DDG_ICON_HOST}/ip3/{domain}.ico");
            fetch_https_sanitized_png(&ddg_url).await
        }
    };

    if let Some(clean_png) = png {
        let _ = fs::remove_file(&miss_path);
        write_cache_file_atomic(&png_path, &clean_png);
        Ok(Some(png_to_data_url(&clean_png)))
    } else {
        write_cache_file_atomic(&miss_path, b"0");
        Ok(None)
    }
}

/// Removes all cached favicon files inside `<cache_dir>/favicons`.
pub fn clear_favicon_cache_dir(cache_dir: &Path) -> AppResult<u64> {
    let dir = cache_dir.join("favicons");
    if !dir.exists() {
        return Ok(0);
    }
    let mut removed = 0u64;
    let entries = fs::read_dir(&dir).map_err(|_| AppError::IoError)?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, Rgba, RgbaImage};

    #[test]
    fn normalize_public_domain_allows_public_and_blocks_private_or_local() {
        assert_eq!(
            normalize_public_domain("https://www.BNA.com.ar/Personas?foo=bar"),
            Some("www.bna.com.ar".to_string())
        );
        assert_eq!(
            normalize_public_domain("bna.com.ar/login"),
            Some("bna.com.ar".to_string())
        );
        assert_eq!(normalize_public_domain("localhost"), None);
        assert_eq!(normalize_public_domain("https://localhost:8443/a"), None);
        assert_eq!(normalize_public_domain("http://192.168.1.1"), None);
        assert_eq!(normalize_public_domain("http://10.0.0.5/admin"), None);
        assert_eq!(normalize_public_domain("https://nas.local"), None);
        assert_eq!(normalize_public_domain("https://router.lan"), None);
        assert_eq!(normalize_public_domain("https://secret.onion"), None);
        assert_eq!(normalize_public_domain("intranet"), None);
        assert_eq!(normalize_public_domain("user@bna.com.ar"), None);
    }

    #[test]
    fn is_public_ip_blocks_ssrf_ranges() {
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_public_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(!is_public_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_public_ip(IpAddr::V6("fc00::1".parse().expect("ula"))));
        assert!(!is_public_ip(IpAddr::V6("fe80::1".parse().expect("ll"))));
        assert!(!is_public_ip(IpAddr::V6(
            "::ffff:127.0.0.1".parse().expect("mapped")
        )));
    }

    #[test]
    fn sanitize_to_png_64_rejects_svg_and_resizes_large_raster_png() {
        assert!(sanitize_to_png_64(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>").is_none());
        assert!(sanitize_to_png_64(b"<html><body>not an icon</body></html>").is_none());

        let img =
            DynamicImage::ImageRgba8(RgbaImage::from_pixel(128, 128, Rgba([224, 164, 59, 255])));
        let mut raw_png = Vec::new();
        img.write_to(&mut Cursor::new(&mut raw_png), ImageFormat::Png)
            .expect("encode png");

        let clean = sanitize_to_png_64(&raw_png).expect("sanitize png");
        let parsed = image::load_from_memory_with_format(&clean, ImageFormat::Png)
            .expect("decode sanitized png");
        assert_eq!(parsed.width(), 64);
        assert_eq!(parsed.height(), 64);
    }
}
