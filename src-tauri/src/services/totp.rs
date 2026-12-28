//! Phase 3: RFC 6238 TOTP generation, `otpauth://` parsing, and QR image decoding.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use totp_rs::{Algorithm, TOTP};
use url::Url;
use zeroize::Zeroize;

use crate::config::DEFAULT_TOTP_PERIOD_SECS;
use crate::error::{AppError, AppResult};
use crate::models::{ParsedTotpInput, TotpAlgorithm, TotpCode, TotpConfig};

const MIN_SECRET_BYTES: usize = 8;

/// Decodes a validated RFC 4648 Base32 string (without whitespace or dashes).
/// Accepts optional trailing `=` padding and rejects invalid characters or padding.
fn decode_base32_rfc4648(input: &str) -> AppResult<Vec<u8>> {
    if input.is_empty() {
        return Err(AppError::InvalidTotp);
    }

    let trimmed = input.trim_end_matches('=');
    let padding_len = input.len() - trimmed.len();
    if trimmed.is_empty() || trimmed.contains('=') {
        return Err(AppError::InvalidTotp);
    }
    if padding_len > 0 && input.len() % 8 != 0 {
        return Err(AppError::InvalidTotp);
    }
    // Valid unpadded lengths mod 8 are 0, 2, 4, 5, 7.
    if matches!(trimmed.len() % 8, 1 | 3 | 6) {
        return Err(AppError::InvalidTotp);
    }

    let mut out = Vec::with_capacity((trimmed.len() * 5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for b in trimmed.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'2'..=b'7' => b - b'2' + 26,
            _ => return Err(AppError::InvalidTotp),
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push((buffer >> bits_left) as u8);
            buffer &= (1u32 << bits_left) - 1;
        }
    }

    if out.len() < MIN_SECRET_BYTES {
        return Err(AppError::InvalidTotp);
    }

    Ok(out)
}

/// Normalizes and validates a Base32 TOTP secret.
///
/// Strips spaces and dashes, converts to ASCII uppercase, validates RFC 4648 Base32
/// alphabet and optional trailing `=` padding, and ensures the decoded key is at least
/// 8 bytes (so 16-char 80-bit Google Authenticator secrets are accepted).
pub fn normalize_base32_secret(raw: &str) -> AppResult<String> {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        if !ch.is_ascii() {
            return Err(AppError::InvalidTotp);
        }
        cleaned.push(ch.to_ascii_uppercase());
    }

    let mut decoded = decode_base32_rfc4648(&cleaned)?;
    decoded.zeroize();

    Ok(cleaned.trim_end_matches('=').to_string())
}

fn to_totp_rs_algorithm(algorithm: TotpAlgorithm) -> Algorithm {
    match algorithm {
        TotpAlgorithm::SHA1 => Algorithm::SHA1,
        TotpAlgorithm::SHA256 => Algorithm::SHA256,
        TotpAlgorithm::SHA512 => Algorithm::SHA512,
    }
}

/// Generates a TOTP code for a specific Unix timestamp in seconds.
///
/// Uses `TOTP::new_unchecked` so valid 80-bit secrets (e.g. 16-char Base32 keys)
/// are not rejected by `totp-rs`'s 128-bit RFC check.
pub fn generate_totp_code_at(config: &TotpConfig, unix_secs: u64) -> AppResult<TotpCode> {
    if !matches!(config.digits, 6 | 8) {
        return Err(AppError::InvalidTotp);
    }
    if config.period == 0 {
        return Err(AppError::InvalidTotp);
    }

    let normalized = normalize_base32_secret(&config.secret)?;
    let secret_bytes = decode_base32_rfc4648(&normalized)?;
    let period = u64::from(config.period);

    let mut totp = TOTP::new_unchecked(
        to_totp_rs_algorithm(config.algorithm),
        usize::from(config.digits),
        1,
        period,
        secret_bytes,
        config.issuer.clone(),
        String::new(),
    );

    let code = totp.generate(unix_secs);
    totp.secret.zeroize();

    let remaining_seconds = period - (unix_secs % period);
    Ok(TotpCode {
        code,
        remaining_seconds,
        period,
    })
}

/// Generates a TOTP code using the current system time.
pub fn generate_totp_code(config: &TotpConfig) -> AppResult<TotpCode> {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AppError::InvalidTotp)?
        .as_secs();
    generate_totp_code_at(config, unix_secs)
}

fn percent_decode(input: &str) -> AppResult<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(AppError::InvalidTotp);
            }
            let hi = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or(AppError::InvalidTotp)?;
            let lo = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or(AppError::InvalidTotp)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out).map_err(|_| AppError::InvalidTotp)
}

fn parse_otpauth_uri(raw: &str) -> AppResult<ParsedTotpInput> {
    let url = Url::parse(raw).map_err(|_| AppError::InvalidTotp)?;
    if url.scheme() != "otpauth" {
        return Err(AppError::InvalidTotp);
    }
    if url.host_str() != Some("totp") {
        return Err(AppError::InvalidTotp);
    }

    let raw_label = url.path().trim_start_matches('/');
    let decoded_label = percent_decode(raw_label)?;
    let (mut issuer, account_name) =
        if let Some((label_issuer, label_account)) = decoded_label.split_once(':') {
            let iss = label_issuer.trim();
            let acc = label_account.trim();
            (
                (!iss.is_empty()).then(|| iss.to_string()),
                (!acc.is_empty()).then(|| acc.to_string()),
            )
        } else {
            let acc = decoded_label.trim();
            (None, (!acc.is_empty()).then(|| acc.to_string()))
        };

    let mut secret: Option<String> = None;
    let mut algorithm = TotpAlgorithm::SHA1;
    let mut digits: u8 = 6;
    let mut period: u32 = DEFAULT_TOTP_PERIOD_SECS;

    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "secret" => {
                secret = Some(normalize_base32_secret(&value)?);
            }
            "algorithm" => {
                algorithm = match value.to_ascii_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::SHA1,
                    "SHA256" => TotpAlgorithm::SHA256,
                    "SHA512" => TotpAlgorithm::SHA512,
                    _ => return Err(AppError::InvalidTotp),
                };
            }
            "digits" => {
                let parsed: u8 = value.parse().map_err(|_| AppError::InvalidTotp)?;
                if !matches!(parsed, 6 | 8) {
                    return Err(AppError::InvalidTotp);
                }
                digits = parsed;
            }
            "period" => {
                let parsed: u32 = value.parse().map_err(|_| AppError::InvalidTotp)?;
                if parsed == 0 {
                    return Err(AppError::InvalidTotp);
                }
                period = parsed;
            }
            "issuer" => {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    issuer = Some(trimmed.to_string());
                }
            }
            _ => {}
        }
    }

    let secret = secret.ok_or(AppError::InvalidTotp)?;

    Ok(ParsedTotpInput {
        secret,
        algorithm,
        digits,
        period,
        issuer,
        account_name,
    })
}

fn decode_qr_from_image(path: &Path) -> AppResult<String> {
    let img = image::open(path)
        .map_err(|_| AppError::InvalidTotp)?
        .to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(img);
    let grids = prepared.detect_grids();

    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }

    Err(AppError::InvalidTotp)
}

fn parse_text_totp_input(text: &str) -> AppResult<ParsedTotpInput> {
    if text.len() >= 10 && text[..10].eq_ignore_ascii_case("otpauth://") {
        parse_otpauth_uri(text)
    } else {
        let secret = normalize_base32_secret(text)?;
        Ok(ParsedTotpInput {
            secret,
            algorithm: TotpAlgorithm::SHA1,
            digits: 6,
            period: DEFAULT_TOTP_PERIOD_SECS,
            issuer: None,
            account_name: None,
        })
    }
}

/// Parses a TOTP secret from (1) an `otpauth://totp/...` URI, (2) a QR image file path
/// (PNG/JPEG/WebP), or (3) a raw Base32 secret string.
pub fn parse_totp_input(raw_or_image_path: &str) -> AppResult<ParsedTotpInput> {
    let trimmed = raw_or_image_path.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidTotp);
    }

    if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
        return parse_otpauth_uri(trimmed);
    }

    if !trimmed.contains('\n') && !trimmed.contains('\r') {
        let path = Path::new(trimmed);
        if path.is_file() {
            let qr_text = decode_qr_from_image(path)?;
            return parse_text_totp_input(&qr_text);
        }
    }

    parse_text_totp_input(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_base32_no_pad(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let mut buffer: u32 = 0;
        let mut bits: u8 = 0;
        for &b in bytes {
            buffer = (buffer << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                let idx = ((buffer >> bits) & 0x1f) as usize;
                out.push(ALPHABET[idx] as char);
            }
        }
        if bits > 0 {
            let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
        out
    }

    #[test]
    fn rfc6238_test_vectors_sha1_sha256_sha512() {
        // RFC 6238 Appendix B official ASCII secrets:
        let sha1_secret = encode_base32_no_pad(b"12345678901234567890");
        let sha256_secret = encode_base32_no_pad(b"12345678901234567890123456789012");
        let sha512_secret = encode_base32_no_pad(
            b"1234567890123456789012345678901234567890123456789012345678901234",
        );

        let vectors: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        for &(ts, expected_sha1, expected_sha256, expected_sha512) in vectors {
            let c1 = generate_totp_code_at(
                &TotpConfig {
                    secret: sha1_secret.clone(),
                    algorithm: TotpAlgorithm::SHA1,
                    digits: 8,
                    period: 30,
                    issuer: None,
                },
                ts,
            )
            .expect("sha1");
            assert_eq!(c1.code, expected_sha1, "SHA1 mismatch at t={ts}");
            assert_eq!(c1.period, 30);
            assert_eq!(c1.remaining_seconds, 30 - (ts % 30));

            let c256 = generate_totp_code_at(
                &TotpConfig {
                    secret: sha256_secret.clone(),
                    algorithm: TotpAlgorithm::SHA256,
                    digits: 8,
                    period: 30,
                    issuer: None,
                },
                ts,
            )
            .expect("sha256");
            assert_eq!(c256.code, expected_sha256, "SHA256 mismatch at t={ts}");

            let c512 = generate_totp_code_at(
                &TotpConfig {
                    secret: sha512_secret.clone(),
                    algorithm: TotpAlgorithm::SHA512,
                    digits: 8,
                    period: 30,
                    issuer: None,
                },
                ts,
            )
            .expect("sha512");
            assert_eq!(c512.code, expected_sha512, "SHA512 mismatch at t={ts}");
        }
    }

    #[test]
    fn accepts_80_bit_google_authenticator_secret() {
        let normalized =
            normalize_base32_secret(" jbsw y3dp-ehpk 3pxp ").expect("normalize 80-bit");
        assert_eq!(normalized, "JBSWY3DPEHPK3PXP");

        let code = generate_totp_code_at(
            &TotpConfig {
                secret: normalized,
                algorithm: TotpAlgorithm::SHA1,
                digits: 6,
                period: 30,
                issuer: Some("Google".to_string()),
            },
            0,
        )
        .expect("generate 80-bit TOTP");
        assert_eq!(code.code.len(), 6);
        assert!(code.code.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(code.remaining_seconds, 30);
    }

    #[test]
    fn parses_otpauth_uri_full_and_minimal() {
        let full = "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60";
        let parsed = parse_totp_input(full).expect("parse full otpauth");
        assert_eq!(parsed.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed.algorithm, TotpAlgorithm::SHA256);
        assert_eq!(parsed.digits, 8);
        assert_eq!(parsed.period, 60);
        assert_eq!(parsed.issuer.as_deref(), Some("GitHub"));
        assert_eq!(parsed.account_name.as_deref(), Some("alice@example.com"));

        let minimal = "otpauth://totp/alice@example.com?secret=jbsw-y3dp-ehpk-3pxp";
        let parsed_min = parse_totp_input(minimal).expect("parse minimal otpauth");
        assert_eq!(parsed_min.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(parsed_min.algorithm, TotpAlgorithm::SHA1);
        assert_eq!(parsed_min.digits, 6);
        assert_eq!(parsed_min.period, 30);
        assert_eq!(parsed_min.issuer, None);
        assert_eq!(
            parsed_min.account_name.as_deref(),
            Some("alice@example.com")
        );

        let bare_label = "otpauth://totp/?secret=JBSWY3DPEHPK3PXP";
        let parsed_bare = parse_totp_input(bare_label).expect("parse bare otpauth");
        assert_eq!(parsed_bare.issuer, None);
        assert_eq!(parsed_bare.account_name, None);
    }

    #[test]
    fn parses_raw_base32_and_rejects_invalid_inputs() {
        let raw = parse_totp_input("jbsw y3dp ehpk 3pxp").expect("raw base32");
        assert_eq!(raw.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(raw.algorithm, TotpAlgorithm::SHA1);
        assert_eq!(raw.digits, 6);
        assert_eq!(raw.period, 30);

        // Invalid Base32 characters
        assert!(normalize_base32_secret("JBSWY3DP0189").is_err());
        // Too short (< 8 decoded bytes)
        assert!(normalize_base32_secret("JBSWY3DP").is_err());
        // Empty
        assert!(normalize_base32_secret("   ").is_err());
        assert!(parse_totp_input("").is_err());
        // Embedded padding
        assert!(normalize_base32_secret("JBSW=Y3DPEHPK3PXP").is_err());
        // HOTP URI rejected
        assert!(parse_totp_input("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP").is_err());
        // Invalid digits / algorithm / period
        assert!(
            parse_totp_input("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&algorithm=MD5").is_err()
        );
        assert!(parse_totp_input("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=7").is_err());
        assert!(parse_totp_input("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0").is_err());
        assert!(parse_totp_input("otpauth://totp/Test").is_err());
        // Invalid config directly in generator
        assert!(generate_totp_code_at(
            &TotpConfig {
                secret: "JBSWY3DPEHPK3PXP".to_string(),
                algorithm: TotpAlgorithm::SHA1,
                digits: 7,
                period: 30,
                issuer: None,
            },
            0
        )
        .is_err());
        assert!(generate_totp_code_at(
            &TotpConfig {
                secret: "JBSWY3DPEHPK3PXP".to_string(),
                algorithm: TotpAlgorithm::SHA1,
                digits: 6,
                period: 0,
                issuer: None,
            },
            0
        )
        .is_err());
    }
}
