//! Offline Wi-Fi QR SVG generation service following the `WIFI:` URI format.

use qrcode::render::svg;
use qrcode::QrCode;
use zeroize::Zeroize;

use crate::error::{AppError, AppResult};
use crate::models::WifiQrSvg;

const QR_DARK_HEX: &str = "#0b0d12";
const QR_LIGHT_HEX: &str = "#ffffff";
const QR_MIN_DIMENSION_PX: u32 = 240;

/// Escapes special characters (`\`, `;`, `,`, `:`, `"`) per the Wi-Fi QR specification.
pub fn escape_wifi_field(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' | ';' | ',' | ':' | '"' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn normalize_security(security: &str) -> &'static str {
    match security.trim().to_ascii_lowercase().as_str() {
        "wep" => "WEP",
        "nopass" | "none" | "open" | "" => "nopass",
        "wpa" | "wpa2" | "wpa3" | "wpa2/wpa3" => "WPA",
        _ => "WPA",
    }
}

/// Formats a standard `WIFI:` QR payload string.
///
/// Normalizes `WPA3`/`WPA2` to `WPA`, `WEP` to `WEP`, and `nopass` to `nopass`
/// (omitting the `P:` field for open networks).
pub fn format_wifi_qr_payload(ssid: &str, password: &str, security: &str, hidden: bool) -> String {
    let sec = normalize_security(security);
    let escaped_ssid = escape_wifi_field(ssid);
    let hidden_flag = if hidden { "true" } else { "false" };

    if sec == "nopass" {
        format!("WIFI:T:nopass;S:{escaped_ssid};H:{hidden_flag};;")
    } else {
        let escaped_password = escape_wifi_field(password);
        format!("WIFI:T:{sec};S:{escaped_ssid};P:{escaped_password};H:{hidden_flag};;")
    }
}

/// Renders a crisp, offline Wi-Fi QR SVG with high contrast and a quiet zone
/// so mobile cameras scan reliably on dark UIs.
pub fn render_wifi_qr_svg(
    ssid: &str,
    password: &str,
    security: &str,
    hidden: bool,
) -> AppResult<WifiQrSvg> {
    if ssid.trim().is_empty() {
        return Err(AppError::InvalidInput {
            message: "Wi-Fi SSID cannot be empty".to_string(),
        });
    }

    let mut payload = format_wifi_qr_payload(ssid, password, security, hidden);
    let code_result = QrCode::new(payload.as_bytes());
    payload.zeroize();

    let code = code_result.map_err(|_| AppError::InvalidInput {
        message: "Wi-Fi QR payload exceeds QR code capacity".to_string(),
    })?;

    let raw_svg = code
        .render()
        .min_dimensions(QR_MIN_DIMENSION_PX, QR_MIN_DIMENSION_PX)
        .quiet_zone(true)
        .dark_color(svg::Color(QR_DARK_HEX))
        .light_color(svg::Color(QR_LIGHT_HEX))
        .build();

    let svg = match raw_svg.find("<svg") {
        Some(idx) => raw_svg[idx..].to_string(),
        None => raw_svg,
    };

    Ok(WifiQrSvg {
        ssid: ssid.to_string(),
        svg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_wifi_field_escapes_all_reserved_chars() {
        let raw = r#"Home\Net;with,special:chars"here"#;
        let escaped = escape_wifi_field(raw);
        assert_eq!(escaped, r#"Home\\Net\;with\,special\:chars\"here"#);
    }

    #[test]
    fn format_wifi_qr_payload_normalizes_security_and_omits_password_for_nopass() {
        assert_eq!(
            format_wifi_qr_payload("Office", "p@ss;1:2", "WPA3", false),
            r"WIFI:T:WPA;S:Office;P:p@ss\;1\:2;H:false;;"
        );
        assert_eq!(
            format_wifi_qr_payload("Home", "secret", "WPA2", true),
            "WIFI:T:WPA;S:Home;P:secret;H:true;;"
        );
        assert_eq!(
            format_wifi_qr_payload("Legacy", "12345", "WEP", false),
            "WIFI:T:WEP;S:Legacy;P:12345;H:false;;"
        );
        assert_eq!(
            format_wifi_qr_payload("Cafe Guest", "ignored", "nopass", false),
            "WIFI:T:nopass;S:Cafe Guest;H:false;;"
        );
    }

    #[test]
    fn render_wifi_qr_svg_rejects_empty_ssid() {
        assert!(matches!(
            render_wifi_qr_svg("", "password", "WPA2", false),
            Err(AppError::InvalidInput { .. })
        ));
        assert!(matches!(
            render_wifi_qr_svg("   ", "password", "WPA2", false),
            Err(AppError::InvalidInput { .. })
        ));
    }

    #[test]
    fn render_wifi_qr_svg_produces_high_contrast_svg() {
        let result =
            render_wifi_qr_svg("ZeroVault-WiFi", "s3cr3t;pass", "WPA3", true).expect("render svg");
        assert_eq!(result.ssid, "ZeroVault-WiFi");
        assert!(result.svg.starts_with("<svg"));
        assert!(result.svg.contains("#ffffff"));
        assert!(result.svg.contains("#0b0d12"));
        assert!(result.svg.ends_with("</svg>"));
    }
}
