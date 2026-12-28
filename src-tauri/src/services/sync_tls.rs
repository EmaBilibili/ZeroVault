//! Self-signed TLS identity generation, BLAKE3 certificate pinning, and `rustls` config helpers (v0.3).
//!
//! Security invariants:
//! - Peer-to-peer sync connections strictly pin the peer's certificate DER BLAKE3 fingerprint
//!   in constant time using `subtle::ConstantTimeEq`.
//! - Private key PEM material is never included in logs or error messages.
//! - No `println!`, `eprintln!`, or `dbg!`.

use std::fmt::{self, Write as _};
use std::io::Cursor;
use std::sync::Arc;

use rusqlite::Connection;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, ServerConfig,
    SignatureScheme,
};
use subtle::ConstantTimeEq;

use crate::error::{AppError, AppResult};
use crate::services::db;

const FINGERPRINT_PREFIX: &str = "BLAKE3:";
const BASE_SANS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Returns the `ring`-based `rustls` crypto provider.
///
/// The workspace intentionally enables `rustls`'s `ring` backend without `aws-lc-rs`.
#[allow(deprecated)]
fn ring_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Idempotently installs the `ring`-based `rustls` crypto provider as the process default.
#[allow(deprecated)]
pub fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Computes the canonical `BLAKE3:<XX:XX:...>` fingerprint of a DER-encoded X.509 certificate.
pub fn cert_der_fingerprint(der: &[u8]) -> String {
    let digest = blake3::hash(der);
    let bytes = digest.as_bytes();
    let mut out = String::with_capacity(FINGERPRINT_PREFIX.len() + bytes.len() * 3 - 1);
    out.push_str(FINGERPRINT_PREFIX);
    for (idx, byte) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(&mut out, "{byte:02X}");
    }
    out
}

fn load_first_cert_der(cert_pem: &str) -> AppResult<Vec<u8>> {
    let mut reader = Cursor::new(cert_pem.as_bytes());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| AppError::SyncError {
            message: "TLS certificate PEM is empty".to_string(),
        })?
        .map_err(|_| AppError::SyncError {
            message: "Invalid TLS certificate PEM".to_string(),
        })?;
    Ok(cert.as_ref().to_vec())
}

fn load_cert_chain(cert_pem: &str) -> AppResult<Vec<CertificateDer<'static>>> {
    let mut reader = Cursor::new(cert_pem.as_bytes());
    let mut certs = Vec::new();
    for entry in rustls_pemfile::certs(&mut reader) {
        let cert = entry.map_err(|_| AppError::SyncError {
            message: "Invalid TLS certificate PEM".to_string(),
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(AppError::SyncError {
            message: "TLS certificate PEM is empty".to_string(),
        });
    }
    Ok(certs)
}

fn load_private_key(key_pem: &str) -> AppResult<rustls::pki_types::PrivateKeyDer<'static>> {
    let mut reader = Cursor::new(key_pem.as_bytes());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|_| AppError::SyncError {
            message: "Invalid TLS private key PEM".to_string(),
        })?
        .ok_or_else(|| AppError::SyncError {
            message: "TLS private key PEM is empty".to_string(),
        })
}

fn normalize_fingerprint(fp: &str) -> AppResult<String> {
    let trimmed = fp.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput {
            message: "TLS fingerprint cannot be empty".to_string(),
        });
    }
    let normalized = trimmed.to_ascii_uppercase();
    if !normalized.starts_with(FINGERPRINT_PREFIX) {
        return Err(AppError::InvalidInput {
            message: "TLS fingerprint must use BLAKE3: prefix".to_string(),
        });
    }
    let hex_part = &normalized[FINGERPRINT_PREFIX.len()..];
    let parts: Vec<&str> = hex_part.split(':').collect();
    if parts.len() != 32
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(AppError::InvalidInput {
            message: "TLS fingerprint format is invalid".to_string(),
        });
    }
    Ok(normalized)
}

/// Loads the persisted self-signed TLS identity from `sync_state`, or generates and stores
/// a new certificate covering `localhost`, `127.0.0.1`, `::1`, and any provided `san_ips`.
///
/// Returns `(cert_pem, key_pem, fingerprint)`.
pub fn generate_or_load_tls_identity(
    conn: &Connection,
    san_ips: &[String],
) -> AppResult<(String, String, String)> {
    let state = db::get_or_init_sync_state(conn)?;
    if let (Some(cert_pem), Some(key_pem), Some(fingerprint)) = (
        state.tls_cert_pem.as_deref(),
        state.tls_key_pem.as_deref(),
        state.tls_fingerprint.as_deref(),
    ) {
        if !cert_pem.trim().is_empty()
            && !key_pem.trim().is_empty()
            && !fingerprint.trim().is_empty()
        {
            if let Ok(der) = load_first_cert_der(cert_pem) {
                let computed = cert_der_fingerprint(&der);
                if bool::from(
                    computed
                        .as_bytes()
                        .ct_eq(fingerprint.trim().to_ascii_uppercase().as_bytes()),
                ) && load_private_key(key_pem).is_ok()
                {
                    return Ok((cert_pem.to_string(), key_pem.to_string(), computed));
                }
            }
        }
    }

    let mut sans: Vec<String> = BASE_SANS.iter().map(|s| (*s).to_string()).collect();
    for raw in san_ips {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !sans.iter().any(|existing| existing == trimmed) {
            sans.push(trimmed.to_string());
        }
    }

    let certified = rcgen::generate_simple_self_signed(sans).map_err(|_| AppError::SyncError {
        message: "Failed to generate self-signed TLS certificate".to_string(),
    })?;

    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();
    let fingerprint = cert_der_fingerprint(certified.cert.der());

    db::save_tls_identity(conn, &cert_pem, &key_pem, &fingerprint)?;
    Ok((cert_pem, key_pem, fingerprint))
}

/// Builds a `rustls::ServerConfig` from PEM-encoded certificate chain and private key.
pub fn build_server_config(cert_pem: &str, key_pem: &str) -> AppResult<Arc<ServerConfig>> {
    ensure_rustls_provider();
    let certs = load_cert_chain(cert_pem)?;
    let key = load_private_key(key_pem)?;

    let config = ServerConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| AppError::SyncError {
            message: "Failed to configure TLS protocol versions".to_string(),
        })?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| AppError::SyncError {
            message: "Failed to construct TLS server configuration".to_string(),
        })?;

    Ok(Arc::new(config))
}

struct PinnedServerCertVerifier {
    expected_fingerprint: String,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for PinnedServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinnedServerCertVerifier")
            .field("expected_fingerprint", &self.expected_fingerprint)
            .finish()
    }
}

impl PinnedServerCertVerifier {
    fn new(expected_fingerprint: &str, provider: Arc<CryptoProvider>) -> AppResult<Self> {
        let normalized = normalize_fingerprint(expected_fingerprint)?;
        Ok(Self {
            expected_fingerprint: normalized,
            provider,
        })
    }
}

impl ServerCertVerifier for PinnedServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let actual = cert_der_fingerprint(end_entity.as_ref());
        if bool::from(
            actual
                .as_bytes()
                .ct_eq(self.expected_fingerprint.as_bytes()),
        ) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(RustlsError::General("TLS pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a `rustls::ClientConfig` that pins the remote server's leaf certificate DER
/// against `expected_fingerprint` (`BLAKE3:<uppercase hex>`) in constant time.
pub fn build_pinned_client_config(expected_fingerprint: &str) -> AppResult<Arc<ClientConfig>> {
    ensure_rustls_provider();
    let provider = ring_provider();
    let verifier = Arc::new(PinnedServerCertVerifier::new(
        expected_fingerprint,
        Arc::clone(&provider),
    )?);

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| AppError::SyncError {
            message: "Failed to configure TLS protocol versions".to_string(),
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    Ok(Arc::new(config))
}

/// Builds a `rustls::ClientConfig` backed by `webpki_roots::TLS_SERVER_ROOTS`
/// for opt-in WebDAV HTTPS connections.
pub fn build_webpki_client_config() -> AppResult<Arc<ClientConfig>> {
    ensure_rustls_provider();
    let root_store = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| AppError::SyncError {
            message: "Failed to configure TLS protocol versions".to_string(),
        })?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::TryFrom;

    fn in_memory_sync_conn() -> Connection {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        db::ensure_sync_schema(&conn).expect("ensure sync schema");
        conn
    }

    #[test]
    fn cert_generation_persists_and_reloads_identically() {
        let conn = in_memory_sync_conn();
        let extra_ips = vec!["192.168.1.42".to_string(), "127.0.0.1".to_string()];

        let (cert1, key1, fp1) =
            generate_or_load_tls_identity(&conn, &extra_ips).expect("generate identity");
        assert!(fp1.starts_with(FINGERPRINT_PREFIX));
        assert_eq!(fp1.len(), FINGERPRINT_PREFIX.len() + 32 * 3 - 1);
        assert!(cert1.contains("BEGIN CERTIFICATE"));
        assert!(key1.contains("PRIVATE KEY"));

        // Second call loads the exact same persisted identity.
        let (cert2, key2, fp2) =
            generate_or_load_tls_identity(&conn, &[]).expect("reload identity");
        assert_eq!(cert1, cert2);
        assert_eq!(key1, key2);
        assert_eq!(fp1, fp2);

        // Matches fingerprint computed directly from DER.
        let der = load_first_cert_der(&cert1).expect("load der");
        assert_eq!(cert_der_fingerprint(&der), fp1);
    }

    #[test]
    fn server_pinned_and_webpki_configs_construct_cleanly() {
        let conn = in_memory_sync_conn();
        let (cert_pem, key_pem, fp) =
            generate_or_load_tls_identity(&conn, &[]).expect("generate identity");

        let _server = build_server_config(&cert_pem, &key_pem).expect("server config");
        let _pinned = build_pinned_client_config(&fp).expect("pinned client config");
        let _webpki = build_webpki_client_config().expect("webpki client config");

        assert!(build_pinned_client_config("").is_err());
        assert!(build_pinned_client_config("SHA256:00:11").is_err());
        assert!(build_pinned_client_config("BLAKE3:short").is_err());
    }

    #[test]
    fn pinned_verifier_accepts_matching_der_and_rejects_spoofed_der() {
        ensure_rustls_provider();
        let leg = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("legitimate cert");
        let spoof = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("spoofed cert");

        let expected_fp = cert_der_fingerprint(leg.cert.der());
        let verifier = PinnedServerCertVerifier::new(&expected_fp, ring_provider())
            .expect("construct verifier");

        let server_name = ServerName::try_from("localhost").expect("server name");
        let leg_der = CertificateDer::from(leg.cert.der().to_vec());
        let spoof_der = CertificateDer::from(spoof.cert.der().to_vec());
        let now = UnixTime::now();

        assert!(verifier
            .verify_server_cert(&leg_der, &[], &server_name, &[], now)
            .is_ok());

        let err = verifier
            .verify_server_cert(&spoof_der, &[], &server_name, &[], now)
            .expect_err("spoofed cert must fail");
        assert!(matches!(err, RustlsError::General(msg) if msg == "TLS pin mismatch"));
    }
}
