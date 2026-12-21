use std::io::Cursor;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
};
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::parse_x509_certificate;

use crate::admin_api::ServerCaMode;
use crate::crypto::ClientKeyPair;
use crate::error::{Error, Result};
use crate::instance::InstanceConnectionName;

#[allow(deprecated)]
fn default_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

/// Parse one or more PEM-encoded X.509 certificates into owned `CertificateDer<'static>` items.
pub fn parse_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    let mut cursor = Cursor::new(pem.as_bytes());
    let certs: std::result::Result<Vec<_>, _> = rustls_pemfile::certs(&mut cursor).collect();
    let certs =
        certs.map_err(|e| Error::CertificateParse(format!("invalid PEM certificate data: {e}")))?;
    if certs.is_empty() {
        return Err(Error::CertificateParse(
            "PEM payload contained no X.509 certificates".to_string(),
        ));
    }
    Ok(certs)
}

/// Extract the `notAfter` expiration timestamp from the first PEM certificate if `expirationTime`
/// was omitted from the API payload.
pub fn extract_cert_expiry(pem: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    let certs = parse_pem_certs(pem)?;
    let (_, parsed) = parse_x509_certificate(certs[0].as_ref())
        .map_err(|e| Error::CertificateParse(format!("failed to parse X.509 DER: {e}")))?;
    let ts = parsed.validity().not_after.timestamp();
    chrono::DateTime::from_timestamp(ts, 0).ok_or_else(|| {
        Error::CertificateParse(format!("invalid certificate notAfter timestamp: {ts}"))
    })
}

/// Normalize a DNS hostname for safe Cloud SQL SAN comparison:
/// lowercases ASCII characters and strips any trailing root dot (`.`), avoiding strict RFC
/// trailing-dot name-constraint mismatches seen in other runtimes.
pub(crate) fn normalize_dns_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Match a candidate DNS SAN pattern (which may be a wildcard like `*.region.sql.goog`) against an
/// expected normalized DNS hostname.
pub(crate) fn dns_name_matches(pattern: &str, expected: &str) -> bool {
    let pat = normalize_dns_name(pattern);
    let exp = normalize_dns_name(expected);
    if pat.is_empty() || exp.is_empty() {
        return false;
    }
    if pat == exp {
        return true;
    }
    // RFC 6125 single-label left-most wildcard match: `*.foo.bar` matches `a.foo.bar` but not `a.b.foo.bar`.
    if let Some(rest) = pat.strip_prefix("*.") {
        if let Some(prefix) = exp.strip_suffix(rest) {
            if let Some(label) = prefix.strip_suffix('.') {
                return !label.is_empty() && !label.contains('.');
            }
        }
    }
    false
}

/// Custom `rustls` [`ServerCertVerifier`] tailored to Google Cloud SQL's server-side proxy
/// certificates.
///
/// This verifier ALWAYS performs full cryptographic chain verification against the instance's
/// dedicated `serverCaCert` returned by `connectSettings` (never skipping verification), and
/// enforces strict identity checks matching the instance's [`ServerCaMode`]:
///
/// - **`GOOGLE_MANAGED_INTERNAL_CA`** (default): verifies `Subject CommonName == "{project}:{instance}"`
///   (safely handling colons that standard DNS verifiers reject).
/// - **`GOOGLE_MANAGED_CAS_CA` / `CUSTOMER_MANAGED_CAS_CA`**: verifies a `DNSName` entry in the
///   Subject Alternative Name extension matches one of the instance's verified DNS names
///   (normalizing trailing dots `.` safely).
#[derive(Debug)]
pub struct CloudSqlServerCertVerifier {
    trust_anchors: Vec<TrustAnchor<'static>>,
    expected_cn: String,
    expected_dns_names: Vec<String>,
    server_ca_mode: ServerCaMode,
    supported_algs: WebPkiSupportedAlgorithms,
}

impl CloudSqlServerCertVerifier {
    /// Construct a new strict server certificate verifier for a specific Cloud SQL instance.
    pub fn new(
        instance: &InstanceConnectionName,
        server_ca_pem: &str,
        server_ca_mode: ServerCaMode,
        expected_dns_names: Vec<String>,
    ) -> Result<Self> {
        let ca_certs = parse_pem_certs(server_ca_pem)?;
        let mut trust_anchors = Vec::with_capacity(ca_certs.len());
        for cert in &ca_certs {
            let anchor = anchor_from_trusted_cert(cert).map_err(|e| {
                Error::CertificateParse(format!("failed to build trust anchor from Server CA: {e}"))
            })?;
            trust_anchors.push(anchor.to_owned());
        }

        let normalized_dns = expected_dns_names
            .into_iter()
            .map(|d| normalize_dns_name(&d))
            .filter(|d| !d.is_empty())
            .collect();

        let provider = default_crypto_provider();
        Ok(Self {
            trust_anchors,
            expected_cn: instance.common_name(),
            expected_dns_names: normalized_dns,
            server_ca_mode,
            supported_algs: provider.signature_verification_algorithms,
        })
    }

    fn verify_instance_identity(
        &self,
        end_entity: &CertificateDer<'_>,
    ) -> std::result::Result<(), RustlsError> {
        let (_, cert) = parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;

        let san_dns_names: Vec<String> = cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .map(|ext| {
                ext.value
                    .general_names
                    .iter()
                    .filter_map(|gn| match gn {
                        GeneralName::DNSName(dns) => Some(normalize_dns_name(dns)),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        let common_names: Vec<String> = cert
            .subject()
            .iter_common_name()
            .filter_map(|attr| attr.as_str().ok().map(|s| s.to_string()))
            .collect();

        let san_matches = !self.expected_dns_names.is_empty()
            && san_dns_names.iter().any(|san| {
                self.expected_dns_names
                    .iter()
                    .any(|expected| dns_name_matches(san, expected))
            });

        let cn_matches = common_names.iter().any(|cn| cn == &self.expected_cn);

        if self.server_ca_mode.is_cas() {
            // CAS certificates authenticate via DNS SANs; if no DNS names were returned in
            // connectSettings (edge case), fall back to CN verification.
            if san_matches || (self.expected_dns_names.is_empty() && cn_matches) {
                return Ok(());
            }
            return Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ));
        }

        // GOOGLE_MANAGED_INTERNAL_CA (or Unspecified): authenticate via CN == "project:instance"
        // (and accept verified SAN match if the instance transitioned to DNS SAN certs).
        if cn_matches || san_matches {
            Ok(())
        } else {
            Err(RustlsError::InvalidCertificate(
                CertificateError::NotValidForName,
            ))
        }
    }
}

impl ServerCertVerifier for CloudSqlServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        // 1. Cryptographic chain + expiration + EKU verification against the instance's Server CA.
        let cert = EndEntityCert::try_from(end_entity)
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;

        cert.verify_for_usage(
            self.supported_algs.all,
            &self.trust_anchors,
            intermediates,
            now,
            KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| match e {
            webpki::Error::CertExpired => {
                RustlsError::InvalidCertificate(CertificateError::Expired)
            }
            webpki::Error::CertNotValidYet => {
                RustlsError::InvalidCertificate(CertificateError::NotValidYet)
            }
            webpki::Error::UnknownIssuer => {
                RustlsError::InvalidCertificate(CertificateError::UnknownIssuer)
            }
            _ => RustlsError::InvalidCertificate(CertificateError::BadSignature),
        })?;

        // 2. Cloud SQL instance identity verification (CN or DNS SAN with trailing-dot handling).
        self.verify_instance_identity(end_entity)?;

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Build a `rustls::ClientConfig` configured for Cloud SQL mTLS 1.3 (with TLS 1.2 fallback).
pub fn build_mtls_client_config(
    instance: &InstanceConnectionName,
    server_ca_pem: &str,
    server_ca_mode: ServerCaMode,
    expected_dns_names: Vec<String>,
    ephemeral_cert_pem: &str,
    key_pair: &ClientKeyPair,
) -> Result<Arc<ClientConfig>> {
    let verifier = Arc::new(CloudSqlServerCertVerifier::new(
        instance,
        server_ca_pem,
        server_ca_mode,
        expected_dns_names,
    )?);

    let client_certs = parse_pem_certs(ephemeral_cert_pem)?;
    let client_key = key_pair.private_key_der();

    let provider = default_crypto_provider();

    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| Error::TlsConfig(format!("failed to select TLS versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| Error::TlsConfig(format!("failed to configure client mTLS cert/key: {e}")))?;

    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_matches_dns_names_including_trailing_dot_and_wildcards() {
        assert_eq!(
            normalize_dns_name("abc.us-central1.sql.goog."),
            "abc.us-central1.sql.goog"
        );
        assert!(dns_name_matches(
            "abc.us-central1.sql.goog.",
            "ABC.US-CENTRAL1.SQL.GOOG"
        ));
        assert!(dns_name_matches(
            "*.us-central1.sql.goog.",
            "myinst.us-central1.sql.goog"
        ));
        assert!(!dns_name_matches(
            "*.us-central1.sql.goog",
            "a.b.us-central1.sql.goog"
        ));
        assert!(!dns_name_matches(
            "other.us-central1.sql.goog",
            "myinst.us-central1.sql.goog"
        ));
    }
}
