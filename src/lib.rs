//! Tools for inspecting various aspects of TLS.

#![allow(clippy::missing_errors_doc)]
use std::sync::Arc;

use log::info;
use rustls::pki_types::ServerName;

/// Measure TLS handshakes and collect negotiated parameters and response data.
pub mod shake;

/// A diagnostic verifier that accepts every server certificate and handshake signature.
///
/// # Warning
///
/// This disables server authentication, including hostname and certificate
/// chain checks. An attacker can impersonate the server. Use only in
/// controlled tests with non-sensitive data.
#[derive(Debug)]
pub struct AcceptAllServers {}

impl AcceptAllServers {
    /// Create a shared verifier that disables server authentication.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {})
    }
}

impl rustls::client::danger::ServerCertVerifier for AcceptAllServers {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        info!("Verifying server name {server_name:?}");
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        // TODO: Really, wa want a complete list, or delegate to a
        // parent verifier.
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA1,
            rustls::SignatureScheme::ECDSA_SHA1_Legacy,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ED448,
        ]
    }
}

/// An in-memory rustls client session cache that logs operations at info level.
///
/// Logs include server names and key exchange hints. TLS 1.2 session values
/// and TLS 1.3 ticket contents are omitted.
#[derive(Debug)]
pub struct TicketStore {
    inner: rustls::client::ClientSessionMemoryCache,
}

impl TicketStore {
    /// Create an empty cache with the same settings as [`Self::default`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: rustls::client::ClientSessionMemoryCache::new(100),
        }
    }
}

impl Default for TicketStore {
    fn default() -> Self {
        Self::new()
    }
}
