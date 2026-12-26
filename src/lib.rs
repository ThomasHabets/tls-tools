//! Tools for inspecting various aspects of TLS.

#![allow(clippy::missing_errors_doc)]
use std::sync::Arc;

use log::info;
use rustls::pki_types::ServerName;

/// Measure TLS handshakes and collect negotiated parameters and response data.
pub mod shake;

/// A configurable Server Verifier, that can skip various parts of the checking
/// process.
///
/// # Warning
///
/// This disables different server authentication, including hostname and
/// certificate chain checks. An attacker can impersonate the server. Use only
/// in controlled tests with non-sensitive data.
#[derive(Debug)]
pub struct ServerVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    verify_signatures: bool,
}

impl Default for ServerVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerVerifier {
    /// Create a verifier that checks handshake signatures using AWS-LC.
    #[must_use]
    pub fn new() -> Self {
        Self {
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            verify_signatures: true,
        }
    }

    /// Use the supplied provider for handshake signature verification.
    #[must_use]
    pub fn with_provider(mut self, provider: Arc<rustls::crypto::CryptoProvider>) -> Self {
        self.provider = provider;
        self
    }

    /// Set whether to verify handshake signatures. Enabled by default.
    pub fn verify_signatures(&mut self, enabled: bool) -> &mut Self {
        self.verify_signatures = enabled;
        self
    }
}

impl rustls::client::danger::ServerCertVerifier for ServerVerifier {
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
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if self.verify_signatures {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        } else {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if self.verify_signatures {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.provider.signature_verification_algorithms,
            )
        } else {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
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
