//! Tools for inspecting various aspects of TLS.

#![allow(clippy::missing_errors_doc)]
use std::sync::Arc;
use std::sync::Mutex;

use log::info;
use rustls::client::{ClientSessionStore, Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::pki_types::ServerName;

/// A library result with [`Error`] as the failure type.
pub type Result<T> = std::result::Result<T, crate::Error>;

/// Errors returned by TLS measurements and configuration.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A socket or stream operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// rustls rejected a configuration, certificate, or connection.
    #[error(transparent)]
    Tls(#[from] rustls::Error),
    /// A CA bundle could not be opened or decoded.
    #[error("reading CA certificates from {}", path.display())]
    CaBundle {
        /// Path to the configured PEM bundle.
        path: std::path::PathBuf,
        /// Underlying file or PEM parsing error.
        #[source]
        source: rustls::pki_types::pem::Error,
    },
    /// No usable CA certificates were loaded.
    #[error("no CA certificates to verify the server with")]
    NoTrustRoots,
    /// A negotiated ALPN identifier could not be represented as text.
    #[error("ALPN protocol is not valid UTF-8")]
    InvalidAlpn(#[from] std::string::FromUtf8Error),
    /// The handshake did not provide the named result field.
    #[error("missing {0} after TLS handshake")]
    MissingHandshakeField(&'static str),
    /// Formatting a diagnostic report failed.
    #[error(transparent)]
    Format(#[from] std::fmt::Error),
}

/// Measure TLS handshakes and collect negotiated parameters and response data.
pub mod shake;

/// Check if a ticket in one place can be used in another.
pub mod cross_resume;

/// TLS protocol version selected for a connection.
#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
pub enum TlsVersion {
    /// TLS 1.2.
    #[value(name = "1.2")]
    Tls12,
    /// TLS 1.3.
    #[value(name = "1.3")]
    Tls13,
}

impl TlsVersion {
    /// Return the display name, such as `TLS 1.3`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }

    #[must_use]
    fn rustls(self) -> &'static rustls::SupportedProtocolVersion {
        match self {
            Self::Tls12 => &rustls::version::TLS12,
            Self::Tls13 => &rustls::version::TLS13,
        }
    }
}

impl std::fmt::Display for TlsVersion {
    fn fmt(&self, w: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(w, "{}", self.name())
    }
}

/// Diagnostic verifier that checks server names and handshake signatures by default.
///
/// # Warning
///
/// This verifier skips certificate chain validation. An attacker can present
/// a self-signed certificate for the expected name. Use only in controlled
/// tests with non-sensitive data.
#[derive(Debug)]
pub struct ServerVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    verify_hostname: bool,
    verify_signatures: bool,
}

impl Default for ServerVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerVerifier {
    /// Create a verifier that checks server names and handshake signatures using AWS-LC.
    #[must_use]
    pub fn new() -> Self {
        Self {
            provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            verify_hostname: true,
            verify_signatures: true,
        }
    }

    /// Use the supplied provider for handshake signature verification.
    #[must_use]
    pub fn with_provider(mut self, provider: Arc<rustls::crypto::CryptoProvider>) -> Self {
        self.provider = provider;
        self
    }

    /// Check the DNS name or IP address against the server certificate.
    /// Enabled by default. This setting does not affect handshake signatures.
    #[must_use]
    pub fn with_hostname_verification(mut self, enabled: bool) -> Self {
        self.verify_hostname = enabled;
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
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self.verify_hostname {
            info!("Verifying server name {server_name:?}");
            let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
            rustls::client::verify_server_name(&cert, server_name)?;
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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

/// Session store that hands out its sessions for any server name.
#[derive(Default)]
pub struct AnyNameStore {
    tls12: Mutex<Option<Tls12ClientSessionValue>>,
    tls13: Mutex<Vec<Tls13ClientSessionValue>>,
}

impl AnyNameStore {
    fn sessions(&self) -> usize {
        usize::from(self.tls12.lock().unwrap().is_some()) + self.tls13.lock().unwrap().len()
    }
}

impl std::fmt::Debug for AnyNameStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AnyNameStore({} sessions)", self.sessions())
    }
}

impl ClientSessionStore for AnyNameStore {
    fn set_kx_hint(&self, _: ServerName<'static>, _: rustls::NamedGroup) {}

    fn kx_hint(&self, _: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        None
    }

    fn set_tls12_session(&self, _: ServerName<'static>, value: Tls12ClientSessionValue) {
        *self.tls12.lock().unwrap() = Some(value);
    }

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        self.tls12.lock().unwrap().clone()
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, _: ServerName<'static>, value: Tls13ClientSessionValue) {
        self.tls13.lock().unwrap().push(value);
    }

    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        self.tls13.lock().unwrap().pop()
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, UnixTime, pem::PemObject};

    fn verify(
        verifier: &ServerVerifier,
        name: &str,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let cert =
            CertificateDer::from_pem_slice(include_bytes!("../tests/data/server.pem")).unwrap();
        verifier.verify_server_cert(
            &cert,
            &[],
            &ServerName::try_from(name).unwrap(),
            &[],
            UnixTime::now(),
        )
    }

    #[test]
    fn checks_dns_names_and_ip_addresses_by_default() {
        let verifier = ServerVerifier::default();
        for name in ["server.example", "192.0.2.1"] {
            verify(&verifier, name).unwrap();
        }
        for name in ["other.example", "192.0.2.2"] {
            assert!(matches!(
                verify(&verifier, name),
                Err(rustls::Error::InvalidCertificate(_))
            ));
        }
    }

    #[test]
    fn hostname_opt_out_preserves_signature_checks() {
        let verifier = ServerVerifier::new().with_hostname_verification(false);
        verify(&verifier, "other.example").unwrap();
        assert!(verifier.verify_signatures);
    }
}
