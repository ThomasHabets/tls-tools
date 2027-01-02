//! Tools for inspecting various aspects of TLS.

#![allow(clippy::missing_errors_doc)]
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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
    /// A peer certificate could not be parsed.
    #[error("invalid X.509 certificate #{index}: {reason}")]
    InvalidCertificate {
        /// One-based position in the server chain.
        index: usize,
        /// Parser diagnostic.
        reason: String,
    },
    /// Formatting a diagnostic report failed.
    #[error(transparent)]
    Format(#[from] std::fmt::Error),
}

mod address;
pub use address::AddressFamily;

/// Inspect server-supplied certificates.
pub mod chain;

/// Probe which TLS algorithm combinations a server accepts.
pub mod offer;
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
    advertised_schemes: Option<Vec<rustls::SignatureScheme>>,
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
            advertised_schemes: None,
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
        if let Some(schemes) = &self.advertised_schemes {
            return schemes.clone();
        }
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// An in-memory rustls client session cache that logs operations at info level.
///
/// Logs include server names and key exchange hints. TLS 1.2 session values
/// and TLS 1.3 ticket contents are omitted.
///
/// By default a session is only handed out for the server name it was
/// stored under. See [`Self::with_any_name`] to opt out of that.
#[derive(Debug)]
pub struct TicketStore {
    inner: rustls::client::ClientSessionMemoryCache,
    /// Key that all sessions are filed under, if server names are ignored.
    shared_key: Option<ServerName<'static>>,
    /// Number of sessions and tickets stored so far.
    stored: AtomicUsize,
}

impl TicketStore {
    /// Create an empty cache with the same settings as [`Self::default`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: rustls::client::ClientSessionMemoryCache::new(100),
            shared_key: None,
            stored: AtomicUsize::new(0),
        }
    }

    /// Choose whether to hand out sessions even if the server name doesn't match.
    ///
    /// If enabled, a session obtained from one server name is offered to
    /// every other server name too. No sane client does this, so it's only
    /// useful for testing how servers react to it. Key exchange hints stay
    /// per server name.
    #[must_use]
    pub fn with_any_name(mut self, any_name: bool) -> Self {
        // The cache wants a name, so file everything under a made up one.
        self.shared_key = any_name.then(|| {
            ServerName::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED).into())
        });
        self
    }

    /// Number of TLS 1.2 sessions and TLS 1.3 tickets stored so far.
    ///
    /// This counts what servers handed over, not what the cache still holds.
    #[must_use]
    pub fn stored(&self) -> usize {
        self.stored.load(Ordering::Relaxed)
    }

    /// The name to file the session for `server_name` under.
    fn session_key<'a, 'b>(&'a self, server_name: &'a ServerName<'b>) -> &'a ServerName<'b> {
        self.shared_key.as_ref().map_or(server_name, |key| key)
    }
}

impl Default for TicketStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientSessionStore for TicketStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: rustls::NamedGroup) {
        info!("Set KX hint: {server_name:?}, {group:?}");
        self.inner.set_kx_hint(server_name, group);
    }
    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        let r = self.inner.kx_hint(server_name);
        info!("KX hint: {server_name:?} => {r:?}");
        r
    }
    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        info!("Set TLS 1.2 session: {server_name:?}, […]");
        self.stored.fetch_add(1, Ordering::Relaxed);
        self.inner
            .set_tls12_session(self.session_key(&server_name).clone(), value);
    }
    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        let r = self.inner.tls12_session(self.session_key(server_name));
        let val = match r {
            None => "None",
            Some(_) => "[…]",
        };
        info!("TLS1.2 session: {server_name:?} => {val}");
        r
    }
    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        info!("Remove TLS 1.2 session: {server_name:?}");
        self.inner
            .remove_tls12_session(self.session_key(server_name));
    }
    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        info!("Insert TLS 1.3 ticket: {server_name:?}, […]");
        self.stored.fetch_add(1, Ordering::Relaxed);
        self.inner
            .insert_tls13_ticket(self.session_key(&server_name).clone(), value);
    }
    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let r = self.inner.take_tls13_ticket(self.session_key(server_name));
        info!("Take TLS 1.3 ticket: {server_name:?} => […]");
        r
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

    #[test]
    fn ticket_store_files_sessions_under_server_name_by_default() {
        let store = TicketStore::new();
        let a = ServerName::try_from("a.example").unwrap();
        let b = ServerName::try_from("b.example").unwrap();
        assert_eq!(store.session_key(&a), &a);
        assert_eq!(store.session_key(&b), &b);
        assert_eq!(store.stored(), 0);
    }

    #[test]
    fn ticket_store_any_name_files_all_sessions_together() {
        let store = TicketStore::new().with_any_name(true);
        let a = ServerName::try_from("a.example").unwrap();
        let b = ServerName::try_from("b.example").unwrap();
        assert_eq!(store.session_key(&a), store.session_key(&b));

        let store = store.with_any_name(false);
        assert_ne!(store.session_key(&a), store.session_key(&b));
    }

    #[test]
    fn ticket_store_kx_hints_stay_per_server_name() {
        let a = ServerName::try_from("a.example").unwrap();
        let b = ServerName::try_from("b.example").unwrap();
        for any_name in [false, true] {
            let store = TicketStore::new().with_any_name(any_name);
            store.set_kx_hint(a.clone(), rustls::NamedGroup::X25519);
            assert_eq!(store.kx_hint(&a), Some(rustls::NamedGroup::X25519));
            assert_eq!(store.kx_hint(&b), None);
        }
    }
}
