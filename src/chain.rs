use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use x509_parser::objects::{oid_registry, oid2sn};
use x509_parser::oid_registry::Oid;
use x509_parser::prelude::*;

use crate::{Error, Result, ServerVerifier};

/// Details of one server-supplied certificate.
#[derive(Debug, serde::Serialize)]
pub struct Certificate {
    /// Subject distinguished name.
    pub subject: String,
    /// Issuer distinguished name.
    pub issuer: String,
    /// Hexadecimal serial number.
    pub serial: String,
    /// Subject public key algorithm and named curve if available.
    pub public_key: String,
    /// Algorithm used by the issuer to sign the certificate.
    pub signature: String,
    /// Start of validity in UTC.
    pub not_before: String,
    /// End of validity in UTC.
    pub not_after: String,
    /// Negative for expired certificates.
    pub seconds_remaining: i64,
    /// Validity warning, if applicable.
    pub warning: Option<&'static str>,
}

fn algorithm(oid: &Oid<'_>) -> String {
    oid2sn(oid, oid_registry()).map_or_else(|_| oid.to_id_string(), str::to_owned)
}

fn warning(before: i64, after: i64, now: i64, threshold: Duration) -> Option<&'static str> {
    if now > after {
        Some("expired")
    } else if now < before {
        Some("not yet valid")
    } else if Duration::from_secs(after.abs_diff(now)) < threshold {
        Some("expires soon")
    } else {
        None
    }
}

fn describe(der: &[u8], index: usize, now: i64, threshold: Duration) -> Result<Certificate> {
    let (rest, cert) = parse_x509_certificate(der).map_err(|e| Error::InvalidCertificate {
        index,
        reason: e.to_string(),
    })?;
    if !rest.is_empty() {
        return Err(Error::InvalidCertificate {
            index,
            reason: "trailing data".into(),
        });
    }
    let key = &cert.public_key().algorithm;
    let mut public_key = algorithm(&key.algorithm);
    if key.algorithm == x509_parser::oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY
        && let Some(curve) = key.parameters.as_ref().and_then(|p| p.as_oid().ok())
    {
        public_key = format!("{public_key} ({})", algorithm(&curve));
    } else if let Ok(x509_parser::public_key::PublicKey::RSA(rsa)) = cert.public_key().parsed() {
        public_key = format!("{public_key} ({} bits)", rsa.key_size());
    }
    let validity = cert.validity();
    let after = validity.not_after.timestamp();
    Ok(Certificate {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial: cert.raw_serial_as_string(),
        public_key,
        signature: algorithm(&cert.signature_algorithm.algorithm),
        not_before: validity.not_before.to_string(),
        not_after: validity.not_after.to_string(),
        seconds_remaining: after - now,
        warning: warning(validity.not_before.timestamp(), after, now, threshold),
    })
}

/// Perform a fresh TLS handshake and inspect the chain in wire order, leaf first.
/// Checks handshake signatures but deliberately skips trust and hostname checks
/// so misconfigured servers can be inspected. Sends no application data.
pub fn inspect(
    name: ServerName<'static>,
    endpoint: impl ToSocketAddrs,
    threshold: Duration,
) -> Result<Vec<Certificate>> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(
        ServerVerifier::new().with_hostname_verification(false),
    ))
    .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name)?;
    let mut stream = TcpStream::connect(endpoint)?;
    conn.complete_io(&mut stream)?;
    let now = ASN1Time::now().timestamp();
    conn.peer_certificates()
        .filter(|chain| !chain.is_empty())
        .ok_or(Error::MissingHandshakeField("peer certificates"))?
        .iter()
        .enumerate()
        .map(|(i, cert)| describe(cert, i + 1, now, threshold))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity_boundaries() {
        let check = |now| warning(10, 100, now, Duration::from_secs(20));
        assert_eq!(check(9), Some("not yet valid"));
        assert_eq!(check(10), None);
        assert_eq!(check(80), None);
        assert_eq!(check(81), Some("expires soon"));
        assert_eq!(check(101), Some("expired"));
    }

    #[test]
    fn inspects_every_presented_certificate() {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        let leaf = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let expired = params
            .self_signed(&rcgen::KeyPair::generate().unwrap())
            .unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.cert.der().clone(), expired.der().clone()],
            PrivatePkcs8KeyDer::from(leaf.signing_key.serialize_der()).into(),
        )
        .unwrap();
        config.send_tls13_tickets = 0;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
            conn.complete_io(&mut socket).unwrap();
        });
        let chain = inspect(
            ServerName::try_from("localhost").unwrap(),
            endpoint,
            Duration::ZERO,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[0].warning, None);
        assert!(chain[0].public_key.contains('('));
        assert_eq!(chain[1].warning, Some("expired"));
        assert!(chain[1].seconds_remaining < 0);
    }
}
