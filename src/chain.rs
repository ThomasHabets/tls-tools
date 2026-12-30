use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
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
    /// Subject alternative names with type labels, in certificate order.
    pub san: Vec<String>,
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

fn format_san(name: &GeneralName<'_>) -> String {
    match name {
        GeneralName::DNSName(s) => format!("DNS:{s}"),
        GeneralName::RFC822Name(s) => format!("email:{s}"),
        GeneralName::URI(s) => format!("URI:{s}"),
        GeneralName::IPAddress(bytes) => match **bytes {
            [a, b, c, d] => format!("IP:{}", std::net::Ipv4Addr::new(a, b, c, d)),
            _ => <[u8; 16]>::try_from(*bytes).map_or_else(
                |_| name.to_string(),
                |octets| format!("IP:{}", std::net::Ipv6Addr::from(octets)),
            ),
        },
        _ => name.to_string(),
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
        san: cert
            .subject_alternative_name()
            .map_err(|e| Error::InvalidCertificate {
                index,
                reason: e.to_string(),
            })?
            .map_or_else(Vec::new, |ext| {
                ext.value.general_names.iter().map(format_san).collect()
            }),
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
    inspect_with_algorithms(name, endpoint, threshold, &[])
}

/// The outcome of inspecting a single resolved address.
pub type Inspection = (SocketAddr, Result<Vec<Certificate>>);

/// Call [`inspect`] once per distinct address in resolver order, preserving
/// the TLS server name. Pass `("example.com", 443)` as the endpoint to
/// inspect all addresses for example.com on port 443.
///
/// Resolution errors fail the call. Individual connection and handshake
/// errors stay with their address so later addresses are still inspected.
pub fn inspect_all(
    name: ServerName<'static>,
    endpoint: impl ToSocketAddrs,
    threshold: Duration,
) -> Result<Vec<Inspection>> {
    inspect_all_with_algorithms(name, endpoint, threshold, &[])
}

/// Like [`inspect_all`] with the signature families from [`inspect_with_algorithms`].
pub fn inspect_all_with_algorithms(
    name: ServerName<'static>,
    endpoint: impl ToSocketAddrs,
    threshold: Duration,
    algorithms: &[PublicKeyAlgorithm],
) -> Result<Vec<Inspection>> {
    let mut seen = std::collections::HashSet::new();
    Ok(endpoint
        .to_socket_addrs()?
        .filter(|addr| seen.insert(*addr))
        .map(move |addr| {
            (
                addr,
                inspect_with_algorithms(name.clone(), addr, threshold, algorithms),
            )
        })
        .collect())
}

/// Public key families advertised in the TLS signature algorithms extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum PublicKeyAlgorithm {
    /// RSA-PSS and RSA PKCS#1.
    Rsa,
    /// ECDSA on supported NIST curves.
    Ecdsa,
    /// Ed25519.
    Ed25519,
    /// ML-DSA at all supported security levels.
    #[value(name = "ml-dsa")]
    MlDsa,
}

impl PublicKeyAlgorithm {
    fn supports(self, scheme: rustls::SignatureScheme) -> bool {
        use rustls::SignatureScheme as S;
        match self {
            Self::Rsa => matches!(
                scheme,
                S::RSA_PSS_SHA256
                    | S::RSA_PSS_SHA384
                    | S::RSA_PSS_SHA512
                    | S::RSA_PKCS1_SHA256
                    | S::RSA_PKCS1_SHA384
                    | S::RSA_PKCS1_SHA512
            ),
            Self::Ecdsa => matches!(
                scheme,
                S::ECDSA_NISTP256_SHA256 | S::ECDSA_NISTP384_SHA384 | S::ECDSA_NISTP521_SHA512
            ),
            Self::Ed25519 => scheme == S::ED25519,
            Self::MlDsa => matches!(scheme, S::ML_DSA_44 | S::ML_DSA_65 | S::ML_DSA_87),
        }
    }
}

/// Endpoint, advertised family and outcome of a single handshake.
pub type AlgorithmInspection = (SocketAddr, PublicKeyAlgorithm, Result<Vec<Certificate>>);

/// Inspect with one advertised family per connection. Empty selects every
/// family. Pin the first reachable TCP address unless all addresses are requested.
/// As with [`inspect`], trust and hostname checks are disabled.
pub fn inspect_each_algorithm(
    name: &ServerName<'_>,
    endpoint: impl ToSocketAddrs,
    threshold: Duration,
    algorithms: &[PublicKeyAlgorithm],
    all_addresses: bool,
) -> Result<Vec<AlgorithmInspection>> {
    use clap::ValueEnum;
    let mut families = Vec::new();
    for &family in if algorithms.is_empty() {
        PublicKeyAlgorithm::value_variants()
    } else {
        algorithms
    } {
        if !families.contains(&family) {
            families.push(family);
        }
    }
    // Reuse the first socket so selecting a reachable address costs no extra connection.
    let (addresses, mut first) = if all_addresses {
        let mut seen = std::collections::HashSet::new();
        (
            endpoint
                .to_socket_addrs()?
                .filter(|a| seen.insert(*a))
                .collect::<Vec<_>>(),
            None,
        )
    } else {
        let socket = TcpStream::connect(endpoint)?;
        (vec![socket.peer_addr()?], Some(socket))
    };
    let mut results = Vec::new();
    for addr in addresses {
        for &family in &families {
            let result = first
                .take()
                .map_or_else(|| TcpStream::connect(addr), Ok)
                .map_err(Error::from)
                .and_then(|socket| inspect_stream(name.to_owned(), socket, threshold, &[family]));
            results.push((addr, family, result));
        }
    }
    Ok(results)
}

/// Like [`inspect`], advertising only the selected signature families.
/// An empty slice preserves the provider defaults.
pub fn inspect_with_algorithms(
    name: ServerName<'static>,
    endpoint: impl ToSocketAddrs,
    threshold: Duration,
    algorithms: &[PublicKeyAlgorithm],
) -> Result<Vec<Certificate>> {
    inspect_stream(name, TcpStream::connect(endpoint)?, threshold, algorithms)
}

fn inspect_stream(
    name: ServerName<'static>,
    mut stream: TcpStream,
    threshold: Duration,
    algorithms: &[PublicKeyAlgorithm],
) -> Result<Vec<Certificate>> {
    let mut verifier = ServerVerifier::new().with_hostname_verification(false);
    if !algorithms.is_empty() {
        let mut schemes = verifier
            .provider
            .signature_verification_algorithms
            .supported_schemes();
        schemes.retain(|scheme| algorithms.iter().any(|a| a.supports(*scheme)));
        verifier.advertised_schemes = Some(schemes);
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&verifier.provider))
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name)?;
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
    fn subject_alternative_names() {
        let generated = rcgen::generate_simple_self_signed(vec![
            "*.example.org".into(),
            "192.0.2.1".into(),
            "2001:db8::1".into(),
        ])
        .unwrap();
        let cert = describe(generated.cert.der(), 1, 0, Duration::ZERO).unwrap();
        assert_eq!(
            cert.san,
            ["DNS:*.example.org", "IP:192.0.2.1", "IP:2001:db8::1"]
        );
    }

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
    fn inspect_all_continues_after_failure() {
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let second = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = first.local_addr().unwrap();
        let b = second.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for listener in [first, second] {
                drop(listener.accept().unwrap());
                drop(listener);
            }
        });
        let results = inspect_all(
            ServerName::try_from("localhost").unwrap(),
            &[a, a, b][..],
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, a);
        assert_eq!(results[1].0, b);
        assert!(results.iter().all(|(_, result)| result.is_err()));
        server.join().unwrap();
    }

    #[test]
    fn each_hello_advertises_one_family() {
        use PublicKeyAlgorithm::{Ecdsa, Rsa};
        use clap::ValueEnum;
        for (requested, expected, all) in [
            (vec![], PublicKeyAlgorithm::value_variants().to_vec(), false),
            (vec![Ecdsa, Rsa, Ecdsa], vec![Ecdsa, Rsa], true),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let families = expected.clone();
            let server = std::thread::spawn(move || {
                for family in families {
                    let (mut socket, _) = listener.accept().unwrap();
                    let mut acceptor = rustls::server::Acceptor::default();
                    loop {
                        assert_ne!(acceptor.read_tls(&mut socket).unwrap(), 0);
                        if let Some(accepted) = acceptor.accept().unwrap() {
                            let hello = accepted.client_hello();
                            let schemes = hello.signature_schemes();
                            assert_ne!(schemes, []);
                            assert!(schemes.iter().all(|s| family.supports(*s)));
                            break;
                        }
                    }
                }
            });
            let results = inspect_each_algorithm(
                &ServerName::try_from("localhost").unwrap(),
                &[addr, addr][..],
                Duration::ZERO,
                &requested,
                all,
            )
            .unwrap();
            assert_eq!(results.len(), expected.len());
            for ((endpoint, family, result), wanted) in results.into_iter().zip(expected) {
                assert_eq!(endpoint, addr);
                assert_eq!(family, wanted);
                assert!(result.is_err());
            }
            server.join().unwrap();
        }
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
            let mut acceptor = rustls::server::Acceptor::default();
            let accepted = loop {
                assert_ne!(acceptor.read_tls(&mut socket).unwrap(), 0);
                if let Some(accepted) = acceptor.accept().unwrap() {
                    break accepted;
                }
            };
            let hello = accepted.client_hello();
            let schemes = hello.signature_schemes();
            assert_eq!(schemes.len(), 4);
            assert!(schemes.contains(&rustls::SignatureScheme::ED25519));
            assert!(
                schemes
                    .iter()
                    .all(|s| PublicKeyAlgorithm::Ecdsa.supports(*s)
                        || *s == rustls::SignatureScheme::ED25519)
            );
            let mut conn = accepted.into_connection(Arc::new(config)).unwrap();
            conn.complete_io(&mut socket).unwrap();
        });
        let chain = inspect_with_algorithms(
            ServerName::try_from("localhost").unwrap(),
            endpoint,
            Duration::ZERO,
            &[PublicKeyAlgorithm::Ecdsa, PublicKeyAlgorithm::Ed25519],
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
