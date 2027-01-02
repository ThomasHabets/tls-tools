use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::{ALL_CIPHER_SUITES, ALL_KX_GROUPS, default_provider};
use rustls::pki_types::ServerName;
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, RootCertStore, SignatureScheme,
    SupportedCipherSuite,
};

use crate::{ServerVerifier, TlsVersion};

/// An algorithm combination verified by a completed full handshake.
#[derive(Clone, Copy)]
pub struct AcceptedOffer {
    /// Protocol version offered for this handshake.
    pub version: TlsVersion,
    /// Negotiated cipher suite.
    pub cipher_suite: CipherSuite,
    /// Negotiated key exchange group.
    pub key_exchange: NamedGroup,
    /// Server handshake signature scheme.
    pub signature_scheme: SignatureScheme,
}

/// Test the AWS-LC client's algorithm combinations against one TCP endpoint.
///
/// Each probe offers a single version, cipher suite, key exchange group, and
/// signature scheme. Pass trust roots to authenticate the server certificate
/// or `None` to skip certificate and hostname validation while still checking
/// the handshake signature. The timeout applies to connect, reads, and writes
/// individually. This convenience function runs probes sequentially.
///
/// Returns the accepted combinations. If none succeed, returns the last
/// handshake error, if any. Individual handshake errors are logged at debug
/// level.
pub fn probe(
    endpoint: SocketAddr,
    host: &ServerName<'static>,
    versions: &[TlsVersion],
    roots: Option<&Arc<RootCertStore>>,
    timeout: Duration,
) -> crate::Result<Vec<AcceptedOffer>> {
    collect_results(
        prepare_probes(versions, roots)
            .into_iter()
            .map(|probe| probe.run(endpoint, host, timeout)),
    )
}

/// An individual handshake probe with a fixed algorithm offer.
#[derive(Clone)]
pub struct Probe {
    offer: AcceptedOffer,
    config: Arc<ClientConfig>,
}

/// Prepare probes in reporting order without opening network connections.
///
/// Pass trust roots to authenticate the server certificate or `None` to skip
/// certificate and hostname validation while still checking handshake signatures.
#[must_use]
pub fn prepare_probes(versions: &[TlsVersion], roots: Option<&Arc<RootCertStore>>) -> Vec<Probe> {
    let provider = default_provider();
    let signatures = provider.signature_verification_algorithms.mapping;
    let mut probes = Vec::new();
    for &version in versions {
        let protocol = version.rustls();
        for &suite in ALL_CIPHER_SUITES
            .iter()
            .filter(|suite| suite.version() == protocol)
        {
            for &group in ALL_KX_GROUPS
                .iter()
                .filter(|group| group.usable_for_version(protocol.version))
            {
                for signature in signatures {
                    let mut provider = provider.clone();
                    provider.cipher_suites = vec![suite];
                    provider.kx_groups = vec![group];
                    // Restrict handshake signatures while keeping all chain
                    // signature verification algorithms available.
                    provider.signature_verification_algorithms.mapping =
                        std::slice::from_ref(signature);
                    let provider = Arc::new(provider);
                    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider));
                    let Ok(builder) = builder.with_protocol_versions(&[protocol]) else {
                        // rustls rejects incompatible cipher suite/group pairs.
                        continue;
                    };
                    let mut config = match roots {
                        Some(roots) => builder.with_root_certificates(Arc::clone(roots)),
                        None => builder
                            .dangerous()
                            .with_custom_certificate_verifier(Arc::new(
                                ServerVerifier::new()
                                    .with_provider(provider)
                                    .with_hostname_verification(false),
                            )),
                    }
                    .with_no_client_auth();
                    config.resumption = Resumption::disabled();

                    let offer = AcceptedOffer {
                        version,
                        cipher_suite: suite.suite(),
                        key_exchange: group.name(),
                        signature_scheme: signature.0,
                    };
                    probes.push(Probe {
                        offer,
                        config: Arc::new(config),
                    });
                }
            }
        }
    }

    probes
}

/// Collect accepted offers in input order. Return the last handshake error
/// if none succeed, or propagate an error that prevented a probe from running.
pub fn collect_results(
    results: impl IntoIterator<Item = crate::Result<ProbeOutcome>>,
) -> crate::Result<Vec<AcceptedOffer>> {
    let mut accepted = Vec::new();
    let mut last_error = None;
    for result in results {
        match result? {
            ProbeOutcome::Accepted(offer) => accepted.push(offer),
            ProbeOutcome::HandshakeError(err) => last_error = Some(err),
            ProbeOutcome::DifferentGroup => {}
        }
    }
    if accepted.is_empty()
        && let Some(err) = last_error
    {
        return Err(err.into());
    }
    Ok(accepted)
}

/// The result of attempting a handshake with a fixed algorithm offer.
pub enum ProbeOutcome {
    /// The handshake completed with the offered algorithms.
    Accepted(AcceptedOffer),
    /// The handshake failed after connecting.
    HandshakeError(io::Error),
    /// The handshake completed with a different key exchange group.
    DifferentGroup,
}

impl Probe {
    /// Run the probe on a fresh TCP connection.
    ///
    /// The timeout applies separately to connecting, reading, and writing.
    pub fn run(
        self,
        endpoint: SocketAddr,
        host: &ServerName<'static>,
        timeout: Duration,
    ) -> crate::Result<ProbeOutcome> {
        let Self { offer, config } = self;
        let mut conn = ClientConnection::new(config, host.clone())?;
        let mut socket = TcpStream::connect_timeout(&endpoint, timeout)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        let result = conn.complete_io(&mut socket).map(|_| {
            conn.negotiated_key_exchange_group()
                .map(rustls::crypto::SupportedKxGroup::name)
        });
        Ok(probe_outcome(offer, result))
    }

    /// Run the probe asynchronously on a fresh TCP connection.
    ///
    /// The timeout applies separately to connecting and to the full TLS handshake.
    #[cfg(feature = "async")]
    pub async fn run_async(
        self,
        endpoint: SocketAddr,
        host: &ServerName<'static>,
        timeout: Duration,
    ) -> crate::Result<ProbeOutcome> {
        let Self { offer, config } = self;
        let socket = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(endpoint))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let connector = tokio_rustls::TlsConnector::from(config);
        let result = tokio::time::timeout(timeout, connector.connect(host.clone(), socket))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            .map(|tls| {
                tls.get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(rustls::crypto::SupportedKxGroup::name)
            });
        Ok(probe_outcome(offer, result))
    }
}

fn probe_outcome(offer: AcceptedOffer, result: io::Result<Option<NamedGroup>>) -> ProbeOutcome {
    match result {
        Ok(Some(group)) if group == offer.key_exchange => ProbeOutcome::Accepted(offer),
        Ok(_) => ProbeOutcome::DifferentGroup,
        Err(err) => {
            log::debug!(
                "{} {:?} {:?} {:?}: {err}",
                offer.version,
                offer.cipher_suite,
                offer.key_exchange,
                offer.signature_scheme
            );
            ProbeOutcome::HandshakeError(err)
        }
    }
}

type Names = BTreeSet<String>;
type SuiteOffers = BTreeMap<String, Names>;

#[derive(Default)]
struct VersionOffers {
    suites: BTreeMap<u16, SuiteOffers>,
    groups: Names,
    signatures: Names,
}

/// Write the grouped algorithm results and observed differences.
pub fn write_report(out: &mut impl Write, accepted: &[AcceptedOffer]) -> io::Result<()> {
    let mut versions = BTreeMap::<_, VersionOffers>::new();
    for offer in accepted {
        let version = versions.entry(offer.version.name()).or_default();
        let group = format!("{:?}", offer.key_exchange);
        let signature = format!("{:?}", offer.signature_scheme);
        version.groups.insert(group.clone());
        version.signatures.insert(signature.clone());
        version
            .suites
            .entry(offer.cipher_suite.into())
            .or_default()
            .entry(group)
            .or_default()
            .insert(signature);
    }

    writeln!(out, "Cipher suites")?;
    for (version, offers) in &versions {
        for suite in offers.suites.keys() {
            writeln!(out, "  {:?} ({version})", CipherSuite::from(*suite))?;
        }
    }
    writeln!(out, "Key exchange groups")?;
    let groups: BTreeSet<_> = versions
        .values()
        .flat_map(|offers| &offers.groups)
        .collect();
    for group in groups {
        writeln!(out, "  {group}")?;
    }
    writeln!(out, "Signature schemes")?;
    let signatures: BTreeSet<_> = versions
        .values()
        .flat_map(|offers| &offers.signatures)
        .collect();
    for signature in signatures {
        writeln!(out, "  {signature}")?;
    }

    writeln!(out, "Inconsistencies")?;
    let mut differences = Vec::new();
    if let (Some(tls12), Some(tls13)) = (versions.get("TLS 1.2"), versions.get("TLS 1.3")) {
        for (version, other, offers, others) in [
            ("TLS 1.2", "TLS 1.3", tls12, tls13),
            ("TLS 1.3", "TLS 1.2", tls13, tls12),
        ] {
            for name in offers
                .groups
                .difference(&others.groups)
                .chain(offers.signatures.difference(&others.signatures))
            {
                differences.push(format!(
                    "{name} succeeded in {version}, with no successful handshake in {other}"
                ));
            }
        }
    }
    for (version, offers) in &versions {
        for (suite, groups) in &offers.suites {
            describe_suite_differences(
                &mut differences,
                version,
                CipherSuite::from(*suite),
                offers,
                groups,
            );
        }
    }
    if differences.is_empty() {
        writeln!(out, "  None observed")?;
    }
    for difference in differences {
        writeln!(out, "  {difference}")?;
    }
    Ok(())
}

fn describe_suite_differences(
    differences: &mut Vec<String>,
    version: &str,
    suite: CipherSuite,
    offers: &VersionOffers,
    groups: &SuiteOffers,
) {
    for group in &offers.groups {
        if !groups.contains_key(group) {
            differences.push(format!(
                "{suite:?} ({version}) succeeded with {}, with no successful handshake using {group}",
                groups
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }

    // TLS 1.2 suites limit the handshake signature schemes.
    let mut signatures = offers.signatures.iter().collect::<BTreeSet<_>>();
    if let Some(SupportedCipherSuite::Tls12(config)) = ALL_CIPHER_SUITES
        .iter()
        .find(|config| config.suite() == suite)
    {
        let compatible: BTreeSet<_> = config.sign.iter().map(|sig| format!("{sig:?}")).collect();
        signatures.retain(|signature| compatible.contains(*signature));
    }
    for (group, accepted) in groups {
        for signature in &signatures {
            if !accepted.contains(*signature) {
                differences.push(format!(
                    "No successful handshake with {suite:?} ({version}), {group}, and {signature}"
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_algorithms_and_reports_conditional_support() {
        let tls13 = AcceptedOffer {
            version: TlsVersion::Tls13,
            cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            key_exchange: NamedGroup::X25519,
            signature_scheme: SignatureScheme::RSA_PSS_SHA256,
        };
        let offers = [
            tls13,
            tls13,
            AcceptedOffer {
                cipher_suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                key_exchange: NamedGroup::secp384r1,
                ..tls13
            },
            AcceptedOffer {
                version: TlsVersion::Tls12,
                cipher_suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                signature_scheme: SignatureScheme::ECDSA_NISTP384_SHA384,
                ..tls13
            },
        ];
        let mut output = Vec::new();
        write_report(&mut output, &offers).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("  TLS13_AES_128_GCM_SHA256 (TLS 1.3)\n"));
        assert!(output.contains("Key exchange groups\n  X25519\n  secp384r1\n"));
        assert!(output.contains("Signature schemes\n  ECDSA_NISTP384_SHA384\n  RSA_PSS_SHA256\n"));
        assert!(output.contains(
            "ECDSA_NISTP384_SHA384 succeeded in TLS 1.2, with no successful handshake in TLS 1.3"
        ));
        assert!(output.contains("TLS13_CHACHA20_POLY1305_SHA256 (TLS 1.3) succeeded with secp384r1, with no successful handshake using X25519"));
    }
}
