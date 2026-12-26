use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::client::{Resumption, Tls12Resumption};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};

use crate::Error;
use crate::{TicketStore, TlsVersion};

struct Attempt {
    /// `None` if the handshake did not complete.
    kind: Option<rustls::HandshakeKind>,
    outcome: Outcome,
}

/// Reason a check could not reach a definitive verdict.
#[derive(Debug)]
pub enum Inconclusive {
    /// The control connection was accepted without a client certificate.
    NoCertNeeded,
    /// Resumption was rejected, but the connection was accepted.
    Rejected,
    /// The session resumed, but the connection was subsequently rejected.
    ResumedButRejected,
    /// The TCP connection failed at the given address with the supplied error.
    ConnectionFailed(std::net::SocketAddr, std::io::Error),
}

/// Classification of a single check, separate from errors running it.
#[derive(Debug)]
pub enum Verdict {
    /// The check found no evidence of unintended session acceptance.
    Ok,
    /// The observations were insufficient to classify the result.
    Inconclusive(Inconclusive),
    /// The target appeared to accept a resumed session without a client certificate.
    Vulnerable,
}

impl Verdict {
    /// Return true only for [`Verdict::Ok`].
    #[must_use]
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }
}

/// What the server did with a connection after the handshake.
enum Outcome {
    /// The server sent application data.
    Data(Vec<u8>),
    /// The server sent nothing, but kept the connection open.
    Idle,
    /// The server closed without sending data.
    Empty,
    /// The handshake failed.
    Rejected(std::io::Error),
    ConnectionFailed(std::net::SocketAddr, std::io::Error),
}

impl Outcome {
    fn accepted(&self) -> bool {
        !matches!(self, Self::Rejected(_))
    }
    fn into_verdict(self) -> Verdict {
        match self {
            Outcome::Data(_) | Outcome::Idle | Outcome::Empty | Outcome::Rejected(_) => Verdict::Ok,
            Outcome::ConnectionFailed(addr, e) => {
                Verdict::Inconclusive(Inconclusive::ConnectionFailed(addr, e))
            }
        }
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Data(data) => {
                let line = data.split(|b| *b == b'\n').next().unwrap_or_default();
                let line = String::from_utf8_lossy(&line[..line.len().min(80)]);
                write!(
                    f,
                    "accepted: {} bytes of data, starting {:?}",
                    data.len(),
                    line.trim_end()
                )
            }
            Self::Idle => write!(f, "accepted: connection left open, no data"),
            Self::Empty => write!(f, "empty server reply"),
            Self::ConnectionFailed(addr, e) => write!(f, "connection to {addr:?} failed: {e:?}"),
            Self::Rejected(why) => write!(f, "rejected: {why}"),
        }
    }
}

/// Configuration for one TLS session isolation check.
pub struct Test {
    /// TLS version used for all connections in this check.
    pub version: TlsVersion,

    /// TCP address of the source server.
    pub connect1: std::net::SocketAddr,
    /// TCP address of the target server.
    pub connect2: std::net::SocketAddr,

    /// TLS server name for the source connection.
    pub sni1: ServerName<'static>,
    /// TLS server name for target connections.
    pub sni2: ServerName<'static>,

    /// Timeout for each TCP connect, read, or write operation.
    pub timeout: std::time::Duration,
    /// Skip certificate chain and server name validation. This leaves the peer unauthenticated.
    pub insecure: bool,
    /// Whether to send an HTTP request after the TLS handshake.
    pub send_request: bool,
    /// PEM trust bundle to use instead of system roots. Ignored when `insecure` is set.
    pub ca_file: Option<std::path::PathBuf>,
}

impl Test {
    /// Handshake with `sni`, optionally send a request, and see what happens.
    fn handshake(
        &self,
        config: Arc<rustls::ClientConfig>,
        addr: std::net::SocketAddr,
        sni: &ServerName,
    ) -> crate::Result<Attempt> {
        use std::io::ErrorKind;

        // Connect.
        let mut sock = match TcpStream::connect_timeout(&addr, self.timeout) {
            Ok(s) => s,
            Err(e) => {
                return Ok(Attempt {
                    kind: None,
                    outcome: Outcome::ConnectionFailed(addr, e),
                });
            }
        };
        sock.set_read_timeout(Some(self.timeout))?;
        sock.set_write_timeout(Some(self.timeout))?;

        let mut conn = rustls::ClientConnection::new(config, sni.to_owned())?;

        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut sock) {
                return Ok(Attempt {
                    kind: None,
                    outcome: Outcome::Rejected(e),
                });
            }
        }
        let kind = conn.handshake_kind();

        // Reading also collects TLS 1.3 tickets, which follow the handshake.
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        let sent = if self.send_request {
            tls.write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                    sni.to_str()
                )
                .as_bytes(),
            )
        } else {
            Ok(())
        };
        let mut buf = vec![0; 4096];
        let outcome = match sent.and_then(|()| tls.read(&mut buf)) {
            Ok(0) => Outcome::Empty,
            Ok(n) => {
                buf.truncate(n);
                Outcome::Data(buf)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Outcome::Idle
            }
            Err(e) => Outcome::Rejected(e),
        };
        Ok(Attempt { kind, outcome })
    }

    fn client_config(&self, resumption: Resumption) -> crate::Result<Arc<rustls::ClientConfig>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[self.version.rustls()])?;
        let builder = if self.insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(
                    crate::ServerVerifier::new()
                        .with_provider(provider)
                        .with_hostname_verification(false),
                ))
        } else {
            let mut roots = rustls::RootCertStore::empty();
            if let Some(path) = &self.ca_file {
                let bundle_error = |source| Error::CaBundle {
                    path: path.clone(),
                    source,
                };
                for cert in CertificateDer::pem_file_iter(path).map_err(bundle_error)? {
                    roots.add(cert.map_err(bundle_error)?)?;
                }
            } else {
                roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            }
            if roots.is_empty() {
                return Err(Error::NoTrustRoots);
            }
            builder.with_root_certificates(roots)
        };
        // Never a client certificate: getting in without one is the point.
        let mut config = builder.with_no_client_auth();
        config.resumption = resumption;
        Ok(Arc::new(config))
    }

    /// Return the verdict and a diagnostic log for this check.
    ///
    /// # Errors
    /// Returns an error if TLS configuration, socket setup, or report formatting fails.
    pub fn run(&self) -> crate::Result<(Verdict, String)> {
        use std::fmt::Write;

        let mut log = String::new();
        let store = Arc::new(TicketStore::new().with_any_name(true));
        let resuming = self.client_config(
            Resumption::store(store.clone()).tls12_resumption(Tls12Resumption::SessionIdOrTickets),
        )?;
        let fresh = self.client_config(Resumption::disabled())?;

        let source = format!("{:?} at {}", self.sni1, self.connect1);
        let target = format!("{:?} at {}", self.sni2, self.connect2);

        // Connect to ticket SNI.
        writeln!(&mut log, "=== {} ===", self.version.name())?;
        let first = self.handshake(resuming.clone(), self.connect1, &self.sni1)?;
        writeln!(
            &mut log,
            "  1. Acquire session from {source} without client cert:\n     {}",
            first.outcome
        )?;
        let sessions = store.stored();
        writeln!(&mut log, "     sessions obtained: {sessions}")?;
        if first.kind.is_none() {
            return Ok((first.outcome.into_verdict(), log));
        }

        // Connect to target SNI, without session.
        let control = self.handshake(fresh, self.connect2, &self.sni2)?;
        writeln!(
            &mut log,
            "  2. Attempt nocert&nosession connect to {target}\n     {}",
            control.outcome
        )?;
        // A rejected handshake is the expected result here. TLS 1.2 servers
        // turn away clients without a certificate before it completes.
        if matches!(control.outcome, Outcome::ConnectionFailed(..)) {
            return Ok((control.outcome.into_verdict(), log));
        }
        if control.outcome.accepted() {
            return Ok((Verdict::Inconclusive(Inconclusive::NoCertNeeded), log));
        }

        if sessions == 0 {
            return Ok((Verdict::Ok, log));
        }
        let resumed = self.handshake(resuming, self.connect2, &self.sni2)?;
        let was_resumed = resumed.kind == Some(rustls::HandshakeKind::Resumed);
        writeln!(
            &mut log,
            "  3. Attempting to use session from {source} with {target}:\n     {}",
            resumed.outcome
        )?;
        writeln!(
            &mut log,
            "     handshake: {}",
            match resumed.kind {
                Some(kind) => format!("{kind:?}"),
                None => "not completed".into(),
            }
        )?;
        Ok((
            match (was_resumed, resumed.outcome.accepted()) {
                (true, true) => Verdict::Vulnerable,
                (true, false) => Verdict::Inconclusive(Inconclusive::ResumedButRejected),
                (false, true) => Verdict::Inconclusive(Inconclusive::Rejected),
                (false, false) => Verdict::Ok,
            },
            log,
        ))
    }
}
