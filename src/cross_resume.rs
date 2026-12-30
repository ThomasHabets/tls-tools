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
    /// The target completes handshakes without a client certificate, and
    /// the resumed connection got no reply to compare with the control's.
    NoCertNeeded,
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
    /// The target resumed a session from another server name, and so let in
    /// a client it otherwise turns away, or gave it a different reply.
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
    /// First line of the server's reply, if it sent one.
    fn first_line(&self) -> Option<&[u8]> {
        match self {
            Self::Data(data) => data.split(|b| *b == b'\n').next(),
            _ => None,
        }
    }
    /// Classify the result of reading the server's reply into `buf`.
    fn from_read(read: std::io::Result<usize>, mut buf: Vec<u8>) -> Self {
        use std::io::ErrorKind;

        match read {
            Ok(0) => Self::Empty,
            Ok(n) => {
                buf.truncate(n);
                Self::Data(buf)
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Self::Idle,
            Err(e) => Self::Rejected(e),
        }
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
                let line = self.first_line().unwrap_or_default();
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
        let sent = match self.request(sni) {
            Some(request) => tls.write_all(&request),
            None => Ok(()),
        };
        let mut buf = vec![0; 4096];
        let read = sent.and_then(|()| tls.read(&mut buf));
        Ok(Attempt {
            kind,
            outcome: Outcome::from_read(read, buf),
        })
    }

    /// Async version of [`Self::handshake`].
    #[cfg(feature = "async")]
    async fn handshake_async(
        &self,
        config: Arc<rustls::ClientConfig>,
        addr: std::net::SocketAddr,
        sni: &ServerName<'static>,
    ) -> Attempt {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Connect.
        let sock = match self.deadline(tokio::net::TcpStream::connect(addr)).await {
            Ok(s) => s,
            Err(e) => {
                return Attempt {
                    kind: None,
                    outcome: Outcome::ConnectionFailed(addr, e),
                };
            }
        };

        let connector = tokio_rustls::TlsConnector::from(config);
        let mut tls = match self.deadline(connector.connect(sni.clone(), sock)).await {
            Ok(tls) => tls,
            Err(e) => {
                return Attempt {
                    kind: None,
                    outcome: Outcome::Rejected(e),
                };
            }
        };
        let kind = tls.get_ref().1.handshake_kind();

        // Reading also collects TLS 1.3 tickets, which follow the handshake.
        let sent = match self.request(sni) {
            Some(request) => {
                self.deadline(async {
                    tls.write_all(&request).await?;
                    tls.flush().await
                })
                .await
            }
            None => Ok(()),
        };
        let mut buf = vec![0; 4096];
        let read = match sent {
            Ok(()) => self.deadline(tls.read(&mut buf)).await,
            Err(e) => Err(e),
        };
        Attempt {
            kind,
            outcome: Outcome::from_read(read, buf),
        }
    }

    /// Give up on `op` after the configured timeout.
    #[cfg(feature = "async")]
    async fn deadline<T>(
        &self,
        op: impl Future<Output = std::io::Result<T>>,
    ) -> std::io::Result<T> {
        tokio::time::timeout(self.timeout, op)
            .await
            .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
    }

    /// The request to send after the handshake, if any.
    fn request(&self, sni: &ServerName) -> Option<Vec<u8>> {
        self.send_request.then(|| {
            format!(
                "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                sni.to_str()
            )
            .into_bytes()
        })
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

    /// Set up the parts of a check that don't involve talking to servers.
    fn steps(&self) -> crate::Result<Steps> {
        let store = Arc::new(TicketStore::new().with_any_name(true));
        let resuming = self.client_config(
            Resumption::store(store.clone()).tls12_resumption(Tls12Resumption::SessionIdOrTickets),
        )?;
        Ok(Steps {
            log: format!("=== {} ===\n", self.version.name()),
            store,
            sessions: 0,
            resuming,
            fresh: self.client_config(Resumption::disabled())?,
            source: format!("{:?} at {}", self.sni1, self.connect1),
            target: format!("{:?} at {}", self.sni2, self.connect2),
            control: None,
        })
    }

    /// Return the verdict and a diagnostic log for this check.
    ///
    /// # Errors
    /// Returns an error if TLS configuration, socket setup, or report formatting fails.
    pub fn run(&self) -> crate::Result<(Verdict, String)> {
        let mut steps = self.steps()?;

        // Connect to ticket SNI.
        let first = self.handshake(steps.resuming.clone(), self.connect1, &self.sni1)?;
        if let Some(verdict) = steps.acquired(first)? {
            return Ok((verdict, steps.log));
        }

        // Connect to target SNI, without session.
        let control = self.handshake(steps.fresh.clone(), self.connect2, &self.sni2)?;
        if let Some(verdict) = steps.controlled(control)? {
            return Ok((verdict, steps.log));
        }

        // Connect to target SNI, with the session from the ticket SNI.
        let resumed = self.handshake(steps.resuming.clone(), self.connect2, &self.sni2)?;
        Ok((steps.resumed(&resumed)?, steps.log))
    }

    /// Async version of [`Self::run`], for use with tokio.
    ///
    /// The timeout applies to each TCP connect, TLS handshake, request
    /// write, and response read.
    ///
    /// # Errors
    /// Returns an error if TLS configuration or report formatting fails.
    #[cfg(feature = "async")]
    pub async fn run_async(&self) -> crate::Result<(Verdict, String)> {
        let mut steps = self.steps()?;

        // Connect to ticket SNI.
        let first = self
            .handshake_async(steps.resuming.clone(), self.connect1, &self.sni1)
            .await;
        if let Some(verdict) = steps.acquired(first)? {
            return Ok((verdict, steps.log));
        }

        // Connect to target SNI, without session.
        let control = self
            .handshake_async(steps.fresh.clone(), self.connect2, &self.sni2)
            .await;
        if let Some(verdict) = steps.controlled(control)? {
            return Ok((verdict, steps.log));
        }

        // Connect to target SNI, with the session from the ticket SNI.
        let resumed = self
            .handshake_async(steps.resuming.clone(), self.connect2, &self.sni2)
            .await;
        Ok((steps.resumed(&resumed)?, steps.log))
    }
}

/// Progress of one check: everything but the talking to servers.
///
/// Feed it the result of each connection in turn. It says when a verdict is
/// reached, and keeps the diagnostic log.
struct Steps {
    log: String,
    store: Arc<TicketStore>,
    /// Sessions obtained from the ticket SNI.
    sessions: usize,
    /// Config that stores and offers sessions.
    resuming: Arc<rustls::ClientConfig>,
    /// Config that never resumes.
    fresh: Arc<rustls::ClientConfig>,
    source: String,
    target: String,
    /// What the target did without a session, to compare with.
    control: Option<Outcome>,
}

impl Steps {
    /// Take the result of connecting to the ticket SNI.
    fn acquired(&mut self, first: Attempt) -> crate::Result<Option<Verdict>> {
        use std::fmt::Write;

        writeln!(
            &mut self.log,
            "  1. Acquire session from {} without client cert:\n     {}",
            self.source, first.outcome
        )?;
        self.sessions = self.store.stored();
        writeln!(&mut self.log, "     sessions obtained: {}", self.sessions)?;
        Ok(first.kind.is_none().then(|| first.outcome.into_verdict()))
    }

    /// Take the result of connecting to the target SNI without a session.
    fn controlled(&mut self, control: Attempt) -> crate::Result<Option<Verdict>> {
        use std::fmt::Write;

        writeln!(
            &mut self.log,
            "  2. Attempt nocert&nosession connect to {}\n     {}",
            self.target, control.outcome
        )?;
        if matches!(control.outcome, Outcome::ConnectionFailed(..)) {
            return Ok(Some(control.outcome.into_verdict()));
        }
        if self.sessions == 0 {
            return Ok(Some(Verdict::Ok));
        }
        // Carry on even if the target let us in. It may just be saving its
        // refusal for the reply, like an HTTP 400.
        self.control = Some(control.outcome);
        Ok(None)
    }

    /// Take the result of connecting to the target SNI with a session.
    fn resumed(&mut self, resumed: &Attempt) -> crate::Result<Verdict> {
        use std::fmt::Write;

        writeln!(
            &mut self.log,
            "  3. Attempting to use session from {} with {}:\n     {}",
            self.source, self.target, resumed.outcome
        )?;
        writeln!(
            &mut self.log,
            "     handshake: {}",
            match resumed.kind {
                Some(kind) => format!("{kind:?}"),
                None => "not completed".into(),
            }
        )?;
        // A server that doesn't take the session is not fooled by it,
        // whatever it then makes of the full handshake.
        if resumed.kind != Some(rustls::HandshakeKind::Resumed) {
            return Ok(Verdict::Ok);
        }
        if !resumed.outcome.accepted() {
            return Ok(Verdict::Inconclusive(Inconclusive::ResumedButRejected));
        }
        // A rejected handshake is what to expect of the control. TLS 1.2
        // servers turn away clients without a certificate before it completes.
        let control = self.control.as_ref().filter(|c| c.accepted());
        let Some(control) = control else {
            return Ok(Verdict::Vulnerable);
        };

        // The target does handshakes with anyone, so resuming is no feat.
        // What matters is if the session changed what the target had to say.
        let (verdict, note) = match (control.first_line(), resumed.outcome.first_line()) {
            (_, None) => (
                Verdict::Inconclusive(Inconclusive::NoCertNeeded),
                "no reply to compare with step 2",
            ),
            (Some(before), Some(after)) if before == after => {
                (Verdict::Ok, "same reply as in step 2")
            }
            (_, Some(_)) => (Verdict::Vulnerable, "not the same reply as in step 2"),
        };
        writeln!(&mut self.log, "     {note}")?;
        Ok(verdict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steps() -> Steps {
        Test {
            version: TlsVersion::Tls13,
            connect1: ([192, 0, 2, 1], 443).into(),
            connect2: ([192, 0, 2, 2], 443).into(),
            sni1: ServerName::try_from("open.example").unwrap(),
            sni2: ServerName::try_from("protected.example").unwrap(),
            timeout: std::time::Duration::from_secs(1),
            insecure: true,
            send_request: true,
            ca_file: None,
        }
        .steps()
        .unwrap()
    }

    fn attempt(kind: rustls::HandshakeKind, outcome: Outcome) -> Attempt {
        Attempt {
            kind: Some(kind),
            outcome,
        }
    }

    use rustls::HandshakeKind::{Full, Resumed};

    fn rejected() -> Outcome {
        Outcome::Rejected(std::io::ErrorKind::ConnectionReset.into())
    }

    fn data(reply: &str) -> Outcome {
        Outcome::Data(reply.as_bytes().to_vec())
    }

    /// Verdict after the given control outcome and resumption attempt.
    fn verdict(control: Outcome, kind: rustls::HandshakeKind, outcome: Outcome) -> Verdict {
        let mut steps = steps();
        steps.sessions = 1;
        let early = steps.controlled(attempt(Full, control)).unwrap();
        assert!(early.is_none(), "{early:?}");
        steps.resumed(&attempt(kind, outcome)).unwrap()
    }

    #[test]
    fn not_resumed_is_ok_whether_or_not_accepted() {
        let denied = || data("HTTP/1.1 400 Bad Request\r\n");
        for control in [rejected, denied] {
            for outcome in [Outcome::Idle, data("HTTP/1.1 200 OK\r\n"), rejected()] {
                let got = verdict(control(), Full, outcome);
                assert!(matches!(got, Verdict::Ok), "{got:?}");
            }
        }
    }

    #[test]
    fn resumed_past_tls_rejection_is_vulnerable_only_if_accepted() {
        let got = verdict(rejected(), Resumed, Outcome::Idle);
        assert!(matches!(got, Verdict::Vulnerable), "{got:?}");
        let got = verdict(rejected(), Resumed, rejected());
        assert!(
            matches!(got, Verdict::Inconclusive(Inconclusive::ResumedButRejected)),
            "{got:?}"
        );
    }

    #[test]
    fn resumed_on_target_without_tls_rejection_compares_replies() {
        let ok = "HTTP/1.1 200 OK\r\nDate: now\r\n";
        let ok_later = "HTTP/1.1 200 OK\r\nDate: later\r\n";
        let denied = "HTTP/1.1 400 Bad Request\r\n";

        let got = verdict(data(ok), Resumed, data(ok_later));
        assert!(matches!(got, Verdict::Ok), "{got:?}");

        for control in [data(denied), Outcome::Idle, Outcome::Empty] {
            let got = verdict(control, Resumed, data(ok));
            assert!(matches!(got, Verdict::Vulnerable), "{got:?}");
        }

        for control in [data(denied), Outcome::Idle] {
            let got = verdict(control, Resumed, Outcome::Idle);
            assert!(
                matches!(got, Verdict::Inconclusive(Inconclusive::NoCertNeeded)),
                "{got:?}"
            );
        }
    }

    #[test]
    fn nothing_to_resume_is_ok() {
        let mut steps = steps();
        let verdict = steps.controlled(attempt(Full, Outcome::Idle)).unwrap();
        assert!(matches!(verdict, Some(Verdict::Ok)), "{verdict:?}");
    }
}
