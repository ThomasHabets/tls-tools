//! Run the cross-resume check against local servers.
//!
//! The server guards one SNI with a mandatory client certificate, and lets
//! anyone into another. Both share ticket keys.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{Acceptor, ProducesTickets, WebPkiClientVerifier};
use tls_tools::TlsVersion;
use tls_tools::cross_resume::{Test, Verdict};

/// SNI that anyone can connect to, and get a ticket from.
const OPEN: &str = "open.example";

/// SNI that requires a client certificate.
const PROTECTED: &str = "protected.example";

const TIMEOUT: Duration = Duration::from_secs(5);

/// Ticketer that makes any ticket look like it was issued for `sni`.
///
/// rustls refuses to resume a session under another SNI than the one it was
/// created for. Vulnerable servers have no such check, so defeat it by
/// rewriting the SNI stored in the ticket.
#[derive(Debug)]
struct SniBlindTicketer {
    inner: Arc<dyn ProducesTickets>,
    sni: String,
}

impl ProducesTickets for SniBlindTicketer {
    fn enabled(&self) -> bool {
        self.inner.enabled()
    }
    fn lifetime(&self) -> u32 {
        self.inner.lifetime()
    }
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        self.inner.encrypt(plain)
    }
    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        let plain = self.inner.decrypt(cipher)?;
        // rustls session state starts with an optional SNI: a presence byte,
        // then if present a length byte and the name.
        let rest = match *plain.first()? {
            0 => &plain[1..],
            1 => plain.get(2 + usize::from(*plain.get(1)?)..)?,
            _ => return None,
        };
        let mut out = vec![1, u8::try_from(self.sni.len()).ok()?];
        out.extend_from_slice(self.sni.as_bytes());
        out.extend_from_slice(rest);
        Some(out)
    }
}

/// How the server keeps clients without a certificate out of `PROTECTED`.
#[derive(Clone, Copy, PartialEq)]
enum Guard {
    /// Fail the handshake.
    Tls,
    /// Complete the handshake, then reply with an error. A resumed session
    /// is taken as proof of an earlier certificate.
    Http,
    /// Not at all.
    None,
}

struct Server {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    ticketer: Arc<dyn ProducesTickets>,
    /// Accept tickets no matter which SNI they were handed out for.
    sni_blind: bool,
    guard: Guard,
}

impl Server {
    /// Start a server on a local port, and return its address.
    fn spawn(sni_blind: bool, guard: Guard) -> SocketAddr {
        let generated =
            rcgen::generate_simple_self_signed(vec![OPEN.to_string(), PROTECTED.to_string()])
                .unwrap();
        let server = Arc::new(Self {
            cert: generated.cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der()).into(),
            ticketer: rustls::crypto::aws_lc_rs::Ticketer::new().unwrap(),
            sni_blind,
            guard,
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let server = server.clone();
                // Errors are expected: turning clients away is half the job.
                std::thread::spawn(move || drop(server.serve(sock.unwrap())));
            }
        });
        addr
    }

    /// Config for a connection asking for `sni`.
    fn config(&self, sni: &str) -> Arc<rustls::ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = if sni == PROTECTED && self.guard == Guard::Tls {
            // Nobody has a key for this CA, so nobody gets in.
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.cert.clone()).unwrap();
            builder.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                    .build()
                    .unwrap(),
            )
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder
            .with_single_cert(vec![self.cert.clone()], self.key.clone_key())
            .unwrap();
        config.ticketer = if self.sni_blind {
            Arc::new(SniBlindTicketer {
                inner: self.ticketer.clone(),
                sni: sni.to_string(),
            })
        } else {
            self.ticketer.clone()
        };
        Arc::new(config)
    }

    fn serve(&self, mut sock: TcpStream) -> std::io::Result<()> {
        sock.set_read_timeout(Some(TIMEOUT))?;
        sock.set_write_timeout(Some(TIMEOUT))?;

        // Choose config by SNI.
        let mut acceptor = Acceptor::default();
        let accepted = loop {
            acceptor.read_tls(&mut sock)?;
            match acceptor.accept() {
                Ok(Some(accepted)) => break accepted,
                Ok(None) => {}
                Err((e, mut alert)) => {
                    alert.write_all(&mut sock)?;
                    return Err(std::io::Error::other(e));
                }
            }
        };
        let sni = accepted
            .client_hello()
            .server_name()
            .unwrap_or_default()
            .to_string();
        let mut conn = match accepted.into_connection(self.config(&sni)) {
            Ok(conn) => conn,
            Err((e, mut alert)) => {
                alert.write_all(&mut sock)?;
                return Err(std::io::Error::other(e));
            }
        };

        while conn.is_handshaking() {
            if let Err(e) = conn.complete_io(&mut sock) {
                // Tell the client why it was turned away.
                let _ = conn.write_tls(&mut sock);
                return Err(e);
            }
        }

        // Only clients that got through the handshake get a reply.
        let mut tls = rustls::Stream::new(&mut conn, &mut sock);
        let mut request = Vec::new();
        let mut buf = [0; 1024];
        while !request.ends_with(b"\r\n\r\n") {
            match tls.read(&mut buf)? {
                0 => return Ok(()),
                n => request.extend_from_slice(&buf[..n]),
            }
        }
        let resumed = tls.conn.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
        let status = if sni == PROTECTED && self.guard == Guard::Http && !resumed {
            "400 Bad Request"
        } else {
            "200 OK"
        };
        tls.write_all(format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n{sni}\n").as_bytes())?;
        tls.conn.send_close_notify();
        tls.flush()
    }
}

/// The check of whether a session from `OPEN` gets a client into `PROTECTED`.
fn test(addr: SocketAddr, version: TlsVersion) -> Test {
    Test {
        version,
        connect1: addr,
        connect2: addr,
        sni1: ServerName::try_from(OPEN).unwrap(),
        sni2: ServerName::try_from(PROTECTED).unwrap(),
        timeout: TIMEOUT,
        // The server certificate is self signed.
        insecure: true,
        send_request: true,
        ca_file: None,
    }
}

#[test]
fn detects_server_resuming_sessions_from_other_sni() {
    let addr = Server::spawn(true, Guard::Tls);
    for version in [TlsVersion::Tls13, TlsVersion::Tls12] {
        let (verdict, log) = test(addr, version).run().unwrap();
        assert!(
            matches!(verdict, Verdict::Vulnerable),
            "{version}: {verdict:?}\n{log}"
        );
    }
}

#[test]
fn passes_server_refusing_sessions_from_other_sni() {
    let addr = Server::spawn(false, Guard::Tls);
    for version in [TlsVersion::Tls13, TlsVersion::Tls12] {
        let (verdict, log) = test(addr, version).run().unwrap();
        assert!(
            matches!(verdict, Verdict::Ok),
            "{version}: {verdict:?}\n{log}"
        );
    }
}

#[test]
fn detects_server_resuming_past_http_level_rejection() {
    let addr = Server::spawn(true, Guard::Http);
    for version in [TlsVersion::Tls13, TlsVersion::Tls12] {
        let (verdict, log) = test(addr, version).run().unwrap();
        assert!(
            matches!(verdict, Verdict::Vulnerable),
            "{version}: {verdict:?}\n{log}"
        );
    }
}

#[test]
fn passes_server_with_http_level_rejection_refusing_sessions() {
    let addr = Server::spawn(false, Guard::Http);
    for version in [TlsVersion::Tls13, TlsVersion::Tls12] {
        let (verdict, log) = test(addr, version).run().unwrap();
        assert!(
            matches!(verdict, Verdict::Ok),
            "{version}: {verdict:?}\n{log}"
        );
    }
}

#[test]
fn passes_open_server_resuming_sessions_from_other_sni() {
    let addr = Server::spawn(true, Guard::None);
    for version in [TlsVersion::Tls13, TlsVersion::Tls12] {
        let (verdict, log) = test(addr, version).run().unwrap();
        assert!(
            matches!(verdict, Verdict::Ok),
            "{version}: {verdict:?}\n{log}"
        );
    }
}

#[cfg(feature = "async")]
#[tokio::test]
async fn async_detects_server_resuming_sessions_from_other_sni() {
    let addr = Server::spawn(true, Guard::Tls);
    for version in [TlsVersion::Tls13, TlsVersion::Tls12] {
        // Spawning also checks that the future is Send.
        let (verdict, log) = tokio::spawn(async move { test(addr, version).run_async().await })
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(verdict, Verdict::Vulnerable),
            "{version}: {verdict:?}\n{log}"
        );
    }
}

#[cfg(feature = "async")]
#[tokio::test]
async fn async_passes_server_refusing_sessions_from_other_sni() {
    let addr = Server::spawn(false, Guard::Tls);
    for version in [TlsVersion::Tls13, TlsVersion::Tls12] {
        let (verdict, log) = test(addr, version).run_async().await.unwrap();
        assert!(
            matches!(verdict, Verdict::Ok),
            "{version}: {verdict:?}\n{log}"
        );
    }
}
