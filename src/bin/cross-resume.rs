//! Test whether TLS session resumption works across SNIs or endpoints.
//!
//! This should be rejected, because the two SNIs may have different TLS
//! configs, such as:
//! * Algorithms
//! * mTLS
//! * Odd ways of doing client address checks
//!
//! By default an HTTP request is sent after the handshake, both to test that
//! data goes through, and because it's needed for TLS 1.3 resumption tokens
//! to be handed out.
//!
//! ```text
//! cargo run -- \
//!     --connect 127.0.0.1:443 \
//!     --ticket-sni www.example.com \
//!     --target-sni admin.example.com
//! ```
use std::io::{Read, Write};
use std::net::TcpStream;
use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, bail};
use clap::Parser;
use log::info;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls12Resumption,
    Tls13ClientSessionValue,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};

#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
enum TlsVersion {
    #[value(name = "1.2")]
    Tls12,
    #[value(name = "1.3")]
    Tls13,
}

impl TlsVersion {
    fn name(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }

    fn rustls(self) -> &'static rustls::SupportedProtocolVersion {
        match self {
            Self::Tls12 => &rustls::version::TLS12,
            Self::Tls13 => &rustls::version::TLS13,
        }
    }
}

impl std::fmt::Display for TlsVersion {
    fn fmt(&self, w: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        write!(w, "{}", self.name())
    }
}

/// Test if a TLS session from one hostname resumes on another that needs mTLS.
#[derive(Parser)]
#[command(version, after_help = "<https://github.com/ThomasHabets/tls-tools>")]
struct Opt {
    /// Server to obtain the session from, as host:port.
    #[arg(long, value_name = "HOST:PORT")]
    connect: String,

    /// Server to try the session against, as host:port. Default: --connect.
    #[arg(long, value_name = "HOST:PORT")]
    target_connect: Option<String>,

    /// SNI of the public name, where the session is obtained.
    #[arg(long, value_name = "NAME")]
    ticket_sni: String,

    /// SNI of the name that requires a client certificate.
    #[arg(long, value_name = "NAME")]
    target_sni: String,

    /// PEM CA bundle to verify the server with. Default: system roots.
    #[arg(long, value_name = "PATH", conflicts_with = "insecure")]
    ca_file: Option<std::path::PathBuf>,

    /// Don't verify the server certificate.
    #[arg(long)]
    insecure: bool,

    /// Only test this TLS version. Default: both.
    #[arg(long, value_name = "VERSION")]
    tls: Option<TlsVersion>,

    /// Connect, handshake, and response timeout.
    // TODO: parse duration
    #[arg(long, default_value = "2000")]
    timeout_ms: u64,

    /// Send nothing after the handshake, instead of an HTTP/1.1 GET.
    #[arg(long)]
    no_request: bool,

    #[arg(short, default_value = "warn")]
    verbose: log::LevelFilter,
}

/// Session store that hands out its sessions for any server name.
#[derive(Default)]
struct AnyNameStore {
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

/// Accept any certificate, but still check that the server holds its key.
#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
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

struct Attempt {
    /// `None` if the handshake did not complete.
    kind: Option<rustls::HandshakeKind>,
    outcome: Outcome,
}

#[derive(Debug)]
enum Inconclusive {
    NoCertNeeded,
    Rejected,
    ResumedButRejected,
    ConnectionFailed(std::net::SocketAddr, std::io::Error),
}

enum Verdict {
    Ok,
    Inconclusive(Inconclusive),
    Vulnerable,
}

impl Verdict {
    fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }
}

struct Test {
    version: TlsVersion,

    connect1: std::net::SocketAddr,
    connect2: std::net::SocketAddr,

    sni1: ServerName<'static>,
    sni2: ServerName<'static>,

    timeout: std::time::Duration,
    insecure: bool,
    send_request: bool,
    ca_file: Option<std::path::PathBuf>,
}

impl Test {
    /// Handshake with `sni`, optionally send a request, and see what happens.
    fn handshake(
        &self,
        config: Arc<rustls::ClientConfig>,
        addr: std::net::SocketAddr,
        sni: &ServerName,
    ) -> Result<Attempt> {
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

    fn client_config(&self, resumption: Resumption) -> Result<Arc<rustls::ClientConfig>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[self.version.rustls()])?;
        let builder = if self.insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        } else {
            let mut roots = rustls::RootCertStore::empty();
            if let Some(path) = &self.ca_file {
                for cert in CertificateDer::pem_file_iter(path)
                    .with_context(|| format!("reading {}", path.display()))?
                {
                    roots.add(cert?)?;
                }
            } else {
                roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            }
            if roots.is_empty() {
                bail!("no CA certificates to verify the server with");
            }
            builder.with_root_certificates(roots)
        };
        // Never a client certificate: getting in without one is the point.
        let mut config = builder.with_no_client_auth();
        config.resumption = resumption;
        Ok(Arc::new(config))
    }

    fn run(&self) -> Result<(Verdict, String)> {
        use std::fmt::Write;

        let mut log = String::new();
        let store = Arc::new(AnyNameStore::default());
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
        let sessions = store.sessions();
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
        if control.kind.is_none() {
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

fn test_version(
    opt: &Opt,
    connect1: std::net::SocketAddr,
    connect2: std::net::SocketAddr,
    version: TlsVersion,
) -> Result<Verdict> {
    let (v, l) = Test {
        connect1,
        connect2,
        sni1: ServerName::try_from(opt.ticket_sni.clone())
            .context(format!("bad ticket SNI {}", opt.ticket_sni))?,
        sni2: ServerName::try_from(opt.target_sni.clone())
            .context(format!("bad target SNI {}", opt.target_sni))?,
        timeout: std::time::Duration::from_millis(opt.timeout_ms),
        version,
        insecure: opt.insecure,
        ca_file: opt.ca_file.clone(),
        send_request: !opt.no_request,
    }
    .run()?;
    if !v.is_ok() {
        log::debug!("{l}");
    }
    Ok(v)
}

fn main() -> Result<()> {
    let opt = Opt::parse();
    env_logger::Builder::new()
        .filter_level(opt.verbose)
        .parse_default_env()
        .init();

    let versions = opt
        .tls
        .map_or_else(|| vec![TlsVersion::Tls13, TlsVersion::Tls12], |v| vec![v]);

    let mut ok = 0;
    let mut inconclusive = 0;
    let mut vulnerable = 0;

    let c1: Vec<_> = opt.connect.to_socket_addrs()?.collect();
    let c2 = match opt.target_connect {
        None => c1.clone(),
        Some(ref s) => s.to_socket_addrs()?.collect(),
    };
    println!("Checking all resolved combinations…");
    let pb = indicatif::ProgressBar::new(
        c1.len()
            .checked_mul(c2.len())
            .and_then(|v| v.checked_mul(versions.len()))
            .expect("cartesian overflow") as u64,
    );

    for version in versions {
        for connect1 in &c1 {
            for connect2 in &c2 {
                let verdict = test_version(&opt, *connect1, *connect2, version)?;
                match verdict {
                    Verdict::Ok => {
                        ok += 1;
                        info!(
                            "{version} {connect1} {connect2} => OK: the session was not resumed, and the connection was rejected"
                        );
                    }
                    Verdict::Inconclusive(Inconclusive::ResumedButRejected) => {
                        inconclusive += 1;
                        info!(
                            "{version} {connect1} {connect2}  => INCONCLUSIVE: session resumed on the target, but the connection was then rejected"
                        );
                    }
                    Verdict::Inconclusive(Inconclusive::Rejected) => {
                        inconclusive += 1;
                        info!(
                            "{version} {connect1} {connect2}  => INCONCLUSIVE: not resumed, yet accepted without a client certificate, unlike step 2"
                        );
                    }
                    Verdict::Inconclusive(Inconclusive::ConnectionFailed(addr, ref error)) => {
                        inconclusive += 1;
                        info!(
                            "{version} {connect1} {connect2}  => INCONCLUSIVE: ConnectionFailed({addr:?}, {error:?})"
                        );
                    }
                    Verdict::Inconclusive(ref other) => {
                        inconclusive += 1;
                        info!("{version} {connect1} {connect2}  => INCONCLUSIVE: {other:?}");
                    }
                    Verdict::Vulnerable => {
                        vulnerable += 1;
                        info!(
                            "{version} {connect1} {connect2}  => VULNERABLE: session resumed on the target, mTLS bypassed"
                        );
                    }
                }
                pb.inc(1);
            }
        }
    }
    pb.finish_with_message("Done");

    println!(
        "Total: {}\nOK: {ok}\nInconclusive: {inconclusive}\nVulnerable: {vulnerable}",
        ok + inconclusive + vulnerable
    );
    let exit = if vulnerable > 0 {
        1
    } else if inconclusive > 0 {
        2
    } else {
        0
    };
    std::process::exit(exit);
}
