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
use std::net::ToSocketAddrs;
use std::sync::Arc;

#[allow(unused_imports)]
#[cfg(feature = "rayon")]
use rayon::prelude::*;

use anyhow::{Context, Result};
use clap::Parser;
use log::info;
use rustls::pki_types::ServerName;

use tls_tools::TlsVersion;
use tls_tools::cross_resume::{Inconclusive, Test, Verdict};

/// Test if a TLS session from one hostname resumes on another that needs mTLS.
#[derive(Parser)]
#[command(version, after_help = "<https://github.com/ThomasHabets/tls-tools>")]
struct Opt {
    #[command(flatten)]
    family: tls_tools::AddressFamily,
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

fn test_version(
    opt: &Opt,
    connect1: std::net::SocketAddr,
    connect2: std::net::SocketAddr,
    version: TlsVersion,
) -> Result<Test> {
    Ok(Test {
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
    })
}

#[allow(clippy::too_many_lines)]
fn main() -> Result<()> {
    let opt = Opt::parse();
    env_logger::Builder::new()
        .filter_level(opt.verbose)
        .parse_default_env()
        .init();

    let versions = opt
        .tls
        .map_or_else(|| vec![TlsVersion::Tls13, TlsVersion::Tls12], |v| vec![v]);

    let c1: Vec<_> = opt.family.filter(&opt.connect).to_socket_addrs()?.collect();
    let c2 = match opt.target_connect {
        None => c1.clone(),
        Some(ref s) => opt.family.filter(s).to_socket_addrs()?.collect(),
    };

    println!("Checking all resolved combinations…");

    let mut tests = Vec::new();
    for version in versions {
        for connect1 in &c1 {
            for connect2 in &c2 {
                tests.push(test_version(&opt, *connect1, *connect2, version)?);
            }
        }
    }

    let pb = Arc::new(indicatif::ProgressBar::new(tests.len() as u64));

    eprintln!("Running…");

    #[cfg(feature = "async")]
    let res: Vec<tls_tools::Result<_>> = {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let tests: tokio::task::JoinSet<_> = tests
                .into_iter()
                .map(|test| {
                    let pb = Arc::clone(&pb);
                    async move {
                        let r = test.run_async().await;
                        pb.inc(1);
                        Ok((test, r?))
                    }
                })
                .collect();
            tests.join_all().await
        })
    };

    #[cfg(not(feature = "async"))]
    let res: Vec<tls_tools::Result<_>> = {
        #[cfg(not(feature = "rayon"))]
        let tests = tests.into_iter();
        #[cfg(feature = "rayon")]
        let tests = tests.into_par_iter();

        tests
            .map(|test| {
                let r = test.run();
                pb.inc(1);
                Ok((test, r?))
            })
            .collect()
    };

    let mut errors = 0;
    let mut ok = 0;
    let mut inconclusive = 0;
    let mut vulnerable = 0;
    for r in res {
        let (test, (verdict, l)) = match r {
            Ok(v) => v,
            Err(e) => {
                log::warn!("Error: {e}");
                errors += 1;
                continue;
            }
        };

        if !verdict.is_ok() {
            log::debug!("{l}");
        }
        let version = test.version;
        let connect1 = test.connect1;
        let connect2 = test.connect2;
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
    pb.finish_with_message("Done");

    println!(
        "Total: {}\nOK: {ok}\nInconclusive: {inconclusive}\nVulnerable: {vulnerable}\nErrors: {errors}",
        errors + ok + inconclusive + vulnerable
    );
    let exit = if vulnerable > 0 {
        1
    } else if inconclusive > 0 {
        2
    } else if errors > 0 {
        3
    } else {
        0
    };
    std::process::exit(exit);
}
