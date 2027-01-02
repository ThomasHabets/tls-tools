use std::io::{self, Write};
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use indicatif::{ProgressBar, ProgressStyle};
#[cfg(all(not(feature = "async"), feature = "rayon"))]
use rayon::prelude::*;
use rustls::pki_types::ServerName;
use tls_tools::{AddressFamily, TlsVersion, offer};

#[derive(Parser)]
#[command(
    version,
    about = "List TLS algorithms accepted by a server",
    after_help = "Project URL: https://github.com/ThomasHabets/tls-tools"
)]
struct Opt {
    #[command(flatten)]
    family: AddressFamily,

    #[arg(short, default_value_t = 443)]
    port: u16,

    /// Connect to this host:port while keeping the target as the TLS server name.
    #[arg(long)]
    endpoint: Option<String>,

    /// Probe only this TLS version.
    #[arg(long, value_enum)]
    tls_version: Option<TlsVersion>,

    /// Skip certificate and hostname validation.
    #[arg(long)]
    insecure: bool,

    /// Timeout in seconds for TCP connect and each blocking read or write.
    ///
    /// Async builds apply the timeout to TCP connect and the full TLS handshake.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
    timeout: u64,

    /// Target hostname or IP address, excluding the port.
    target: String,
}

fn main() -> Result<()> {
    let opt = Opt::parse();
    env_logger::init();
    let target = ServerName::try_from(opt.target.clone())?;
    let endpoint = match opt.endpoint {
        Some(endpoint) => opt.family.filter(endpoint).to_socket_addrs()?.next(),
        None => opt
            .family
            .filter((opt.target, opt.port))
            .to_socket_addrs()?
            .next(),
    }
    .context("no addresses resolved")?;
    let roots = (!opt.insecure).then(|| {
        Arc::new(rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    });
    let all_versions = [TlsVersion::Tls12, TlsVersion::Tls13];
    let versions = opt
        .tls_version
        .as_ref()
        .map_or(&all_versions[..], std::slice::from_ref);
    let probes = offer::prepare_probes(versions, roots.as_ref());
    let progress = ProgressBar::new(probes.len() as u64).with_style(ProgressStyle::with_template(
        "Probing TLS [{wide_bar}] {pos}/{len} ({eta})",
    )?);
    progress.tick();
    let timeout = Duration::from_secs(opt.timeout);

    #[cfg(feature = "async")]
    let accepted = tokio::runtime::Runtime::new()
        .context("creating async runtime")?
        .block_on(run_async(probes, endpoint, &target, timeout, &progress));

    #[cfg(not(feature = "async"))]
    let accepted = {
        #[cfg(feature = "rayon")]
        let probes = probes.into_par_iter();
        #[cfg(not(feature = "rayon"))]
        let probes = probes.into_iter();

        let results = probes.map(|probe| {
            let result = probe.run(endpoint, &target, timeout);
            progress.inc(1);
            result
        });
        #[cfg(feature = "rayon")]
        let results = results.collect::<Vec<_>>();

        offer::collect_results(results)
    };

    progress.finish_and_clear();
    let accepted = accepted.with_context(|| format!("probing {endpoint}"))?;

    let mut output = io::stdout().lock();
    writeln!(output, "Endpoint: {endpoint}")?;
    offer::write_report(&mut output, &accepted)?;
    Ok(())
}

#[cfg(feature = "async")]
async fn run_async(
    probes: Vec<offer::Probe>,
    endpoint: std::net::SocketAddr,
    target: &ServerName<'static>,
    timeout: Duration,
    progress: &ProgressBar,
) -> Result<Vec<offer::AcceptedOffer>> {
    let mut results = Vec::with_capacity(probes.len());
    let mut tasks: tokio::task::JoinSet<_> = probes
        .into_iter()
        .enumerate()
        .map(|(index, probe)| {
            let target = target.clone();
            async move { (index, probe.run_async(endpoint, &target, timeout).await) }
        })
        .collect();
    while let Some(result) = tasks.join_next().await {
        progress.inc(1);
        results.push(result?);
    }
    // JoinSet yields in completion order. Preserve the original order for
    // error selection and reporting, as in the synchronous path.
    results.sort_unstable_by_key(|(index, _)| *index);
    Ok(offer::collect_results(
        results.into_iter().map(|(_, result)| result),
    )?)
}
