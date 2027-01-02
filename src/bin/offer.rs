use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::net::{SocketAddr, ToSocketAddrs};
use std::num::NonZeroUsize;
use std::process::ExitCode;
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

    /// Probe every distinct resolved address and group identical reports.
    #[arg(long)]
    all: bool,

    /// Maximum number of active probe connections across all endpoints.
    #[arg(long, default_value = "100")]
    concurrency: NonZeroUsize,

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

fn main() -> Result<ExitCode> {
    let opt = Opt::parse();
    env_logger::init();
    match &opt.endpoint {
        Some(endpoint) => run(&opt, endpoint),
        None => run(&opt, (opt.target.as_str(), opt.port)),
    }
}

type Report = Result<Vec<u8>, String>;

fn run(opt: &Opt, endpoint: impl ToSocketAddrs) -> Result<ExitCode> {
    let target = ServerName::try_from(opt.target.clone())?;
    let mut endpoints: Vec<_> = opt.family.filter(endpoint).to_socket_addrs()?.collect();
    if opt.all {
        let mut seen = HashSet::new();
        endpoints.retain(|addr| seen.insert(*addr));
    } else {
        endpoints.truncate(1);
    }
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
    let style = ProgressStyle::with_template("Probing TLS [{wide_bar}] {pos}/{len} ({eta})")?;
    let timeout = Duration::from_secs(opt.timeout);
    let probes = offer::prepare_probes(versions, roots.as_ref());
    let progress = ProgressBar::new((probes.len() * endpoints.len()) as u64).with_style(style);
    progress.tick();

    #[cfg(feature = "async")]
    let results = tokio::runtime::Runtime::new()
        .context("creating async runtime")?
        .block_on(run_async(
            &probes,
            &endpoints,
            &target,
            timeout,
            &progress,
            opt.concurrency.get(),
        ))?;

    #[cfg(all(not(feature = "async"), feature = "rayon"))]
    let results = {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(opt.concurrency.get().min(rayon::current_num_threads()))
            .build()
            .context("creating probe thread pool")?;
        let jobs: Vec<_> = jobs(&probes, &endpoints).collect();
        let results = pool.install(|| {
            jobs.into_par_iter()
                .map(|(probe, endpoint)| {
                    let result = probe.run(endpoint, &target, timeout);
                    progress.inc(1);
                    result
                })
                .collect()
        });
        collect_batch(results, endpoints.len())
    };

    #[cfg(not(any(feature = "async", feature = "rayon")))]
    let results: Vec<Accepted> = endpoints
        .iter()
        .map(|&endpoint| {
            offer::collect_results(probes.iter().cloned().map(|probe| {
                let result = probe.run(endpoint, &target, timeout);
                progress.inc(1);
                result
            }))
        })
        .collect::<Vec<_>>();

    progress.finish_and_clear();
    write_results(opt.all, endpoints.into_iter().zip(results))
}

fn write_results(
    all: bool,
    results: impl IntoIterator<Item = (SocketAddr, Accepted)>,
) -> Result<ExitCode> {
    let mut indices = HashMap::new();
    let mut groups: Vec<(Vec<SocketAddr>, Report)> = Vec::new();
    for (endpoint, accepted) in results {
        if !all {
            let accepted = accepted.with_context(|| format!("probing {endpoint}"))?;
            let mut output = io::stdout().lock();
            writeln!(output, "Endpoint: {endpoint}")?;
            offer::write_report(&mut output, &accepted)?;
            return Ok(ExitCode::SUCCESS);
        }

        let report = match accepted {
            Ok(accepted) => {
                let mut report = Vec::new();
                offer::write_report(&mut report, &accepted)?;
                Ok(report)
            }
            Err(err) => Err(err.to_string()),
        };
        let index = *indices.entry(report.clone()).or_insert_with(|| {
            groups.push((Vec::new(), report));
            groups.len() - 1
        });
        groups[index].0.push(endpoint);
    }

    let mut exit = ExitCode::SUCCESS;
    let mut output = io::stdout().lock();
    for (endpoints, report) in groups {
        for endpoint in endpoints {
            writeln!(output, "Endpoint: {endpoint}")?;
        }
        match report {
            Ok(report) => output.write_all(&report)?,
            Err(err) => {
                writeln!(output, "  Error: {err}")?;
                exit = ExitCode::FAILURE;
            }
        }
        writeln!(output)?;
    }
    Ok(exit)
}

// Interleave endpoints so each gets work early in the shared batch.
#[cfg(any(feature = "async", feature = "rayon"))]
fn jobs<'a>(
    probes: &'a [offer::Probe],
    endpoints: &'a [SocketAddr],
) -> impl Iterator<Item = (offer::Probe, SocketAddr)> + 'a {
    probes.iter().flat_map(|probe| {
        endpoints
            .iter()
            .map(move |&endpoint| (probe.clone(), endpoint))
    })
}

type Accepted = tls_tools::Result<Vec<offer::AcceptedOffer>>;

#[cfg(any(feature = "async", feature = "rayon"))]
fn collect_batch(
    results: Vec<tls_tools::Result<offer::ProbeOutcome>>,
    endpoint_count: usize,
) -> Vec<Accepted> {
    let mut by_endpoint: Vec<_> = (0..endpoint_count).map(|_| Vec::new()).collect();
    for (index, result) in results.into_iter().enumerate() {
        by_endpoint[index % endpoint_count].push(result);
    }
    by_endpoint
        .into_iter()
        .map(offer::collect_results)
        .collect()
}

#[cfg(feature = "async")]
async fn run_async(
    probes: &[offer::Probe],
    endpoints: &[SocketAddr],
    target: &ServerName<'static>,
    timeout: Duration,
    progress: &ProgressBar,
    concurrency: usize,
) -> Result<Vec<Accepted>> {
    let mut results = Vec::with_capacity(probes.len() * endpoints.len());
    let mut jobs = jobs(probes, endpoints)
        .enumerate()
        .map(|(index, (probe, endpoint))| {
            let target = target.clone();
            async move { (index, probe.run_async(endpoint, &target, timeout).await) }
        });
    let mut tasks: tokio::task::JoinSet<_> = jobs.by_ref().take(concurrency).collect();
    while let Some(result) = tasks.join_next().await {
        progress.inc(1);
        results.push(result?);
        if let Some(job) = jobs.next() {
            tasks.spawn(job);
        }
    }
    // Preserve probe order for per-endpoint error selection and reporting.
    results.sort_unstable_by_key(|(index, _)| *index);
    Ok(collect_batch(
        results.into_iter().map(|(_, result)| result).collect(),
        endpoints.len(),
    ))
}
