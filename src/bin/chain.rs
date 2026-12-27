use clap::Parser;
use rustls::pki_types::ServerName;
use std::process::ExitCode;
use tls_tools::chain;

/// Inspect the server's TLS certificate chain without verifying trust or hostname.
#[derive(Parser)]
#[command(version)]
struct Opt {
    #[command(flatten)]
    family: tls_tools::AddressFamily,
    /// DNS name or IP address.
    target: String,
    /// TCP port.
    #[arg(short, long, default_value_t = 443)]
    port: u16,
    /// Connect to host:port while keeping the target for SNI.
    #[arg(long)]
    endpoint: Option<String>,
    /// Warn when a certificate has less than this many days left.
    #[arg(long, default_value_t = 30)]
    warn_days: u32,
    /// Advertise only these public key algorithms (comma-separated).
    #[arg(long, value_enum, value_delimiter = ',', ignore_case = true)]
    pubkey_algorithms: Vec<tls_tools::chain::PublicKeyAlgorithm>,
    /// Inspect every distinct resolved address and report failures individually.
    #[arg(long)]
    all: bool,
    /// Output the chain as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> anyhow::Result<ExitCode> {
    let opt = Opt::parse();
    match &opt.endpoint {
        Some(endpoint) => run(&opt, endpoint),
        None => run(&opt, (opt.target.as_str(), opt.port)),
    }
}

fn run(opt: &Opt, endpoint: impl std::net::ToSocketAddrs) -> anyhow::Result<ExitCode> {
    let endpoint = opt.family.filter(endpoint);
    let name = ServerName::try_from(opt.target.clone())?;
    let threshold = std::time::Duration::from_secs(u64::from(opt.warn_days) * 86400);
    if !opt.all {
        let chain =
            chain::inspect_with_algorithms(name, endpoint, threshold, &opt.pubkey_algorithms)?;
        if opt.json {
            println!("{}", serde_json::to_string_pretty(&chain)?);
        } else {
            print_chain(&opt.target, &chain);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let results = if opt.pubkey_algorithms.is_empty() {
        chain::inspect_all(name, endpoint, threshold)?
    } else {
        chain::inspect_all_with_algorithms(name, endpoint, threshold, &opt.pubkey_algorithms)?
    };
    anyhow::ensure!(!results.is_empty(), "no addresses resolved");
    if opt.json {
        let reports: Vec<_> = results
            .iter()
            .map(|(addr, result)| match result {
                Ok(chain) => serde_json::json!({"endpoint": addr, "chain": chain}),
                Err(err) => serde_json::json!({"endpoint": addr, "error": err.to_string()}),
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        for (addr, result) in &results {
            println!("Endpoint: {addr}");
            match result {
                Ok(chain) => print_chain(&opt.target, chain),
                Err(err) => println!("  Error: {err}"),
            }
            println!();
        }
    }
    Ok(if results.iter().any(|(_, result)| result.is_err()) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

fn print_chain(target: &str, chain: &[chain::Certificate]) {
    println!("Server chain for {target} (trust and hostname unchecked)");
    for (i, c) in chain.iter().enumerate() {
        println!(
            "\nCertificate #{}{}",
            i + 1,
            if i == 0 { " (leaf)" } else { "" }
        );
        println!("  Subject:     {}", c.subject.escape_debug());
        println!("  Issuer:      {}", c.issuer.escape_debug());
        println!("  Serial:      {}", c.serial);
        println!("  Public key:  {}", c.public_key);
        println!("  Signature:   {}", c.signature);
        println!("  Valid from:  {}", c.not_before);
        println!("  Valid until: {}", c.not_after);
        let seconds = c.seconds_remaining.unsigned_abs();
        let suffix = if c.seconds_remaining < 0 {
            "ago"
        } else {
            "left"
        };
        println!(
            "  Expiry:      {}d {}h {}m {}s {suffix}",
            seconds / 86400,
            seconds / 3600 % 24,
            seconds / 60 % 60,
            seconds % 60
        );
        if let Some(warning) = c.warning {
            println!("  WARNING: {warning}");
        }
    }
}
