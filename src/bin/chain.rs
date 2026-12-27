use clap::Parser;
use rustls::pki_types::ServerName;

/// Inspect the server's TLS certificate chain without verifying trust or hostname.
#[derive(Parser)]
#[command(version)]
struct Opt {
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
    /// Output the chain as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> anyhow::Result<()> {
    let opt = Opt::parse();
    let name = ServerName::try_from(opt.target.clone())?;
    let threshold = std::time::Duration::from_secs(u64::from(opt.warn_days) * 86400);
    let chain = match opt.endpoint {
        Some(endpoint) => tls_tools::chain::inspect_with_algorithms(
            name,
            endpoint,
            threshold,
            &opt.pubkey_algorithms,
        )?,
        None => tls_tools::chain::inspect_with_algorithms(
            name,
            (opt.target.as_str(), opt.port),
            threshold,
            &opt.pubkey_algorithms,
        )?,
    };
    if opt.json {
        println!("{}", serde_json::to_string_pretty(&chain)?);
        return Ok(());
    }
    println!(
        "Server chain for {} (trust and hostname unchecked)",
        opt.target
    );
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
    Ok(())
}
