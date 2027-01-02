use clap::{Parser, ValueEnum};
use rustls::pki_types::ServerName;
use std::fmt::Write as _;
use std::process::ExitCode;
use tls_tools::chain;

/// Inspect the server's TLS certificate chain without verifying trust or hostname.
#[derive(Parser)]
#[command(
    version,
    after_help = "Project URL: https://github.com/ThomasHabets/tls-tools"
)]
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
    /// Try each public key family separately, optionally limited by --pubkey-algorithms.
    #[arg(long)]
    each_pubkey_algorithm: bool,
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
    if !opt.all && !opt.each_pubkey_algorithm {
        let chain =
            chain::inspect_with_algorithms(name, endpoint, threshold, &opt.pubkey_algorithms)?;
        if opt.json {
            println!("{}", serde_json::to_string_pretty(&chain)?);
        } else {
            print!("{}", format_chain(&opt.target, &chain, true)?);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let results: Vec<_> = if opt.each_pubkey_algorithm {
        chain::inspect_each_algorithm(&name, endpoint, threshold, &opt.pubkey_algorithms, opt.all)?
            .into_iter()
            .map(|(addr, family, result)| {
                let label = family
                    .to_possible_value()
                    .expect("public algorithm")
                    .get_name()
                    .to_owned();
                (addr, Some(label), result)
            })
            .collect()
    } else {
        let inspections = if opt.pubkey_algorithms.is_empty() {
            chain::inspect_all(name, endpoint, threshold)?
        } else {
            chain::inspect_all_with_algorithms(name, endpoint, threshold, &opt.pubkey_algorithms)?
        };
        inspections
            .into_iter()
            .map(|(addr, result)| (addr, None, result))
            .collect()
    };
    anyhow::ensure!(!results.is_empty(), "no addresses resolved");
    if opt.json {
        let reports: Vec<_> = results
            .iter()
            .map(|(addr, family, result)| {
                let mut report = match result {
                    Ok(chain) => serde_json::json!({"endpoint": addr, "chain": chain}),
                    Err(err) => serde_json::json!({"endpoint": addr, "error": err.to_string()}),
                };
                if let Some(family) = family {
                    report["pubkey_algorithm"] = family.clone().into();
                }
                report
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&reports)?);
    } else {
        let reports = results.iter().map(|(addr, family, result)| {
            let label = match family {
                Some(family) => format!("Endpoint: {addr} ({family})"),
                None => format!("Endpoint: {addr}"),
            };
            (label, result)
        });
        for (labels, result) in group_reports(&opt.target, reports)? {
            println!("{}", labels.join("\n"));
            match result {
                Ok(chain) => print!("{}", format_chain(&opt.target, chain, true)?),
                Err(err) => println!("  Error: {err}"),
            }
            println!();
        }
    }
    Ok(
        if results
            .chunk_by(|a, b| a.0 == b.0)
            .any(|group| group.iter().all(|(_, _, result)| result.is_err()))
        {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        },
    )
}

type Report = tls_tools::Result<Vec<chain::Certificate>>;
type Group<'a> = (Vec<String>, &'a Report);

fn group_reports<'a>(
    target: &str,
    reports: impl IntoIterator<Item = (String, &'a Report)>,
) -> Result<Vec<Group<'a>>, std::fmt::Error> {
    let mut indices = std::collections::HashMap::new();
    let mut groups: Vec<Group<'a>> = Vec::new();
    for (label, report) in reports {
        // Handshakes can finish seconds apart. Keep absolute dates and
        // warnings in the key and display the first observation's countdown.
        let key = match report {
            Ok(chain) => format_chain(target, chain, false)?,
            Err(err) => format!("  Error: {err}"),
        };
        let index = *indices.entry(key).or_insert_with(|| {
            groups.push((Vec::new(), report));
            groups.len() - 1
        });
        groups[index].0.push(label);
    }
    Ok(groups)
}

fn format_chain(
    target: &str,
    chain: &[chain::Certificate],
    countdown: bool,
) -> Result<String, std::fmt::Error> {
    let mut out = String::new();
    writeln!(
        out,
        "Server chain for {target} (trust and hostname unchecked)"
    )?;
    for (i, c) in chain.iter().enumerate() {
        writeln!(
            out,
            "\nCertificate #{}{}",
            i + 1,
            if i == 0 { " (leaf)" } else { "" }
        )?;
        writeln!(out, "  Subject:     {}", c.subject.escape_debug())?;
        for name in &c.san {
            writeln!(out, "  SAN:         {}", name.escape_debug())?;
        }
        writeln!(out, "  Issuer:      {}", c.issuer.escape_debug())?;
        writeln!(out, "  Serial:      {}", c.serial)?;
        writeln!(out, "  Public key:  {}", c.public_key)?;
        writeln!(out, "  Signature:   {}", c.signature)?;
        writeln!(out, "  Valid from:  {}", c.not_before)?;
        writeln!(out, "  Valid until: {}", c.not_after)?;
        if countdown {
            let seconds = c.seconds_remaining.unsigned_abs();
            let suffix = if c.seconds_remaining < 0 {
                "ago"
            } else {
                "left"
            };
            writeln!(
                out,
                "  Expiry:      {}d {}h {}m {}s {suffix}",
                seconds / 86400,
                seconds / 3600 % 24,
                seconds / 60 % 60,
                seconds % 60
            )?;
        }
        if let Some(warning) = c.warning {
            writeln!(out, "  WARNING: {warning}")?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn certificates(seconds: i64, warning: Option<&'static str>) -> Vec<chain::Certificate> {
        vec![chain::Certificate {
            subject: "CN=test".into(),
            san: Vec::new(),
            issuer: "CN=issuer".into(),
            serial: "01".into(),
            public_key: "RSA".into(),
            signature: "SHA256".into(),
            not_before: "start".into(),
            not_after: "end".into(),
            seconds_remaining: seconds,
            warning,
        }]
    }

    #[test]
    fn groups_in_first_seen_order_ignoring_only_countdowns() {
        let first = Ok(certificates(10, None));
        let later = Ok(certificates(9, None));
        let warning = Ok(certificates(8, Some("expires soon")));
        let error = Err(tls_tools::Error::NoTrustRoots);
        let groups = group_reports(
            "test",
            [
                ("a".into(), &first),
                ("b".into(), &error),
                ("c".into(), &later),
                ("d".into(), &warning),
                ("e".into(), &error),
            ],
        )
        .unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].0, ["a", "c"]);
        assert_eq!(groups[1].0, ["b", "e"]);
        assert_eq!(groups[2].0, ["d"]);
    }

    #[test]
    fn distinct_sans_are_reported_separately() {
        let first = Ok(certificates(10, None));
        let mut other = certificates(10, None);
        other[0].san.push("DNS:example.org".into());
        assert!(
            format_chain("test", &other, true)
                .unwrap()
                .contains("DNS:example.org")
        );
        let second = Ok(other);
        let groups = group_reports("test", [("a".into(), &first), ("b".into(), &second)]).unwrap();
        assert_eq!(groups.len(), 2);
    }
}
