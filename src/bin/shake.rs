use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use log::{debug, info};

#[derive(clap::Parser, Debug)]
#[command(version, after_help = "<https://github.com/ThomasHabets/tls-tools>")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "Each flag is an independent CLI switch"
)]
struct Opt {
    #[command(flatten)]
    family: tls_tools::AddressFamily,
    #[clap(short, default_value = "warn")]
    verbose: log::LevelFilter,

    #[clap(long, help = "Output results in JSON format.", default_value = "false")]
    json: bool,

    #[clap(long, help = "Use TLS 1.2.")]
    tls12: bool,

    #[clap(long, help = "Use TLS 1.3.")]
    tls13: bool,

    #[clap(long, default_value = "false", help = "Disable sending early data.")]
    disable_early_data: bool,

    #[clap(
        short,
        default_value = "443",
        help = "Default port.\nOverridden by --endpoint."
    )]
    port: u16,

    #[clap(long, help = "Set inner protocol using ALPN field.")]
    alpn: Option<String>,

    #[clap(
        long,
        help = "Send HTTP GET on connection,\nas early data if resuming TLS 1.3."
    )]
    http_get: Option<String>,

    #[clap(long, help = "Read early data from file.")]
    early_data: Option<std::path::PathBuf>,

    #[clap(long, default_value = "false", help = "Dump reply content.")]
    contents: bool,

    #[clap(
        long,
        help = "Override connect to host:port instead\nof resolving target."
    )]
    endpoint: Option<String>,

    #[clap(long, default_value = "false", help = "Don't verify server cert.")]
    insecure: bool,

    #[clap(long, default_value = "1", help = "Number of resumptions to attempt.")]
    resumptions: usize,

    #[clap(help = "Target to connect to, excluding port.")]
    addr: String,
}

fn host_for_authority(host: &str) -> String {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn main() -> Result<()> {
    let opt = Opt::parse();
    env_logger::Builder::new()
        .filter_level(opt.verbose)
        .parse_default_env()
        .init();

    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let versions = if opt.tls12 && !opt.tls13 {
        vec![&rustls::version::TLS12]
    } else if !opt.tls12 && opt.tls13 {
        vec![&rustls::version::TLS13]
    } else {
        vec![&rustls::version::TLS12, &rustls::version::TLS13]
    };

    let config = {
        let crypto = rustls::crypto::aws_lc_rs::default_provider();
        info!("Our Cipher suites: {:?}", crypto.cipher_suites);
        info!("Our KX groups: {:?}", crypto.kx_groups);
        debug!(
            "Our Signature algs {:?}",
            crypto.signature_verification_algorithms.all
        );
        debug!(
            "Our Signature algs {:?}",
            crypto.signature_verification_algorithms.mapping
        );

        let config = rustls::ClientConfig::builder_with_provider(Arc::new(crypto))
            .with_protocol_versions(&versions)?;
        let mut config = if opt.insecure {
            config
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(
                    tls_tools::ServerVerifier::new().with_hostname_verification(false),
                ))
        } else {
            config.with_root_certificates(root_store)
        }
        .with_no_client_auth();

        if let Some(alpn) = opt.alpn {
            config.alpn_protocols = vec![alpn.bytes().collect()];
        }
        config.resumption =
            rustls::client::Resumption::store(Arc::new(tls_tools::TicketStore::new()));
        config.enable_early_data = true;
        assert!(config.enable_sni);
        assert!(config.enable_early_data);
        Arc::new(config)
    };

    let host = host_for_authority(&opt.addr);
    let hostport = opt.family.filter(
        opt.endpoint
            .unwrap_or_else(|| format!("{host}:{}", opt.port)),
    );
    let request = if let Some(url) = opt.http_get {
        Some(format!(
            "GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nAccept-Encoding: identity\r\n\r\n"
        ).into_bytes())
    } else if let Some(data) = opt.early_data {
        Some(std::fs::read(data)?)
    } else {
        None
    };
    let host = rustls::pki_types::ServerName::try_from(opt.addr)?;
    let res = tls_tools::shake::shake(
        "initial",
        config.clone(),
        host.clone(),
        &hostport,
        request.as_deref(),
        opt.contents,
        !opt.disable_early_data,
    )?;
    if opt.json {
        println!("{}", serde_json::to_string(&res)?);
    } else {
        print!("{res}");
    }

    for _ in 0..opt.resumptions {
        if !opt.json {
            println!();
        }
        let res = tls_tools::shake::shake(
            "resume",
            config.clone(),
            host.clone(),
            &hostport,
            request.as_deref(),
            opt.contents,
            !opt.disable_early_data,
        )?;
        if opt.json {
            println!("{}", serde_json::to_string(&res)?);
        } else {
            print!("{res}");
        }
    }
    Ok(())
}
