use std::sync::{Arc, Mutex};

use anyhow::Result;
use clap::Parser;
use log::{debug, info};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    scheme: Mutex<Option<SignatureScheme>>,
}

impl RecordingVerifier {
    fn take_scheme(&self, handshake_kind: &str) -> Option<String> {
        // Clear the recording before the next handshake.
        let scheme = self.scheme.lock().unwrap().take();
        if handshake_kind == "Resumed" {
            Some("None (resumed)".to_owned())
        } else {
            scheme.map(|s| format!("{s:?}"))
        }
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let verified = self.inner.verify_tls12_signature(message, cert, dss)?;
        *self.scheme.lock().unwrap() = Some(dss.scheme);
        Ok(verified)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let verified = self.inner.verify_tls13_signature(message, cert, dss)?;
        *self.scheme.lock().unwrap() = Some(dss.scheme);
        Ok(verified)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

#[derive(clap::Parser, Debug)]
#[command(
    version,
    after_help = "Project URL: https://github.com/ThomasHabets/tls-tools"
)]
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

    let (config, verifier) = {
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

        let crypto = Arc::new(crypto);
        let inner: Arc<dyn ServerCertVerifier> = if opt.insecure {
            Arc::new(
                tls_tools::ServerVerifier::new()
                    .with_provider(crypto.clone())
                    .with_hostname_verification(false),
            )
        } else {
            rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(root_store),
                crypto.clone(),
            )
            .build()?
        };
        let verifier = Arc::new(RecordingVerifier {
            inner,
            scheme: Mutex::new(None),
        });
        let mut config = rustls::ClientConfig::builder_with_provider(crypto)
            .with_protocol_versions(&versions)?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();

        if let Some(alpn) = opt.alpn {
            config.alpn_protocols = vec![alpn.bytes().collect()];
        }
        config.resumption =
            rustls::client::Resumption::store(Arc::new(tls_tools::TicketStore::new()));
        config.enable_early_data = true;
        assert!(config.enable_sni);
        assert!(config.enable_early_data);
        (Arc::new(config), verifier)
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
    for name in std::iter::once("initial").chain(std::iter::repeat_n("resume", opt.resumptions)) {
        if name == "resume" && !opt.json {
            println!();
        }
        let mut res = tls_tools::shake::shake(
            name,
            config.clone(),
            host.clone(),
            &hostport,
            request.as_deref(),
            opt.contents,
            !opt.disable_early_data,
        )?;
        res.signature_scheme = verifier.take_scheme(&res.handshake_kind);
        if opt.json {
            println!("{}", serde_json::to_string(&res)?);
        } else {
            print!("{res}");
        }
    }
    Ok(())
}
