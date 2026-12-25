use std::io::BufRead;
use std::io::BufReader;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;

use anyhow::{Error, Result};
use log::{debug, info};
use rustls::client::Tls12ClientSessionValue;
use rustls::client::Tls13ClientSessionValue;
use rustls::pki_types::ServerName;

use serde::{Deserialize, Serialize};

use crate::TicketStore;

#[derive(Serialize, Deserialize, Default)]
#[non_exhaustive]
pub struct ConnectionResult {
    pub timestamp_us: u128,

    pub name: String,
    pub target: String,
    pub endpoint: String,
    pub sent_early_data: bool,
    pub early_data_accepted: bool,
    pub connect_time_ms: f64,
    pub handshake_time_ms: f64,
    pub handshake_kind: String,
    pub key_exchange: String,
    pub protocol_version: String,
    pub cipher_suite: String,
    pub total_time_ms: f64,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_line: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_time_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contents: Option<String>,
}

impl core::fmt::Display for ConnectionResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        writeln!(f, "Connection: {}", self.name)?;
        writeln!(f, "  Target:           {}", self.target)?;
        writeln!(f, "  Endpoint:         {}", self.endpoint)?;
        writeln!(f, "  Connect time:     {:.3}ms", self.connect_time_ms)?;
        writeln!(f, "  Handshake time:   {:.3}ms", self.handshake_time_ms)?;
        writeln!(f, "  Handshake kind:   {}", self.handshake_kind)?;
        writeln!(f, "  Protocol version: {}", self.protocol_version)?;
        writeln!(f, "  Key exchange:     {}", self.key_exchange)?;
        writeln!(f, "  Cipher suite:     {}", self.cipher_suite)?;
        writeln!(f, "  ALPN protocol:    {:?}", self.alpn)?;
        if self.early_data_accepted {
            writeln!(f, "  Early data:       accepted")?;
        } else if self.sent_early_data {
            writeln!(f, "  Early data:       NOT accepted")?;
        } else {
            writeln!(f, "  Early data:       Not attempted")?;
        }
        if let Some(rt) = &self.request_time_ms {
            writeln!(f, "  Request time:     {rt:.3}ms")?;
        }
        if let Some(firstline) = &self.first_line {
            writeln!(f, "  Reply first line: {firstline}")?;
        }
        writeln!(f, "  Total time:       {:.3}ms", self.total_time_ms)?;
        if let Some(contents) = &self.contents {
            writeln!(f, "  Contents:\n{contents}")?;
        }
        Ok(())
    }
}

/// Connect to `addr` and run [`shake_with_stream`] using `host` for TLS.
/// The endpoint is the connected peer address. Connection and total times
/// include address resolution. Only allow early data for replay-safe requests.
///
/// # Errors
/// Returns connection errors or errors from [`shake_with_stream`].
pub fn shake(
    name: &str,
    config: Arc<rustls::ClientConfig>,
    host: ServerName<'static>,
    addr: impl ToSocketAddrs,
    request: Option<&[u8]>,
    dump_contents: bool,
    allow_early_data: bool,
) -> Result<ConnectionResult> {
    let timestamp_us = timestamp_us()?;
    let start = std::time::Instant::now();
    let sock = TcpStream::connect(addr)?;
    let connect_time_ms = start.elapsed().as_secs_f64() * 1000.0;
    sock.set_nodelay(true)?;
    let mut result = shake_with_stream(
        name,
        config,
        host,
        sock,
        request,
        dump_contents,
        allow_early_data,
    )?;
    result.timestamp_us = timestamp_us;
    result.connect_time_ms = connect_time_ms;
    result.total_time_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok(result)
}

fn timestamp_us() -> Result<u128> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_micros())
}

/// Perform TLS on a connected blocking socket, preserving its socket options.
/// The socket is consumed. Connection time is zero and total time starts here.
/// `name` labels the report and `host` identifies the TLS server.
///
/// With a request, read the first UTF-8 response line and, if `dump_contents`
/// is set, the remaining text. Only set `allow_early_data` for replay-safe
/// requests. If early data is unavailable or rejected, send after the handshake.
///
/// # Errors
/// Returns errors from the clock, socket, TLS, or UTF-8 decoding.
pub fn shake_with_stream(
    name: &str,
    config: Arc<rustls::ClientConfig>,
    host: ServerName<'static>,
    mut sock: TcpStream,
    request: Option<&[u8]>,
    dump_contents: bool,
    allow_early_data: bool,
) -> Result<ConnectionResult> {
    let start_total = std::time::Instant::now();
    let mut res = ConnectionResult {
        timestamp_us: timestamp_us()?,
        name: name.to_string(),
        target: host.to_str().into_owned(),
        endpoint: sock.peer_addr()?.to_string(),
        ..ConnectionResult::default()
    };

    let mut conn = rustls::ClientConnection::new(config, host)?;
    if allow_early_data {
        res.sent_early_data = if let Some(req) = request {
            if let Some(mut early_data) = conn.early_data() {
                early_data.write_all(req)?;
                true
            } else {
                false
            }
        } else {
            false
        };
    }

    // Handshake.
    let mut stream = rustls::Stream::new(&mut conn, &mut sock);
    let start = std::time::Instant::now();
    stream.flush()?;
    res.handshake_time_ms = start.elapsed().as_secs_f64() * 1000.0;
    res.handshake_kind = format!(
        "{:?}",
        stream
            .conn
            .handshake_kind()
            .ok_or(Error::msg("no handshake kind?"))?
    );
    res.protocol_version = format!(
        "{:?}",
        stream
            .conn
            .protocol_version()
            .ok_or(Error::msg("no protocol version?"))?
    );
    res.cipher_suite = format!(
        "{:?}",
        stream
            .conn
            .negotiated_cipher_suite()
            .ok_or(Error::msg("no cipher?"))?
    );
    res.alpn = stream
        .conn
        .alpn_protocol()
        .map(|s| String::from_utf8(s.to_vec()))
        .transpose()?;
    res.key_exchange = stream.conn.negotiated_key_exchange_group().map_or_else(
        || "None (probably because resuming TLS 1.2)".to_string(),
        |g| format!("{:?}", g.name()),
    );
    debug!("About to send request as 'late data'");
    if let Some(req) = request {
        let start = std::time::Instant::now();
        if res.sent_early_data && stream.conn.is_early_data_accepted() {
            res.early_data_accepted = true;
        } else {
            stream.write_all(req)?;
        }
        res.first_line = {
            let mut r = String::new();
            let mut buf = BufReader::new(stream);
            buf.read_line(&mut r)?;
            if dump_contents {
                let mut contents = String::new();
                buf.read_to_string(&mut contents)?;
                res.contents = Some(contents);
            }
            Some(r.replace(['\r', '\n'], ""))
        };
        res.request_time_ms = Some(start.elapsed().as_secs_f64() * 1000.0);
    }

    res.total_time_ms = start_total.elapsed().as_secs_f64() * 1000.0;
    debug!("Request all done");
    Ok(res)
}

impl rustls::client::ClientSessionStore for TicketStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: rustls::NamedGroup) {
        info!("Set KX hint: {server_name:?}, {group:?}");
        self.inner.set_kx_hint(server_name, group);
    }
    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        let r = self.inner.kx_hint(server_name);
        info!("KX hint: {server_name:?} => {r:?}");
        r
    }
    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        info!("Set TLS 1.2 session: {server_name:?}, […]");
        self.inner.set_tls12_session(server_name, value);
    }
    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        let r = self.inner.tls12_session(server_name);
        let val = match r {
            None => "None",
            Some(_) => "[…]",
        };
        info!("TLS1.2 session: {server_name:?} => {val}");
        r
    }
    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        info!("Remove TLS 1.2 session: {server_name:?}");
        self.inner.remove_tls12_session(server_name);
    }
    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: Tls13ClientSessionValue,
    ) {
        info!("Insert TLS 1.3 ticket: {server_name:?}, […]");
        self.inner.insert_tls13_ticket(server_name, value);
    }
    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<Tls13ClientSessionValue> {
        let r = self.inner.take_tls13_ticket(server_name);
        info!("Take TLS 1.3 ticket: {server_name:?} => […]");
        r
    }
}
