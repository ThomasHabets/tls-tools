use std::io::BufRead;
use std::io::BufReader;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use log::{debug, info};
use rustls::client::Tls12ClientSessionValue;
use rustls::client::Tls13ClientSessionValue;
use rustls::pki_types::ServerName;

use serde::{Deserialize, Serialize};

use crate::{Error, TicketStore};

/// Timings, negotiated TLS parameters, and optional response data for one
/// connection measured by [`shake`] or [`shake_with_stream`].
#[derive(Serialize, Deserialize)]
#[non_exhaustive]
pub struct ConnectionResult {
    /// Start of the measurement. Serialized as Unix microseconds using a
    /// fixed process-local clock reference, independent of later clock changes.
    #[serde(rename = "timestamp_us", with = "unix_micros")]
    pub timestamp: Instant,

    /// Caller-supplied label for this connection, such as `initial` or `resume`.
    pub name: String,
    /// DNS name or IP address supplied to TLS as the server identity.
    pub target: String,
    /// Connected TCP peer address.
    pub endpoint: SocketAddr,
    /// Whether the client submitted the request as TLS early data.
    pub sent_early_data: bool,
    /// Whether the server accepted the request as early data.
    pub early_data_accepted: bool,
    /// Address resolution and TCP connection time.
    /// Zero for a caller-supplied socket.
    #[serde(rename = "connect_time_ms", with = "milliseconds")]
    pub connect_time: Duration,
    /// Time spent completing the TLS handshake.
    #[serde(rename = "handshake_time_ms", with = "milliseconds")]
    pub handshake_time: Duration,
    /// Handshake type reported by rustls, such as `Full` or `Resumed`.
    pub handshake_kind: String,
    /// Negotiated key exchange group, or an explanatory string if none was reported.
    pub key_exchange: String,
    /// Negotiated TLS protocol version as formatted by rustls.
    pub protocol_version: String,
    /// Negotiated cipher suite as formatted by rustls.
    pub cipher_suite: String,
    /// Elapsed time from the start of measurement through the handshake
    /// and any requested response reads.
    #[serde(rename = "total_time_ms", with = "milliseconds")]
    pub total_time: Duration,

    /// Application protocol negotiated via ALPN, decoded as UTF-8, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    /// First response line with CR and LF removed. Empty on immediate EOF
    /// and absent when no request was supplied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_line: Option<String>,
    /// Time spent sending any post-handshake request bytes and reading
    /// the response. Absent when no request was supplied.
    #[serde(
        default,
        rename = "request_time_ms",
        with = "milliseconds::optional",
        skip_serializing_if = "Option::is_none"
    )]
    pub request_time: Option<Duration>,
    /// UTF-8 response text after the first line, present only when a request
    /// was supplied and `dump_contents` was enabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contents: Option<String>,
}

impl ConnectionResult {
    fn new(timestamp: Instant, name: &str, host: &ServerName<'_>, endpoint: SocketAddr) -> Self {
        Self {
            timestamp,
            name: name.to_owned(),
            target: host.to_str().into_owned(),
            endpoint,
            sent_early_data: false,
            early_data_accepted: false,
            connect_time: Duration::ZERO,
            handshake_time: Duration::ZERO,
            handshake_kind: String::new(),
            key_exchange: String::new(),
            protocol_version: String::new(),
            cipher_suite: String::new(),
            total_time: Duration::ZERO,
            alpn: None,
            first_line: None,
            request_time: None,
            contents: None,
        }
    }
}

mod milliseconds {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};
    use std::time::Duration;

    pub fn value(duration: Duration) -> f64 {
        duration.as_secs_f64() * 1000.0
    }

    pub fn serialize<S: Serializer>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_f64(value(*duration))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
        let ms = f64::deserialize(deserializer)?;
        from_ms(ms).map_err(D::Error::custom)
    }

    fn from_ms(ms: f64) -> Result<Duration, std::time::TryFromFloatSecsError> {
        Duration::try_from_secs_f64(ms / 1000.0)
    }

    pub mod optional {
        use super::*;
        use serde::Serialize;

        #[expect(clippy::ref_option, reason = "Serde passes a reference to the field")]
        pub fn serialize<S: Serializer>(
            duration: &Option<Duration>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            duration.map(value).serialize(serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Duration>, D::Error> {
            Option::<f64>::deserialize(deserializer)?
                .map(from_ms)
                .transpose()
                .map_err(D::Error::custom)
        }
    }
}

mod unix_micros {
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _, ser::Error as _};
    use std::sync::LazyLock;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    // Use the same reference in both directions to avoid rounding drift.
    static CLOCK: LazyLock<(Instant, SystemTime)> =
        LazyLock::new(|| (Instant::now(), SystemTime::now()));

    pub fn serialize<S: Serializer>(time: &Instant, serializer: S) -> Result<S::Ok, S::Error> {
        let (origin, wall) = *CLOCK;
        let absolute = if *time >= origin {
            wall.checked_add(*time - origin)
        } else {
            wall.checked_sub(origin - *time)
        }
        .ok_or_else(|| S::Error::custom("timestamp outside system clock range"))?;
        let elapsed = absolute
            .duration_since(UNIX_EPOCH)
            .map_err(S::Error::custom)?;
        serializer.serialize_u128(elapsed.as_micros())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Instant, D::Error> {
        let micros = u128::deserialize(deserializer)?;
        let elapsed = Duration::new(
            u64::try_from(micros / 1_000_000).map_err(D::Error::custom)?,
            u32::try_from(micros % 1_000_000).map_err(D::Error::custom)? * 1000,
        );
        let absolute = UNIX_EPOCH
            .checked_add(elapsed)
            .ok_or_else(|| D::Error::custom("timestamp outside system clock range"))?;
        let (origin, wall) = *CLOCK;
        match absolute.duration_since(wall) {
            Ok(delta) => origin.checked_add(delta),
            Err(before) => origin.checked_sub(before.duration()),
        }
        .ok_or_else(|| D::Error::custom("timestamp outside monotonic clock range"))
    }
}

impl core::fmt::Display for ConnectionResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> Result<(), std::fmt::Error> {
        writeln!(f, "Connection: {}", self.name)?;
        writeln!(f, "  Target:           {}", self.target)?;
        writeln!(f, "  Endpoint:         {}", self.endpoint)?;
        writeln!(
            f,
            "  Connect time:     {:.3}ms",
            milliseconds::value(self.connect_time)
        )?;
        writeln!(
            f,
            "  Handshake time:   {:.3}ms",
            milliseconds::value(self.handshake_time)
        )?;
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
        if let Some(rt) = self.request_time {
            writeln!(f, "  Request time:     {:.3}ms", milliseconds::value(rt))?;
        }
        if let Some(firstline) = &self.first_line {
            writeln!(f, "  Reply first line: {firstline}")?;
        }
        writeln!(
            f,
            "  Total time:       {:.3}ms",
            milliseconds::value(self.total_time)
        )?;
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
) -> crate::Result<ConnectionResult> {
    let start = Instant::now();
    let sock = TcpStream::connect(addr)?;
    let connect_time = start.elapsed();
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
    result.timestamp = start;
    result.connect_time = connect_time;
    result.total_time = start.elapsed();
    Ok(result)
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
/// Returns errors from the socket, TLS, or UTF-8 decoding.
pub fn shake_with_stream(
    name: &str,
    config: Arc<rustls::ClientConfig>,
    host: ServerName<'static>,
    mut sock: TcpStream,
    request: Option<&[u8]>,
    dump_contents: bool,
    allow_early_data: bool,
) -> crate::Result<ConnectionResult> {
    let start_total = Instant::now();
    let mut res = ConnectionResult::new(start_total, name, &host, sock.peer_addr()?);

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
    let start = Instant::now();
    stream.flush()?;
    res.handshake_time = start.elapsed();
    res.handshake_kind = format!(
        "{:?}",
        stream
            .conn
            .handshake_kind()
            .ok_or(Error::MissingHandshakeField("handshake kind"))?
    );
    res.protocol_version = format!(
        "{:?}",
        stream
            .conn
            .protocol_version()
            .ok_or(Error::MissingHandshakeField("protocol version"))?
    );
    res.cipher_suite = format!(
        "{:?}",
        stream
            .conn
            .negotiated_cipher_suite()
            .ok_or(Error::MissingHandshakeField("cipher suite"))?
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
        let start = Instant::now();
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
        res.request_time = Some(start.elapsed());
    }

    res.total_time = start_total.elapsed();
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn sample_result() -> ConnectionResult {
        ConnectionResult::new(
            Instant::now(),
            "initial",
            &ServerName::try_from("example.org").unwrap(),
            SocketAddr::from(([192, 0, 2, 1], 443)),
        )
    }

    #[test]
    fn empty_address_list_returns_io_error() {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let addresses: &[SocketAddr] = &[];
        let result = shake(
            "initial",
            Arc::new(config),
            ServerName::try_from("example.org").unwrap(),
            addresses,
            None,
            false,
            false,
        );
        assert!(
            matches!(result, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput)
        );
    }

    #[test]
    fn optional_request_time() {
        let mut result = sample_result();
        let json = serde_json::to_value(&result).unwrap();
        assert!(json.get("request_time_ms").is_none());
        assert!(
            serde_json::from_value::<ConnectionResult>(json)
                .unwrap()
                .request_time
                .is_none()
        );
        result.request_time = Some(Duration::from_micros(1250));
        let json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["request_time_ms"], 1.25);
        assert_eq!(
            serde_json::from_value::<ConnectionResult>(json)
                .unwrap()
                .request_time,
            result.request_time
        );
        assert!(result.to_string().contains("1.250ms"));
    }

    #[test]
    fn duration_wire_format() {
        let result = ConnectionResult {
            connect_time: Duration::from_micros(125),
            handshake_time: Duration::from_millis(25),
            total_time: Duration::from_secs(2),
            ..sample_result()
        };
        let mut json = serde_json::to_value(&result).unwrap();
        assert_eq!(json["connect_time_ms"], 0.125);
        assert_eq!(json["handshake_time_ms"], 25.0);
        assert_eq!(json["total_time_ms"], 2000.0);
        let decoded: ConnectionResult = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded.connect_time, result.connect_time);
        assert_eq!(decoded.handshake_time, result.handshake_time);
        assert_eq!(decoded.total_time, result.total_time);
        assert!(result.to_string().contains("0.125ms"));
        json["connect_time_ms"] = serde_json::json!(-1);
        assert!(serde_json::from_value::<ConnectionResult>(json).is_err());
    }

    #[test]
    fn endpoint_wire_format() {
        for addr in ["192.0.2.1:443", "[2001:db8::1]:8443"] {
            let result = ConnectionResult {
                endpoint: addr.parse().unwrap(),
                ..sample_result()
            };
            let json = serde_json::to_value(&result).unwrap();
            assert_eq!(json["endpoint"], addr);
            let decoded: ConnectionResult = serde_json::from_value(json).unwrap();
            assert_eq!(decoded.endpoint, result.endpoint);
        }
    }

    #[test]
    fn timestamp_wire_format() {
        let result = sample_result();
        let json = serde_json::to_string(&result).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(value.get("timestamp").is_none());
        let absolute = UNIX_EPOCH + Duration::from_micros(value["timestamp_us"].as_u64().unwrap());
        assert!(
            SystemTime::now()
                .duration_since(absolute)
                .unwrap_or_else(|e| e.duration())
                < Duration::from_secs(5)
        );
        let decoded: ConnectionResult = serde_json::from_str(&json).unwrap();
        assert!(
            result
                .timestamp
                .checked_duration_since(decoded.timestamp)
                .unwrap()
                < Duration::from_micros(1)
        );
        assert_eq!(serde_json::to_string(&decoded).unwrap(), json);
    }

    #[test]
    fn rejects_unrepresentable_timestamp() {
        let result = sample_result();
        let mut json = serde_json::to_value(result).unwrap();
        json["timestamp_us"] = serde_json::Value::Null;
        let invalid = json.to_string().replace("null", &u128::MAX.to_string());
        assert!(serde_json::from_str::<ConnectionResult>(&invalid).is_err());
    }
}
