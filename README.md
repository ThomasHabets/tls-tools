# tls-tools

Some random TLS inspection tools.

<https://github.com/ThomasHabets/tls-tools>

```sh
$ cargo install -F async,rayon --locked tls-tools
```

The tools also aim to be usable as a library by other code. Multi-parameter
probes are MUCH faster with the `async` feature turned on, like above.

All tools accept `-4` for IPv4 only or `-6` for IPv6 only. By default both
families are allowed. The restriction applies to every connection, including
endpoint overrides and `tls-chain --all`.

## tls-offer

Runs fresh TLS 1.2 and TLS 1.3 handshakes with individual combinations of
cipher suites, key exchange groups, and server signature schemes from the
AWS-LC client. It lists accepted cipher suites (with their TLS versions),
key exchange groups, and server signature schemes. The inconsistencies section
shows where algorithms that completed a handshake had no successful handshake
under another version or combination. Version differences can reflect protocol
constraints. Results apply to the printed TCP endpoint and the supplied TLS
server name.

Use `--all` to probe every distinct resolved endpoint and group identical
reports. If any endpoint fails, the command reports the error and exits nonzero.
Use `--concurrency` to set the maximum number of active probe connections across
all endpoints. The default is 100.

```sh
$ tls-offer blog.habets.se
Endpoint: 104.21.10.88:443
Cipher suites
  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (TLS 1.2)
  TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (TLS 1.2)
  TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (TLS 1.2)
  TLS13_AES_128_GCM_SHA256 (TLS 1.3)
  TLS13_AES_256_GCM_SHA384 (TLS 1.3)
  TLS13_CHACHA20_POLY1305_SHA256 (TLS 1.3)
Key exchange groups
  X25519
  X25519MLKEM768
  secp256r1
  secp384r1
Signature schemes
  ECDSA_NISTP256_SHA256
  ECDSA_NISTP384_SHA384
  ECDSA_NISTP521_SHA512
Inconsistencies
  ECDSA_NISTP256_SHA256 succeeded in TLS 1.2, with no successful handshake in TLS 1.3
  ECDSA_NISTP521_SHA512 succeeded in TLS 1.2, with no successful handshake in TLS 1.3
  X25519MLKEM768 succeeded in TLS 1.3, with no successful handshake in TLS 1.2
```

Certificate validation is enabled by default. Use `--insecure` for a
self-signed test server, or `RUST_LOG=tls_tools::offer=debug` to see failed
probes.

The CLI shows probe progress on an interactive terminal. Build with
`--features async` for concurrent Tokio probes or `--features rayon` for
parallel blocking probes. If both features are enabled, the CLI uses Tokio.

## tls-chain

Inspect every certificate sent by a TLS server, starting with the leaf.  The
report includes subject, subject alternative names (SANs), issuer, serial
number, public key and signature algorithms, validity dates and time remaining.

Example of a cloudflare domain:

```sh
$ tls-chain --all --each-pubkey-algorithm blog.habets.se
Endpoint: [2606:4700:3031::ac43:8344]:443 (rsa)
Endpoint: [2606:4700:3031::ac43:8344]:443 (ed25519)
Endpoint: [2606:4700:3031::ac43:8344]:443 (ml-dsa)
# [… and all other endpoints too, since this domain
# doesn't have those cert key types …]
  Error: received fatal alert: HandshakeFailure

Endpoint: [2606:4700:3031::ac43:8344]:443 (ecdsa)
Endpoint: [2606:4700:3030::6815:a58]:443 (ecdsa)
Endpoint: 104.21.10.88:443 (ecdsa)
Endpoint: 172.67.131.68:443 (ecdsa)
Server chain for blog.habets.se (trust and hostname unchecked)

Certificate #1 (leaf)
  Subject:     CN=habets.se
  SAN:         DNS:habets.se
  SAN:         DNS:*.habets.se
  Issuer:      C=US, O=Google Trust Services, CN=WE1
  Serial:      46:1b:8a:c2:b2:b9:fd:41:0e:ed:f9:82:a9:cc:7a:a4
  Public key:  id-ecPublicKey (prime256v1)
  Signature:   ecdsa-with-SHA256
  Valid from:  Dec  6 17:48:30 2026 +00:00
  Valid until: Mar  6 18:48:15 2027 +00:00
  Expiry:      69d 5h 11m 57s left

Certificate #2
  Subject:     C=US, O=Google Trust Services, CN=WE1
  Issuer:      C=US, O=Google Trust Services LLC, CN=GTS Root R4
  Serial:      7f:f3:19:77:97:2c:22:4a:76:15:5d:13:b6:d6:85:e3
  Public key:  id-ecPublicKey (prime256v1)
  Signature:   ecdsa-with-SHA384
  Valid from:  Dec 13 09:00:00 2023 +00:00
  Valid until: Feb 20 14:00:00 2029 +00:00
  Expiry:      786d 0h 23m 42s left

Certificate #3
  Subject:     C=US, O=Google Trust Services LLC, CN=GTS Root R4
  Issuer:      C=BE, O=GlobalSign nv-sa, OU=Root CA, CN=GlobalSign Root CA
  Serial:      7f:e5:30:bf:33:13:43:be:dd:82:16:10:49:3d:8a:1b
  Public key:  id-ecPublicKey (secp384r1)
  Signature:   sha256WithRSAEncryption
  Valid from:  Nov 15 03:43:21 2023 +00:00
  Valid until: Jan 28 00:00:42 2028 +00:00
  Expiry:      396d 10h 24m 24s left
```

## tls-shake

Performs a full handshake, prints some information, and then performs a second
handshake that tries to do a session resumption.

A few examples:

```sh
$ tls-shake blog.habets.se
Connection: initial
  Target:           blog.habets.se
  Endpoint:         [2606:4700:3030::6815:a58]:443
  Connect time:     8.365ms
  Handshake time:   8.435ms
  Handshake kind:   Full
  Protocol version: TLSv1_3
  Key exchange:     X25519MLKEM768
  Cipher suite:     TLS13_AES_256_GCM_SHA384
  ALPN protocol:    None
  Early data:       Not attempted
  Total time:       164.472ms

Connection: resume
  Target:           blog.habets.se
  Endpoint:         [2606:4700:3030::6815:a58]:443
  Connect time:     4.856ms
  Handshake time:   9.947ms
  Handshake kind:   Full
  Protocol version: TLSv1_3
  Key exchange:     X25519MLKEM768
  Cipher suite:     TLS13_AES_256_GCM_SHA384
  ALPN protocol:    None
  Early data:       Not attempted
  Total time:       15.197ms

$ echo -e 'GET / HTTP/1.1\r\nHost: blog.habets.se\r\n\r\n' > early.txt
$ tls-shake blog.habets.se --early-data early.txt
Connection: initial
  Target:           blog.habets.se
  Endpoint:         [2606:4700:3030::6815:a58]:443
  Connect time:     10.039ms
  Handshake time:   10.476ms
  Handshake kind:   Full
  Protocol version: TLSv1_3
  Key exchange:     X25519MLKEM768
  Cipher suite:     TLS13_AES_256_GCM_SHA384
  ALPN protocol:    None
  Early data:       Not attempted
  Request time:     14.155ms
  Reply first line: HTTP/1.1 200 OK
  Total time:       186.255ms

Connection: resume
  Target:           blog.habets.se
  Endpoint:         [2606:4700:3030::6815:a58]:443
  Connect time:     6.849ms
  Handshake time:   6.569ms
  Handshake kind:   Resumed
  Protocol version: TLSv1_3
  Key exchange:     X25519MLKEM768
  Cipher suite:     TLS13_AES_256_GCM_SHA384
  ALPN protocol:    None
  Early data:       accepted
  Request time:     25.117ms
  Reply first line: HTTP/1.1 200 OK
  Total time:       39.500ms

$ tls-shake --tls12 blog.habets.se
Connection: initial
  Target:           blog.habets.se
  Endpoint:         [2606:4700:3030::6815:a58]:443
  Connect time:     7.897ms
  Handshake time:   12.362ms
  Handshake kind:   Full
  Protocol version: TLSv1_2
  Key exchange:     X25519
  Cipher suite:     TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  ALPN protocol:    None
  Early data:       Not attempted
  Total time:       167.775ms

Connection: resume
  Target:           blog.habets.se
  Endpoint:         [2606:4700:3030::6815:a58]:443
  Connect time:     5.290ms
  Handshake time:   5.255ms
  Handshake kind:   Resumed
  Protocol version: TLSv1_2
  Key exchange:     None (probably because resuming TLS 1.2)
  Cipher suite:     TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
  ALPN protocol:    None
  Early data:       Not attempted
  Total time:       10.757ms

$ tls-shake client-cert.testserver.host --http-get /
Error: received fatal alert: CertificateRequired
```

## tls-cross-resume

Checks that a TLS server doesn't share session resumption state between two
different SNIs.

```sh
$ tls-cross-resume \
    --connect testserver.host:443 \
    --ticket-sni testserver.host \
    --target-sni client-cert.testserver.host
Checking all resolved combinations…
██████████████████████████████████████████████████████████████████████████ 8/8
Total: 8
OK: 8
Inconclusive: 0
Vulnerable: 0
```
