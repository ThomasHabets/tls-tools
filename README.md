# tls-tools

Some random TLS inspection tools.

The tools also aim to be usable as a library by other code.

All tools accept `-4` for IPv4 only or `-6` for IPv6 only. By default both
families are allowed. The restriction applies to every connection, including
endpoint overrides and `tls-chain --all`.

## tls-chain

Inspect every certificate sent by a TLS server, starting with the leaf.
The report includes subject, issuer, serial number, public key and signature
algorithms, validity dates and time remaining.

```sh
tls-chain example.com
tls-chain example.com --all --json
tls-chain www.google.com --each-pubkey-algorithm
tls-chain example.com --all --each-pubkey-algorithm --pubkey-algorithms rsa,ecdsa
tls-chain example.com --pubkey-algorithms rsa,ed25519
tls-chain example.com -p 8443 --warn-days 7
tls-chain example.com --endpoint 192.0.2.1:443 --json
```

With `--all`, inspect each distinct address of the target or overridden
endpoint. Text output lists matching endpoints together and shows the first
observation’s countdown. Different warnings stay separate. JSON output contains one object per address with `endpoint` and
either `chain` or `error`. The command reports all results before exiting
with a nonzero status if any address failed.

With `--each-pubkey-algorithm`, try each family in a separate handshake
on the first reachable address, or on every address with `--all`.
Supply `--pubkey-algorithms` to try a subset. Text groups matching chains
and errors across addresses and families. JSON includes `pubkey_algorithm`
for each attempt. Rejected families are reported. Each address needs at
least one successful handshake for the command to succeed.

Use `--pubkey-algorithms` to limit which signature schemes the client
advertises during the handshake. Choose one or more of `rsa`, `ecdsa`,
`ed25519` and `ml-dsa`. For example, try `rsa` and `ecdsa` separately
to see whether the server selects different certificates. A server with
no compatible signing key may reject the handshake. By default the client
advertises all supported schemes.

Each certificate gets a warning if it has expired, is not yet valid, or has
less than 30 days left by default. Use `--warn-days 0` to disable advance
warnings. Warnings do not change the exit status. JSON includes a nullable
`warning` and signed `seconds_remaining` for each certificate.

The tool skips trust and hostname checks so you can inspect broken setups.
It does not add missing intermediates or roots from a local trust store.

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
