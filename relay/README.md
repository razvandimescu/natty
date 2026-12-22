# natty-relay

natty-relay is the relay server for [natty](https://github.com/razvandimescu/natty), a Rust library that connects applications behind NAT.

Each peer keeps one TLS session to a relay. The relay forwards packets between the sessions by public key. Its STUN responder tells each peer its public address. The peers use these addresses to open a direct path through their NATs (hole punching). If the punch does not succeed, the relay continues to forward the encrypted packets.

[The project page](https://razvandimescu.github.io/natty/) replays two runs between two peers behind NAT. The run with the [opener](https://razvandimescu.github.io/natty/how-it-works.html) moves to a direct path. The run without it stays on the relay.

## Install

```sh
cargo install natty-relay
```

To build the image yourself, use the target `natty-relay` of the [Dockerfile](https://github.com/razvandimescu/natty/blob/main/Dockerfile).

## Run

A relay needs a TLS certificate for its host name or IP address, a TCP port for sessions and a UDP port for STUN. The defaults are TCP 443 and UDP 3478. The peers need only outbound access. The relay accepts a session from any key. To limit its load, use `--cap`, `--total-cap`, `--per-ip` and `--max-conns`.

### Certificate from a public CA

Start the relay with the certificate chain and its key. For example, with a Let's Encrypt certificate:

```sh
natty-relay --cert fullchain.pem --key privkey.pem
```

Peers that trust the public CA roots accept this certificate. The natty examples trust these roots.

### Self-signed certificate

Make the certificate. Use your host name or IP address in place of `relay.example.net`:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj /CN=relay.example.net -addext subjectAltName=DNS:relay.example.net \
  -addext basicConstraints=critical,CA:FALSE -keyout key.pem -out cert.pem
```

For an IP address, also change `DNS:` to `IP:`. Keep the `-addext` options. Without them, the certificate has CA:TRUE and no subjectAltName. rustls rejects such a certificate.

Start the relay:

```sh
natty-relay --cert cert.pem --key key.pem
```

Copy `cert.pem` to the peers. The natty examples read it from `NATTY_CA`.

### Test the relay

Run `curl https://relay.example.net/health`. For a self-signed certificate, add `--cacert cert.pem`. The answer is `ok`.

The relay accepts only the key exchange X25519MLKEM768. A curl with OpenSSL 3.5 or later has it. The curl that macOS includes does not have it and stops with a handshake failure.

The relay shows its aggregate counters only to connections from a loopback address. To see them, run this command on the relay host:

```sh
curl --resolve relay.example.net:443:127.0.0.1 https://relay.example.net/health
```

## Flags

| Flag | Default | Purpose |
|---|---|---|
| `--cert`, `--key` | required | The PEM files of the certificate and its key. |
| `--listen` | `[::]:443` | The TCP address for relay sessions. |
| `--stun` | `[::]:3478` | The UDP address of the STUN responder. |
| `--cap` | `1048576` (1 MiB/s) | The forwarded bytes per second for each session. 0 removes the cap. |
| `--total-cap` | `0` | The forwarded bytes per second for all sessions together. 0 removes the cap. Half of the cap is divided equally among `--max-conns` sessions, so busy sessions cannot use all of it. |
| `--per-ip` | `16` | The connection limit for each IPv4 address or IPv6 /64. |
| `--max-conns` | `1000` | The connection limit for all addresses together. |

The relay reads the certificate files only at start. After you renew the certificate, restart the relay.

A port above 1023 does not need root. With a port other than 443, the relay address includes the port, for example `relay.example.net:4443`.

A public relay can use `--total-cap` to stay inside its traffic budget.

## What the relay sees

The relay sees which keys are online, their addresses, and which pairs of keys exchange packets. It does not see the QUIC payload. The relay code has no per-session log path. It keeps only aggregate counters. [What the relay knows](https://github.com/razvandimescu/natty/blob/main/docs/design.md#what-the-relay-knows) has the full list.

## Security

CI fuzzes the frame parser and the STUN responder. To report a vulnerability, see [SECURITY.md](https://github.com/razvandimescu/natty/blob/main/SECURITY.md).

## License

natty-relay is available under the [Apache License 2.0](https://github.com/razvandimescu/natty/blob/main/LICENSE-APACHE) or the [MIT license](https://github.com/razvandimescu/natty/blob/main/LICENSE-MIT), at your option.
