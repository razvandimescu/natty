# Security

## Report a vulnerability

To report a vulnerability, use the [private advisory form](https://github.com/razvandimescu/natty/security/advisories/new). Do not open a public issue.

## Threat model

natty connects parties that do not trust each other. A host gives services to the keys in its grants. Any other key that knows the address of the host can try to connect.

This section describes the `main` branch. Version 0.0.4 does not have all of these protections. In 0.0.4, a key that one peer allows can make the other peer send its packets to the address of that key ([#51](https://github.com/razvandimescu/natty/pull/51)). The packets stay encrypted.

### What natty protects

- A key is the identity of a peer. A peer proves its key in the TLS 1.3 handshake (RFC 7250). A client proves its key to the relay with a signature over its TLS session.
- A dialer accepts only the key that it dialed. A relay cannot put another peer in its place.
- QUIC encrypts the traffic between two peers from end to end. The relay cannot read or change it.
- The key exchange is X25519MLKEM768, a post-quantum hybrid. Recorded traffic stays secret while one of its two parts, X25519 or ML-KEM-768, is secure. With a peer of version 0.0.4 or older, the key exchange is X25519 only.
- Only allowed keys learn the addresses of an endpoint and get a direct path.
- The tunnel host gives a service only to a key with a grant for it. A key without a grant cannot learn which services exist.
- Keys that are not in the grants share 8 connections to the host. A handshake that does not end within 10 s stops. [design.md](docs/design.md) gives all the limits.

### What natty does not protect

- The relay sees which keys are online, which keys exchange traffic and how much. It also reads the addresses in CANDIDATES, LAN addresses included. [What the relay knows](docs/design.md#what-the-relay-knows) gives the full list.
- The relay can drop or delay the traffic that goes through it. Without the relay, two peers cannot start a connection. The relay can also send old CANDIDATES again. This can end a direct path, and the traffic then goes through the relay.
- Someone on the network path between two peers can drop, delay or redirect their packets, and can see their times and sizes.
- An allowed key learns the public and LAN addresses of the endpoint.
- An address is not a secret. natty never publishes keys, but anyone with an address can give it to others.
- Any key that knows the address of an endpoint can send traffic to it through the relay, up to the cap of the relay. natty limits what such a key can do, but its traffic still costs bandwidth and CPU time. The relay operator sets the caps with `--cap`, `--total-cap` and `--per-ip`.
- Anyone who can read a key file can use that key. natty does not encrypt the key file. On Unix, natty makes the file with mode 0600.
- The tunnel host connects to a service from its own machine. If the service trusts connections from that machine, every key with a grant gets the same trust.
- `natty connect` opens its port on 127.0.0.1. Every process on that machine can use the port, with the grants of the key.
- A library endpoint accepts a connection from any key. The application must check the key before it gives access. [library.md](docs/library.md) shows how.
- The keys of peers are Ed25519. They are not post-quantum. An attacker with a large quantum computer can take the identity of any key that it knows. This does not decrypt traffic from before.

### The code that natty relies on

natty uses rustls with aws-lc-rs for TLS 1.3, quinn for QUIC and ring for the signatures of its own messages. The relay protocol, the hole punching and the tunnel are natty's own code. That code is new. Each 0.0.x release can change it. CI fuzzes the parsers of frames, STUN messages, signals, keys and tunnel requests.
