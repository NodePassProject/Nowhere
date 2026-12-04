# Nowhere Protocol

Nowhere is a Rust implementation of **Nowhere Protocol**. The Wire
version is **NW3**, with ALPN `nw3`.

The independent [Core specification](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md)
defines connection authentication, Flow framing, TCP relay, the UDP carrier
formats and Morph. The [UDP Socket Extension](udp-socket.md) defines the UDP
Request and datagram body for Nowhere. Morph TCP requires an authenticated
[Prelude](prelude.md).

| Nowhere documentation | Purpose |
| --- | --- |
| [Configuration](configuration.md) | Service URLs, runtime defaults and Morph prelude policy |
| [Prelude Extension](prelude.md) | Morph TCP authentication and replay protection; Morph UDP Prelude |
| [Grade Extension](grade.md) | Full and Core Morph grades, shared directional labels and masking ranges |
| [Cipher Extension](cipher.md) | ChaCha20-IETF and AES-128-CTR keystream rules |
| [UDP Socket Extension](udp-socket.md) | Addressed UDP datagrams and multi-target Flow semantics |
| [Egress Extension](egress.md) | Optional remote exits: deployment, authentication, registration and Wire rules |
| [Security](security.md) | Certificate trust and implementation resource protection |
| [Interoperability](interoperability.md) | Compatible peer requirements and validation cases |
| [Testing](testing.md) | Implementation regression coverage and checks |

The independent specification uses CC BY 4.0.
Nowhere's Rust implementation and tests use GPL-3.0-only.
