# Interoperability

Validate independent Nowhere Protocol implementations against Nowhere's Rust
runtime. The [protocol reference](protocol.md) describes the Wire contracts for
authentication, Morph, Flow framing, addressed UDP and remote exits.

## Contents

- [Transport and authentication](#transport-and-authentication)
- [Flow direction and framing](#flow-direction-and-framing)
- [UDP delivery and lifetime](#udp-delivery-and-lifetime)
- [Morph](#morph)
- [Validation and observation](#validation-and-observation)

## Transport and authentication

Follow [Core transport and authentication](protocol.md).
When connecting to Nowhere, use its [Shared Key provisioning](configuration.md)
and [certificate trust](security.md#certificate-trust) interfaces. Configuration URL
parsing is independent of the authenticated Wire frames.

Test fresh and resumed connections, invalid credentials and replayed tags. A
failed connection must not dial a target or claim Egress registration ownership.
The authentication fixtures include Egress tags for both TLS and QUIC.

## Flow direction and framing

Exercise both TLS and QUIC with TCP and UDP payloads. Include authentication-only
Stream 0, a pipelined first request, partial reads, reserved-bit decoding, TCP
half-close, rejection before READY and failure isolation after READY.

Vector uses the same Request and data formats with all Portal outlets.
Egress peers test the [registration barrier](egress.md#registration),
role-direction rejection and [registration ownership](egress.md#registration-ownership-and-lifetime).

## UDP delivery and lifetime

Validate multiple destinations on one Flow, actual return addresses, empty
UDP payloads, Stream-derived ID boundaries, fragmented addressed datagrams,
out-of-order delivery, duplicate/conflicting fragments and unknown or not-yet-ready
routes. Missing QUIC DATAGRAM capability must not trigger a hidden carrier fallback.

Exercise control-stream FIN, reset and STOP_SENDING without relying on a CLOSE
DATAGRAM. Reassembly and queue pressure must not prevent unrelated Flows from
making progress. For Egress, validate both bridge legs and verify that
disconnect cleanup releases the associated Flows.

Anywhere delivers IP replies to the tunnel with their source address and port.
A Flow for a Synthetic IP preserves that address on return. In the fixed-target
adapter used for chained UDP, numeric targets require an exact source IP and port
match. A Domain target accepts its own name or a numeric source on the target port.
For a numeric reply to a Domain target, only the source port is checked.
The adapter uses the address in the datagram without a DNS lookup.

## Morph

Peers use the same Morph enable setting and, when enabled, the same
[Grade](grade.md) and [Cipher](cipher.md). Cover Off, Full and Core, including
TCP partial reads and writes, absolute Cipher offsets, UDP segmentation
boundaries and nonce overhead. The receive path must accept the 64-byte Prelude
independently of the sender's generation policy. Nowhere's
[prelude policies](configuration.md#tcp-morph-prelude) do not require a matching
policy on the peer.

Morph TCP senders must encode the [Prelude Extension](prelude.md). Portal
requires a valid Tag and Counter independently of the generation policy.
Invalid Tags are rejected before ClientHello parsing. Replay precheck precedes
silent ClientHello acceptance; successful acceptance precedes atomic replay
commit and TLS responses. There is no unauthenticated Prelude fallback.

| Sender | This Portal's Morph TCP ingress |
|---|---|
| Without authenticated Prelude | Rejected silently |
| With valid authenticated Prelude | Accepted subject to TLS, AuthFrame and replay checks |

Test all three policies, invalid Tags, unauthenticated input, invalid and
replayed Counters, and the commit boundary after ClientHello acceptance. Verify
that zero linger remains enabled through TLS and AuthFrame validation and is
restored only after complete authorized Vector or Egress authentication within
the deadline. Check normal authenticated close and half-close behavior and
standard TLS (`morph=0`) coverage.

### Morph UDP Prelude compatibility

Morph-enabled Vector and Egress QUIC clients send one independent 12-byte
[UDP Prelude](prelude.md#morph-udp-prelude) per socket. Portal silently discards
Morph UDP datagrams of 12 bytes or less and does not require a Prelude before
QUIC packets. Receivers need no matching generation policy, authentication
decoder or replay state for the Prelude. Normal Morph UDP datagrams contain a
12-byte Nonce followed by the masked QUIC packet. Interoperable receivers must
silently discard these short datagrams without sending a response.

## Validation and observation

See [Testing](testing.md) for transport and lifecycle checks.

Third-party observers use the separate [Telemetry JSON contract](telemetry.md).
Local IPC, discovery, process identity and statistics are implementation
interfaces, not requirements for a forwarding protocol peer.
