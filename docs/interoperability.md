# Interoperability

Validate independent Nowhere Protocol implementations against Nowhere's Rust
runtime. See the [NW3 specification entry](protocol.md) and the
[Egress Extension](egress.md) for the wire contracts.

## Contents

- [Transport and authentication](#transport-and-authentication)
- [Flow direction and framing](#flow-direction-and-framing)
- [UDP delivery and lifetime](#udp-delivery-and-lifetime)
- [Morph](#morph)
- [Egress](#egress)
- [Validation and observation](#validation-and-observation)

## Transport and authentication

Use Nowhere's [Shared Key provisioning](configuration.md) and
[certificate trust](security.md#certificate-trust) interfaces. Derive the
connection tag as specified by [NW3 authentication](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#authentication).

Test fresh and resumed connections, invalid credentials and replayed tags. Failed
authentication must not dial a target or claim Egress registration ownership.
The [authentication fixtures](../src/tests/protocol/vectors.json) include Egress tags for both carriers.

Exercise [UDP Turbo](configuration.md#udp-turbo) at either end and both ends of
each QUIC link with Morph on and off. Deliver duplicate and late Retry packets
and verify one successful handshake and one target connection. Check that each
UDP payload reaches the target once. Include a peer with Turbo disabled.

## Flow direction and framing

Exercise both TLS and QUIC with TCP and UDP payloads. Include authentication-only
Stream 0, a pipelined first request, partial reads, reserved-bit decoding, TCP
half-close, rejection before READY and failure isolation after READY.

Vector uses the same Request and data formats with all Portal outlets.

## UDP delivery and lifetime

Validate multiple destinations on one Flow, actual return addresses, empty
UDP payloads, missing or invalid addresses, and stream-derived ID boundaries.
Include missing QUIC DATAGRAM support, fragmented bodies, out-of-order delivery,
duplicate or conflicting fragments, and unknown or not-yet-ready routes. See
[UDP forwarding](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#udp-forwarding) and [QUIC UDP frames](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#quic-udp-frames).

Exercise control-stream FIN, reset and STOP_SENDING without relying on a CLOSE
DATAGRAM. Reassembly and queue pressure must not prevent unrelated Flows from
making progress.

Anywhere delivers IP replies to the tunnel with their source address and port.
A Flow for a Synthetic IP preserves that address on return. In the fixed-target
adapter used for chained UDP, numeric targets require an exact source IP and port
match. A Domain target accepts its own name or a numeric source on the target port.
For a numeric reply to a Domain target, only the source port is checked.
The adapter uses the address in the datagram without a DNS lookup.

## Morph

Cover disabled Morph and both Grades with both Ciphers. Check partial TCP I/O,
absolute Cipher offsets, exhaustion, and the 41- and 42-byte QUIC boundary.
Verify per-datagram Nonces when grouping datagrams for socket I/O. Compare
fixed inputs and expected bytes with the [Morph regression cases](testing.md#regression-requirements).

Exercise all three [TCP Prelude policies](configuration.md#tcp-morph-prelude).
Include invalid Tags, zero and replayed Counters, and incomplete or invalid
ClientHello input. Test that successful syntax acceptance commits the Counter
before any TLS response, including when later AuthFrame validation fails.
Check [Portal's socket closure policy](security.md#tcp-socket-closure) through
TLS and AuthFrame validation and confirm normal authenticated half-close.

### Morph UDP Prelude

Check one Prelude per new client socket, including when submission must be
retried. Test that Portal can process the first masked QUIC datagram when
the independent Prelude is lost, and that short datagrams get no response.
See the [Morph UDP envelope](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#morph-udp-envelope).

## Egress

Verify TLS registration and standby claim, including ACCEPTED, BUSY and
rejection when Portal uses a different outlet. For QUIC, verify the exact
stream 0 exchange and FINs on both sides. Check that a business stream
arriving before the complete ACCEPTED reply cannot trigger target access,
and that the wrong stream initiator closes the connection. See
[Egress registration](egress.md#registration).

Exercise TCP and UDP with different carrier choices on the two legs.
Check that Portal waits for downstream READY, uses each leg's own UDP
Flow IDs and framing, and preserves domain and source addresses in
bridged datagrams. Closing the selected carrier must release its Flows
while independent registrations stay available. See
[UDP bridging](egress.md#udp-identity-and-bridging) and
[registration ownership](egress.md#registration-ownership-and-lifetime).

## Validation and observation

See [Testing](testing.md) for transport and lifecycle checks.

Third-party observers use the separate [Telemetry JSON contract](telemetry.md).
Local IPC, discovery, process identity and statistics are implementation
interfaces, not requirements for a forwarding protocol peer.
