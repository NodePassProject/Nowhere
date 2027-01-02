# Egress Extension

Egress adds registered remote exits to [NW3](protocol.md). A Portal with
`out=egress` uses those connections to reach targets from the Egress hosts.
Vector uses the same NW3 Requests and payload formats for every Portal outlet.

## Contents

- [Roles and connections](#roles-and-connections)
- [Configure the peers](#configure-the-peers)
- [Authentication](#authentication)
- [Registration](#registration)
- [Business flows](#business-flows)
- [UDP identity and bridging](#udp-identity-and-bridging)
- [Registration ownership and lifetime](#registration-ownership-and-lifetime)
- [TLS Hydra](#tls-hydra)
- [Morph](#morph)
- [Observe registration](#observe-registration)
- [Validation](#validation)

## Roles and connections

The arrows show connection initiation. Traffic flows in both directions.

```text
               TLS / QUIC                   TLS / QUIC
+----------+                 +----------+                 +----------+
|  Vector  |---------------->|  Portal  |<----------------|  Egress  |
+----------+                 +----------+                 +----------+
                                                               |
                                                               | TCP / UDP
                                                               v
                                                          +----------+
                                                          |  Target  |
                                                          +----------+
```

Both Vector and Egress are transport clients of Portal. Vector initiates each
Flow on its leg. Portal initiates the corresponding Flow on the Egress leg,
and Egress opens the target connection or UDP outlet. Multiple Egress
instances register independently. Portal selects an Egress connection per
Flow, so the two legs may use different carriers.

## Configure the peers

Use the same Shared Key on Portal, Vector and Egress. Expose a Portal listener
for each carrier in use. The following example runs one Portal and two
Egress instances, one over each carrier.

```sh
nowhere "portal://KEY@*/tcp:2000/udp:2001?out=egress"
nowhere "egress://KEY@relay.example/tcp:2000?pin=TRUSTED_SHA256"
nowhere "egress://KEY@relay.example/udp:2001?pin=TRUSTED_SHA256"
```

Use Portal's verified certificate fingerprint for `TRUSTED_SHA256`. A
CA-issued certificate with a matching server name can use normal certificate
verification. Egress needs outbound access to Portal and to its targets.

Each Egress URL selects one carrier. The `HOST:PORT` shorthand selects QUIC.
Portal's `out=egress` conflicts with explicit `dial`, `dial4` and `dial6`.
On Egress, these options control target sockets and eligible target addresses.
See [Egress URL options](configuration.md#egress-url) and
[certificate trust](security.md#certificate-trust).

On a QUIC registration, `turbo=1` on Egress duplicates sends toward Portal.
Portal controls the return direction for every QUIC registration and Vector
connection. See [UDP Turbo](configuration.md#udp-turbo).

## Authentication

Egress uses the NW3 carrier requirements and exporter. Derive the Egress
role key from the same `auth_root` used for Vector authentication.

```text
egress_key = HMAC-SHA256(auth_root, "egress-authentication" || 0x01)
AuthFrame  = HMAC-SHA256(egress_key, transport || exporter)[0..16)
```

The transport discriminator is `01` for TLS/TCP and `02` for QUIC. Use the
label, exporter context and Shared Key encoding defined by
[NW3 authentication](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#authentication).

Portal compares both role tags in constant time. An AuthFrame must match
exactly one role, and Egress registration requires `out=egress`. One Shared
Key authorizes both roles. See [Shared Key authority](security.md#shared-key-authority).

## Registration

RegistrationResult is a single byte. Egress begins processing business
Requests after ACCEPTED.

| Byte | Result | Meaning |
| --- | --- | --- |
| `00` | ACCEPTED | Portal accepts the registration |
| `01` | BUSY | Portal's pending TLS registration capacity is full |

Invalid authentication or a disallowed Egress role closes the connection
without a RegistrationResult. BUSY, an unknown value, a missing result or
a timeout ends the registration attempt.

### TLS registration

Egress writes AuthFrame and waits for RegistrationResult on the same TLS
connection. After ACCEPTED, the connection stays in standby until Portal
claims it for one Flow or it closes. Portal ends the connection after BUSY.

```text
Egress                                                       Portal
   |                                                            |
   |---- AuthFrame -------------------------------------------->|
   |<--- RegistrationResult ------------------------------------|
   |                   Standby after ACCEPTED                   |
   |<--- Request on the selected TLS connection ----------------|
   |---- SetupResult ------------------------------------------>|
   |<=== TCP bytes or UoT after READY =========================>|
   |                                                            |
```

### QUIC registration

Egress sends AuthFrame on client-initiated bidirectional stream 0 and
finishes its write direction. Portal requires FIN directly after AuthFrame.
Portal writes ACCEPTED on that stream and finishes its write direction.
Egress reads the result byte and requires FIN directly after it. This
exchange creates a registration without a business Flow or UDP route.

Portal then uses server-initiated bidirectional business streams, starting
with stream 1. An Egress-initiated business stream violates the role direction
and closes the connection. The peers discard DATAGRAMs while registration is
pending. Egress bounds stream 0 acquisition, AuthFrame transmission and the
complete response with one registration deadline. See
[Timeout semantics](configuration.md#timeout-semantics).

```text
Egress                                                       Portal
   |                                                            |
   |---- Stream 0: AuthFrame + FIN ---------------------------->|
   |<--- Stream 0: ACCEPTED + FIN ------------------------------|
   |<--- Stream 1: Request -------------------------------------|
   |---- Stream 1: SetupResult -------------------------------->|
   |<=== TCP bytes or UDP DATAGRAMs after READY ===============>|
   |                                                            |
```

## Business flows

Portal chooses a registered connection and sends the NW3 Request. Egress
establishes the requested TCP target or prepares a UDP outlet and returns
SetupResult. Portal waits for Egress READY before confirming READY to Vector.
The legs use the shared NW3 [Flow setup](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#flow-setup),
[TCP forwarding](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#tcp-forwarding) and
[UDP forwarding](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#udp-forwarding) rules.

### Select a registered connection

Nowhere's Portal uses one FIFO across all registered Egress instances and
both carriers. It skips expired, closed or draining entries when selecting
a connection. A claimed TLS standby leaves the FIFO and serves one Flow.
A selected QUIC connection returns to the tail immediately and can carry
concurrent Flows on separate business streams.

```text
Registered connections (head at left)
   +----------+   +----------+   +----------+   +----------+
   | QUIC A   |-->| TLS B    |-->| QUIC C   |-->| TLS D    |
   +----------+   +----------+   +----------+   +----------+

After selecting QUIC A
   +----------+   +----------+   +----------+   +----------+
   | TLS B    |-->| QUIC C   |-->| TLS D    |-->| QUIC A   |
   +----------+   +----------+   +----------+   +----------+

After claiming TLS B
   +----------+   +----------+   +----------+
   | QUIC C   |-->| TLS D    |-->| QUIC A   |
   +----------+   +----------+   +----------+
```

A, B, C and D identify connections in this example. The queue orders
connection selection. Throughput and target reachability depend on the
selected connection and exit.

If the queue is empty, Portal waits for a registration. Waiting, claiming
the connection, opening a stream where applicable, writing the Request and
reading SetupResult share the `NOW_FLOW_SETUP_TIMEOUT` budget. Once selected,
the connection owns the Flow. Failure on that connection ends the attempt,
including when another connection becomes available.

## UDP identity and bridging

Use the [NW3 UDP Flow ID formula](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#quic-udp-control-stream)
with bit 0 of the raw QUIC stream ID set to 1 for the Portal initiator.
Stream 1 maps to Flow ID 1 if it carries a UDP Request. The last usable
raw server stream ID is `4294967289`. Registration stream 0 has no UDP
route. On exhaustion, the peers stop admitting new Flows, drain within a
bounded deadline and close the connection. Egress establishes a fresh
registration.

Portal bridges complete `Address || Payload` bodies. Each leg uses its own
framing, Flow ID, reassembly state and DATAGRAM size limit. The body can
carry a domain for Egress to resolve. Egress returns the source address
reported by its outlet. Target delivery errors can drop an individual
datagram while the UDP Flow stays active.

Closing either UDP tunnel ends the dependent bridge. QUIC control-stream
FIN, reset, STOP_SENDING, idle expiry and connection loss release the Flow
and its reassembly state even if a CLOSE DATAGRAM is lost.

## Registration ownership and lifetime

TLS standby is claimed once. A QUIC registration remains available until
its connection closes or starts draining. Cleanup removes the entry for
that registration. Independent registrations continue to serve new Flows.

```text
                  +-----------------------+
                  | Portal FIFO           |
                  +-----------+-----------+
                              | claim
              +---------------+---------------+
              |                               |
              v                               v
      +---------------+               +---------------+
      | QUIC carrier  |               | TLS standby   |
      +-------+-------+               +-------+-------+
              |                               |
      +-------+--------+                      v
      |                |              +---------------+
      v                v              | One Flow      |
+-----------+  +---------------+      +-------+-------+
| FIFO tail |  | Open stream   |              |
+-----------+  +---------------+              v
                                      +---------------+
                                      | Closed        |
                                      +---------------+
```

`NOW_PORTAL_TLS_IDLE_MAX` limits pending TLS registrations across all Egress
instances. The pending slot covers registrations being accepted and connections
in standby. A full pool returns BUSY. Claiming a standby releases that slot.
Its connection permit remains held until the Flow releases the carrier.

Both Portal and Egress expire unused TLS standbys after 120 seconds. Portal
ends its standby timer on claim. Egress ends its timer when it receives
FlowStart. A claim racing expiration can fail. Once active, the connection
follows the normal Flow lifetime.

Egress configures kernel TCP keepalive before the TLS handshake with a
15-second idle time, a 15-second probe interval and the system probe count.
Keepalive remains active through standby and forwarding. The standby
deadline stays fixed.

Both peers configure a 15-second QUIC keepalive interval and a transport
idle limit from `NOW_UDP_IDLE_TIMEOUT`. When a QUIC connection ends, Egress
waits `NOW_SERVICE_COOLDOWN` before connecting and registering again.
Connection loss ends every Flow that uses that connection. Shutdown cancels
registration waits and bounds the drain of owned resources. See
[Capacity and shutdown](operations.md#manage-capacity-and-shutdown).

## TLS Hydra

One supervisor per TLS Egress keeps a pending pool. The pool counts connections
being established, registering and waiting in standby. A connection leaves
the pool once it receives FlowStart.

| Event | Pending pool action |
| --- | --- |
| Start | Open one seed connection |
| FlowStart | Start up to two replacements, within `NOW_EGRESS_TLS_POOL_MAX` |
| Standby expires | Restore one seed if the pool is empty |
| Connection attempt fails | Restore one seed after `NOW_SERVICE_COOLDOWN` if the pool is empty |

Surplus standbys expire on their individual deadlines, so an idle pool
returns to one seed. Active Flows use the connections that Portal claimed.
See [Runtime environment](configuration.md#runtime-environment) for pool
capacity and cooldown defaults.

## Morph

Egress uses the transport client's send and receive keys, even for Flows
initiated by Portal. TLS Egress uses the authenticated TCP Prelude, Nonce and
continuous mask. QUIC Egress sends a UDP Prelude per new client socket and
applies Morph to each QUIC datagram. Peers match the Morph enable setting and,
when enabled, the Grade and Cipher. See [NW3 Morph](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#morph)
and [Morph settings](configuration.md#morph-settings).

## Observe registration

Use stderr to diagnose transport, registration and target errors. A TLS BUSY
response indicates that Portal's pending registration allowance is full.
An idle standby contributes no active business Flow to telemetry. Running
processes report their own status and counters.

Use Probe against Portal to exercise a TCP setup through the selected exit.

```sh
nowhere probe "vector://KEY@relay.example/udp:2001?pin=TRUSTED_SHA256" "example.com:443"
```

Probe reports `OK` when the selected Egress reaches READY and cleanup
completes. A `CLEANUP_FAILED` result means setup reached READY and cleanup
failed. See [Target setup diagnostics](operations.md#diagnose-target-setup)
and [Telemetry](telemetry.md).

## Validation

| Area | Cases |
| --- | --- |
| Authentication and registration | Both carrier tags, role rejection, ACCEPTED and TLS BUSY, QUIC FIN and registration deadline |
| Selection and ownership | Mixed-carrier FIFO, TLS single claim, QUIC rotation, expiration races and cleanup |
| TLS Hydra | Pending cap, demand growth, standby expiry, decay to one seed and cooldown |
| Forwarding and teardown | Reverse open, TCP half-close, addressed UDP bridging, lost carriers and unrelated Flow isolation |
| Morph | Prelude and role-relative masks on both carriers |

See [Interoperability](interoperability.md#egress) for peer checks and
[Testing](testing.md#regression-requirements) for Rust regression coverage.
