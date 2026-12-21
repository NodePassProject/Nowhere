# Operations

Inspect service state, diagnose setup and manage the lifetime of running instances.

## Contents

- [Read local status](#read-local-status)
- [Diagnose target setup](#diagnose-target-setup)
- [Check deployment settings](#check-deployment-settings)
- [Vector TLS Ember](#vector-tls-ember)
- [Monitor Egress](#monitor-egress)
- [Direct UDP delivery](#direct-udp-delivery)
- [Understand failure boundaries](#understand-failure-boundaries)
- [Manage capacity and shutdown](#manage-capacity-and-shutdown)

## Read local status

Read one snapshot from the local service processes:

```sh
nowhere status
```

Status discovers protected IPC endpoints, queries at most eight instances at a
time with a two-second deadline per instance, and exits without requiring a
terminal. Results are sorted by role, PID and instance ID. Successful snapshots
remain visible when another instance fails; partial failures are reported and
the command exits unsuccessfully. When no instances are discovered, it reports
`IDLE` and exits successfully.

| Display | Meaning |
|---|---|
| Role, PID, instance ID and endpoint | Process identity |
| TCP/UDP upload and download | Per-process TCP payload and UDP address plus payload |
| TCP/UDP Flows | Active business Flow owners |

Counters continue without clients. [JSON IPC](telemetry.md) carries statistics;
stdout carries startup, TLS fingerprint and graceful shutdown logs, while stderr
carries raw errors. Collectors must not add different processes' totals as unique
end-to-end bytes.

## Diagnose target setup

Perform one real TCP Flow setup using Vector's configured transport:

```sh
nowhere probe "vector://KEY@relay.example:2000?pin=TRUSTED_SHA256" "example.com:443"
```

Probe and fingerprint inspection require the same 32 lowercase hexadecimal
Shared Key characters as services, checked after URL decoding and before
connecting.

`in` is optional for probe. READY verifies the selected Portal output; probe
sends no target payload and does not verify an application protocol at the
target. Output failures return the fixed SetupResult described in the
[wire specification](protocol.md).

Read a presented certificate over TCP/TLS:

```sh
nowhere fingerprint "nowhere://KEY@relay.example:2000"
```

Match Portal's Morph settings. Use `morph=0` if Portal disables Morph.
With Morph enabled, specify non-default values such as `grade=full` or
`cipher=chacha` to match Portal's [Morph settings](configuration.md#morph-settings).
The `#NAME` fragment and an `sni` DNS name are
optional. Inspection uses TCP/TLS even with `net=udp`, so the shared
host and port must expose TLS. Compare the result through a trusted channel
before configuring a pin. See [Security](security.md#certificate-trust).

The default self-signed certificate changes on every Portal restart. Update
pinned clients after independently verifying the new fingerprint. Supplied
certificates can be reloaded as described in [certificate trust](security.md#certificate-trust).

Running `nowhere` without arguments displays help and exits normally.

## Check deployment settings

Expose the declared Portal carrier ports and the intended SOCKS ingress.
Confirm certificate trust, Morph agreement, the endpoint carrier, `in` and `out`.
Startup output shows the effective role URL with explicit defaults and redacted
credentials.

See [Configuration](configuration.md#startup-logs) for startup output and
[Platforms](platforms.md#network-exposure) for firewall and container exposure.

## Vector TLS Ember

Native Vector services using TLS prepare single-use standby connections after
real Flow requests have been written and flushed. TCP and UDP Flows share one
FIFO inventory per Vector instance. Ember is enabled automatically and requires
no configuration. It does not apply to QUIC, probe, or Egress.

A standby has completed TCP, optional Morph, TLS and AuthFrame transmission.
There is no separate authentication acknowledgement. Portal authenticates the
connection and waits for its Request within its existing handshake timeout.
Vector sends the Request only when a real Flow claims the connection. It waits
for READY before sending payload. Each claimed connection serves one Flow.

On a miss, Vector opens a cold connection immediately. After a successful
Request flush, Ember updates its demand credit and prepares missing connections
asynchronously, in parallel with the SetupResult wait. Credit starts at zero
and follows:

```text
credit = min(8, credit * exp(-gap / 1s) + 1)
target = floor(credit)
```

The gap is the elapsed monotonic time since the previous counted Flow request.
The inventory includes connections being established and those waiting to be
claimed. It is bounded at eight, has no minimum size, and receives no periodic
refill. Each preparation task holds a slot until it exits, including during
handoff and bounded shutdown. A lower target leaves existing standbys to
expire or be claimed.

Each preparation has its own `NOW_FLOW_SETUP_TIMEOUT` budget starting at
reservation. Connection preparation consumes sockets, TLS handshake work and Portal
connection permits. Once authenticated, a standby releases its
pre-authentication permit. Business Flow permits and logical traffic accounting
begin only with the normal Flow lifecycle.

Standbys expire after `min(27s, hs - max(500ms, hs / 10))`, where `hs` is the
Vector's effective `NOW_HANDSHAKE_TIMEOUT`. If the margin is at least `hs`,
the lifetime is `hs / 2`. The TTL starts after AuthFrame flush and no longer
applies after claim. Disconnected, expired and unexpected-response standbys
are discarded. Normal retirement attempts TLS close_notify with a bounded
wait. Failed preparations back off from 3s to 30s, doubling up to the cap.
Successful preparation resets the backoff. Subsequent real demand can
refill after the cooldown.

If a claimed connection returns INVALID_REQUEST, Vector may retry the Request
once on a cold TLS connection within the original Flow setup deadline. Other
setup errors end the attempt without replay. A transport failure or timeout
during setup on a claimed connection discards remaining standbys that were
ready at claim time. Later publications and ongoing preparations are preserved.
Service shutdown cancels and reclaims pending preparations and standbys.

## Monitor Egress

Read `nowhere status` on the Egress host to check process presence and active
Flows. Check stderr on Portal and Egress for registration or target errors.
Confirm target access with Probe through Portal. See
[Egress diagnostics](egress.md#observe-registration) for the command and
[Egress lifetimes](egress.md#registration-ownership-and-lifetime) for standby
and disconnect behavior.

## Direct UDP delivery

A Direct outlet on Portal or Egress opens one unconnected UDP socket per
available address family before returning READY. The dial policy controls
source binding and eligible DNS candidates. IP destinations use their
supplied address. Domain destinations are resolved at the outlet on demand.

Each Flow caches up to 64 domain and port mappings, allocated on demand.
The outlet inserts a mapping after a socket accepts the complete datagram.
Domain matching is ASCII case-insensitive. A hit makes the entry most
recently used, and a successful insertion at capacity evicts the least
recently used entry. The cache lives until Flow closure and uses no TTL.

A send error or timeout for a cached endpoint drops the datagram and retains
the mapping. If the socket family has permanently failed, the outlet
discards that mapping on use and resolves again for the remaining family.
`NOW_UDP_DIAL_TIMEOUT` bounds each Direct send, including lookup.

## Understand failure boundaries

| Failure | Effect |
|---|---|
| Flow setup or transport failure | Ends the affected Flow |
| Invalid UDP address or per-datagram delivery failure | Drops the affected datagram |
| Authentication or business Stream direction violation | Closes the connection |
| Egress connection loss | Ends every dependent bridge |
| UDP control FIN, RESET, STOP_SENDING, idle timeout or connection loss | Reclaims that Flow's routes and resources |

TLS is dedicated per Flow. QUIC carries business Streams in one initiation
direction. Reconnection starts new Flows. UDP control Streams remain open
through their lifetime; losing a CLOSE DATAGRAM does not keep a route alive.

## Manage capacity and shutdown

Admission and business resources are bounded. UDP budgets cover queued and
reassembly bytes; full Flow queues drop datagrams without blocking the
connection dispatcher. Flows using the same QUIC Egress connection share its
congestion and transport budgets.
Observe per-process and per-Flow behavior when choosing concurrency or rate
settings. Use [Testing](testing.md#performance-measurements) for measurements.

On Linux GNU builds, glibc heap fragmentation and retained free pages can keep
RSS elevated after QUIC traffic subsides. To test whether memory returns to the
OS sooner, start Nowhere with `MALLOC_MMAP_THRESHOLD_=32768`. This fixes the
glibc `mmap` threshold at 32 KiB and can increase CPU use through more memory
mapping and unmapping. Compare RSS and CPU under the same workload.
See the [glibc allocation tunables](https://sourceware.org/glibc/manual/latest/html_node/Memory-Allocation-Tunables.html).

Shutdown stops admission, cancels service work and drains within
`NOW_SHUTDOWN_TIMEOUT` (default `5s`). Tasks and owned resources are reclaimed;
active counters decrement with their owners. Pending handshakes, authentication
and Egress registration waits are cancelled without waiting for their timeouts.
A timed-out drain aborts remaining tasks. QUIC UDP ID exhaustion also stops new
Flows and closes or reconnects
after bounded drain, without an additional protocol frame.

See [process control](platforms.md#process-control) for native shutdown signals.
