# Configuration

Configure listeners, transport selection and a fixed exit with service URLs.

## Contents

- [Role URLs](#role-urls)
- [Endpoints](#endpoints)
- [Share links](#share-links)
- [Portal URL](#portal-url)
- [Vector URL](#vector-url)
- [Egress URL](#egress-url)
- [Startup logs](#startup-logs)
- [Parameter overview](#parameter-overview)
- [Rate limits](#rate-limits)
- [UDP Turbo](#udp-turbo)
- [Morph settings](#morph-settings)
- [Runtime environment](#runtime-environment)

## Role URLs

| Role | URL | Purpose |
|---|---|---|
| Portal | `portal://KEY@ENDPOINT` | TLS/QUIC listeners and one fixed exit |
| Vector | `vector://KEY@ENDPOINT?in=HOST:PORT` | Local SOCKS5 ingress and one connection carrier to Portal |
| Egress | `egress://KEY@ENDPOINT` | TLS or QUIC registration and target access |

`KEY` is percent-decoded once and used as text bytes. All three roles require
exactly 32 lowercase hexadecimal characters. Generate a key with
`nowhere generate-key` and use the same value on the peers. Service URLs do not
accept a password component or display-name fragment.

`ENDPOINT` selects the host, port and transport. Query parameters follow `?`
and are separated by `&`.

## Endpoints

All roles use the same endpoint grammar, with different carrier limits:

| ENDPOINT form | Portal | Vector | Egress |
|---|---|---|---|
| `HOST:PORT` | TLS and QUIC on the same port | TLS | QUIC |
| `HOST/tcp:PORT` | TLS listener | TLS connection | TLS connection |
| `HOST/udp:PORT` | QUIC listener | QUIC connection | QUIC connection |
| `HOST/tcp:PORT/udp:PORT` | Separate TLS and QUIC listener ports | Unsupported | Unsupported |

Portal paths declare one or two carriers. Vector paths declare exactly one
carrier; Egress paths also declare exactly one carrier. Both TLS and QUIC carry
TCP and UDP business Flows.

Each carrier may specify an address family:

| Carrier | Transport | Address family |
|---|---|---|
| `tcp` | TLS | IPv4 or IPv6 |
| `tcp4` | TLS | IPv4 only |
| `tcp6` | TLS | IPv6 only |
| `udp` | QUIC | IPv4 or IPv6 |
| `udp4` | QUIC | IPv4 only |
| `udp6` | QUIC | IPv6 only |

Use a DNS name, IPv4 address or bracketed IPv6 address for `HOST`. Portal also
accepts `*` for wildcard listeners. Vector and Egress require a concrete host.
A concrete IP must match the carrier's address family.
Ports are decimal integers in `1..=65535`.

Do not combine an authority port with a carrier path. Paths do not accept empty
segments, dot segments or a trailing slash. Portal's two carriers may appear in
either order, but TCP and UDP may each be declared only once, including their
family-specific forms.

Examples:

```text
portal://KEY@*:2000
portal://KEY@*/tcp4:2000/udp6:2001
vector://KEY@relay.example/tcp:2000?in=127.0.0.1:1080
vector://KEY@relay.example/udp:2001?in=127.0.0.1:1080
egress://KEY@[2001:db8::1]/udp6:2001
```

Unrestricted wildcard Portal listeners may omit an unavailable family with a
diagnostic on stderr. Explicit families and concrete binds fail on errors. See
[network exposure](platforms.md#network-exposure) for socket and firewall rules.

## Share links

Share links use a host and port:

```text
nowhere://KEY@HOST:PORT?net=tcp&morph=1&grade=core&cipher=aes#NAME
nowhere://KEY@HOST:PORT?net=udp&morph=0#NAME
```

Share links do not accept carrier paths. Use a concrete DNS name, IPv4 address
or bracketed IPv6 address. A display name as `#NAME` is recommended.
Percent-encode spaces and reserved characters in names.

Generated share links always include `net` and `morph`.
When Morph is enabled, include both `grade` and `cipher`.
When Morph is disabled, omit both.

On input, omitted parameters use their defaults.

Optional parameters:

| Parameter | Accepted value | Default | Purpose |
|---|---|---|---|
| `net` | `tcp` or `udp` | `tcp` | Client carrier: TLS or QUIC |
| `morph` | `0` or `1` | `1` | Morph enable switch. Peers must agree. |
| `grade` | `full` or `core` | `core` | [Masking grade](#morph-settings) |
| `cipher` | `chacha` or `aes` | `aes` | [Masking algorithm](#morph-settings) |

The `fingerprint` command uses the defaults above and additionally accepts
`sni`. Match Portal's Morph switch and, when enabled, its Grade and Cipher.
Inspection uses TCP/TLS even when the link specifies `net=udp`.
With Morph enabled, inspection validates `NOW_MORPH_TCP_PRELUDE`. See
[Operations](operations.md#diagnose-target-setup). Client applications define
their own support for additional share-link parameters.

## Portal URL

```text
portal://KEY@ENDPOINT[?out=EXIT]
```

Portal listens on `ENDPOINT` and uses one fixed `out` for all Flows.

| Parameter | Accepted value | Default | Purpose |
|---|---|---|---|
| `out` | `direct`, `egress` or `[USER:PASS@]HOST:PORT` | `direct` | Direct target access, registered Egress or a SOCKS5 upstream |
| `tls` | `1` or `2` | `1` | Generated certificate (`1`) or supplied PEM files (`2`) for TLS and QUIC |
| `crt` | Certificate-chain PEM path | Absent | Required exactly when `tls=2` |
| `key` | Private-key PEM path | Absent | Required exactly when `tls=2` |
| `dial` | IP literal or `auto` | `auto` | Outbound source binding; an IP restricts connections to its address family |
| `dial4` | IPv4 literal or `auto` | `auto` | IPv4 outbound source binding |
| `dial6` | IPv6 literal or `auto` | `auto` | IPv6 outbound source binding; IPv4-mapped addresses are invalid |
| `morph` | `0` or `1` | `1` | Morph enable switch. Peers must agree. |
| `grade` | `full` or `core` | `core` | [Masking grade](#morph-settings) |
| `cipher` | `chacha` or `aes` | `aes` | [Masking algorithm](#morph-settings) |
| `turbo` | `0` or `1` | `0` | [UDP Turbo](#udp-turbo) for local QUIC sends |
| `rate` | `0..=2147483647` Mbps | `0` | Vector-to-Target upload limit; `0` disables it |
| `etar` | `0..=2147483647` Mbps | `0` | Target-to-Vector download limit; `0` disables it |

`out=egress` accepts Egress on any enabled TLS or QUIC listener and conflicts
with explicit `dial`, `dial4` or `dial6`, including `auto`. See [Egress](egress.md) for registration and offline
behavior.

### Target source selection

`dial` is mutually exclusive with `dial4` and `dial6`. In the family-specific
form, an omitted family uses `auto`. An outbound socket with an explicit
source uses that address. A bind failure makes that source unavailable.
Direct UDP setup succeeds with at least one bound family. Portal applies the
dial policy to its outbound sockets, including connections to a SOCKS5 upstream.

A SOCKS5 outlet establishes one UDP association per Flow before READY.
It prepends the three-byte zero SOCKS header on upload and strips it on
download. Fragmented SOCKS UDP packets are discarded. The returned address
keeps its original type, including a domain.

### SOCKS credentials

Portal's SOCKS5 `out` and Vector's `in` split credentials at raw delimiters
before decoding each component once. Percent-encode reserved credential
characters. For example:

```text
out=a%3Ab:p%40ss@127.0.0.1:1080
```

The decoded username is `a:b` and the password is `p@ss`. Both components must
contain between 1 and 255 UTF-8 bytes.

## Vector URL

```text
vector://KEY@ENDPOINT?in=[USER:PASS@]HOST:PORT
```

Vector connects to Portal over the carrier selected by `ENDPOINT`.

| Parameter | Accepted value | Default | Purpose |
|---|---|---|---|
| `in` | `[USER:PASS@]HOST:PORT` | Required for a service; optional for probe | Local SOCKS5 listener, with optional authentication |
| `sni` | ASCII DNS name, empty or `none` | Endpoint host | Verified server name; empty or `none` uses the host |
| `pin` | 64 lowercase hexadecimal characters, empty or `none` | System CA and hostname verification | Exact certificate SHA-256; empty or `none` uses normal verification |
| `morph` | `0` or `1` | `1` | Morph enable switch. Peers must agree. |
| `grade` | `full` or `core` | `core` | [Masking grade](#morph-settings) |
| `cipher` | `chacha` or `aes` | `aes` | [Masking algorithm](#morph-settings) |
| `turbo` | `0` or `1` | `0` | [UDP Turbo](#udp-turbo) for local QUIC sends |
| `rate` | `0..=2147483647` Mbps | `0` | Vector-to-Target upload limit; `0` disables it |
| `etar` | `0..=2147483647` Mbps | `0` | Target-to-Vector download limit; `0` disables it |

Obtain a fingerprint with `nowhere fingerprint` and compare it through a trusted
channel before setting `pin`. See [certificate trust](security.md#certificate-trust).
Upload and download follow the Vector-to-Target business direction, regardless
of which transport peer establishes the connection.

### SOCKS5 ingress

Vector supports SOCKS5 CONNECT and UDP ASSOCIATE. It drops SOCKS UDP packets
with a nonzero fragmentation field. Each association owns an ephemeral UDP
socket tied to its TCP control connection and carries up to one active NW3
UDP Flow. The requested UDP source address must be an unspecified IP or the
TCP peer's IP. An association with no requested port uses the source port of
its first accepted datagram. The first valid packet opens the NW3 Flow. If
that Flow ends while the SOCKS control connection stays open, the next valid
packet can open another Flow.

Without `USER:PASS@`, the listener accepts unauthenticated SOCKS5 clients. SOCKS5
credentials and traffic on this application-to-Vector hop are not encrypted by
Nowhere. Bind to loopback or protect the listener and its UDP sockets with an
appropriate network boundary.

## Egress URL

```text
egress://KEY@ENDPOINT
```

Egress connects to Portal over its selected TLS or QUIC carrier and provides
target access. The `HOST:PORT` shorthand selects QUIC. See
[Configure the peers](egress.md#configure-the-peers) for TLS and QUIC deployment
commands.

| Parameter | Accepted value | Default | Purpose |
|---|---|---|---|
| `sni` | ASCII DNS name, empty or `none` | Endpoint host | Verified server name; empty or `none` uses the host |
| `pin` | 64 lowercase hexadecimal characters, empty or `none` | System CA and hostname verification | Exact certificate SHA-256; empty or `none` uses normal verification |
| `dial` | IP literal or `auto` | `auto` | Target source binding; an IP restricts target connections to its address family |
| `dial4` | IPv4 literal or `auto` | `auto` | IPv4 target source binding |
| `dial6` | IPv6 literal or `auto` | `auto` | IPv6 target source binding; IPv4-mapped addresses are invalid |
| `morph` | `0` or `1` | `1` | Morph enable switch. Peers must agree. |
| `grade` | `full` or `core` | `core` | [Masking grade](#morph-settings) |
| `cipher` | `chacha` or `aes` | `aes` | [Masking algorithm](#morph-settings) |
| `turbo` | `0` or `1` | `0` | [UDP Turbo](#udp-turbo) for local QUIC sends |
| `rate` | `0..=2147483647` Mbps | `0` | Vector-to-Target upload limit; `0` disables it |
| `etar` | `0..=2147483647` Mbps | `0` | Target-to-Vector download limit; `0` disables it |

Egress's `dial`, `dial4` and `dial6` follow the same mutual-exclusion and
explicit-bind rules as Portal. They bind outbound target sockets and filter
resolved target addresses. DNS lookup uses the host resolver; these options
do not select the DNS query's source address. Egress-to-Portal connections
use automatic source selection.

## Startup logs

Startup logs show role URLs with explicit defaults. Shared Key, SOCKS
credentials, `crt`, `key` and unknown options are omitted. Portal with
`out=egress` also omits source-binding parameters. These redacted URLs are
diagnostic views. They show the effective `morph` and include `grade` and
`cipher` when Morph is enabled. Services using QUIC include `turbo=0` or
`turbo=1` in the same URL.

## Parameter overview

A dash means that the role does not recognize the parameter.

| Parameter | Accepted value | Default | Portal | Vector | Egress |
|---|---|---|:---:|:---:|:---:|
| `in` | `[USER:PASS@]HOST:PORT` | Required for Vector service | — | Yes | — |
| `out` | `direct`, `egress`, `[USER:PASS@]HOST:PORT` | `direct` | Yes | — | — |
| `tls` | `1`, `2` | `1` | Yes | — | — |
| `crt` | Certificate-chain PEM path | Absent | Yes | — | — |
| `key` | Private-key PEM path | Absent | Yes | — | — |
| `sni` | ASCII DNS name, empty, `none` | Endpoint host | — | Yes | Yes |
| `pin` | 64 lowercase hex characters, empty, `none` | System CA and hostname verification | — | Yes | Yes |
| `dial` | IP literal, `auto` | `auto` | Yes | — | Yes |
| `dial4` | IPv4 literal, `auto` | `auto` | Yes | — | Yes |
| `dial6` | IPv6 literal, `auto` | `auto` | Yes | — | Yes |
| `morph` | `0`, `1` | `1` | Yes | Yes | Yes |
| `grade` | `full`, `core` | `core` | Yes | Yes | Yes |
| `cipher` | `chacha`, `aes` | `aes` | Yes | Yes | Yes |
| `turbo` | `0`, `1` | `0` | Yes | Yes | Yes |
| `rate` | `0..=2147483647` Mbps | `0` | Yes | Yes | Yes |
| `etar` | `0..=2147483647` Mbps | `0` | Yes | Yes | Yes |

## Rate limits

Each role applies `rate` and `etar` to the aggregate bytes it handles across
its Flows. TCP counts payload bytes. UDP counts the encoded address plus the
payload. Values are decimal megabits per second. A value of `0` disables the
corresponding limit. Each service applies its own limits. Carrier framing,
SOCKS relay prefixes, encryption overhead and retransmissions are excluded.

## UDP Turbo

Set `turbo=1` on the sending side of a QUIC link. The default is `0`.
For example, this Vector tries a second copy of each UDP datagram it sends
to Portal, including those carrying TCP Streams.

```text
vector://KEY@relay.example/udp:2000?in=127.0.0.1:1080&turbo=1
```

Vector and Egress each control their own sends to Portal. Portal controls its
sends to all QUIC peers on all its listeners. Enable both ends to cover both
directions. Each side can change its setting independently. Probe uses the
Vector URL. TLS-only services validate the switch and ignore its value.

Turbo submits each QUIC transmission twice in immediate succession, including
handshake packets, ACKs and stateless responses. The second attempt runs only
after the first succeeds. A failed copy is dropped. Each batch keeps its
segment order. With Morph enabled, each copy gets a fresh Nonce per segment
and the client sends one UDP Prelude per socket.

Budget roughly twice the outbound QUIC traffic on each enabled path.
Flow counters and `rate` and `etar` use the original business bytes. A shared
bottleneck can drop both copies or increase congestion. Portal disables QUIC
migration with Turbo, so a change of network or NAT port can interrupt active
Flows. See [UDP Turbo response limits](security.md#udp-turbo-response-limits).

## Morph settings

Nowhere defaults to `morph=1&grade=core&cipher=aes`. With Morph enabled,
both peers must use the same Grade and Cipher. Full masks all transport
bytes and Core masks selected ranges. Use `cipher=aes` for AES-128-CTR or
`cipher=chacha` for ChaCha20-IETF. Set `morph=0` to disable masking.
Nowhere validates Grade and Cipher even when Morph is disabled. See
[Morph in NW3](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#morph).

## Runtime environment

Set environment variables before starting the service. Byte sizes use integer
values; duration settings use values such as `5s` or `250ms`. Vector, Portal and
Egress validate all duration settings listed below at startup, including settings
not used by the selected role or carrier. Values must be positive, valid Unicode,
and fit the duration parser and timer implementation; UDP idle must also fit
QUIC's idle-timeout limit. Invalid values fail startup with the variable name.
Only unset variables use defaults.

`NOW_QUIC_UDP_QUEUE_BYTES` is also validated once at startup by all three roles,
including TLS-only configurations. It accepts positive integer byte counts up to
the smaller of `Semaphore::MAX_PERMITS` and `u32::MAX`. The saved value bounds each
QUIC connection's UDP queue and reassembly reservations, and Vector's separate
budget for local UDP packets. Both budgets account for the encoded address
and payload. Invalid values fail startup with the variable name.
`NOW_TCP_DATA_BUF_SIZE` is likewise validated at startup by all three roles and
must be in `1..=isize::MAX`. `NOW_PORTAL_TLS_IDLE_MAX` is validated by Portal
and Egress, including configurations that do not use TLS Egress registrations.

| Variable | Default | Purpose |
|---|---|---|
| `NOW_TCP_DATA_BUF_SIZE` | `32768` | TCP copy buffer bytes |
| `NOW_TCP_DIAL_TIMEOUT` | `15s` | TCP target dial limit |
| `NOW_UDP_DIAL_TIMEOUT` | `15s` | SOCKS UDP Association setup and per-datagram Direct send limit, including any DNS lookup |
| `NOW_HANDSHAKE_TIMEOUT` | Shared Key-derived `3s`–`30s` | Transport/authentication limit |
| `NOW_FLOW_SETUP_TIMEOUT` | `20s` | Complete Flow setup operation deadline |
| `NOW_TCP_READ_TIMEOUT` | `30s` | TCP half-close completion limit |
| `NOW_UDP_IDLE_TIMEOUT` | `120s` | UDP Flow/QUIC idle limit |
| `NOW_QUIC_UDP_QUEUE_BYTES` | `4194304` | Connection-wide queue/reassembly reservation |
| `NOW_SHUTDOWN_TIMEOUT` | `5s` | Bounded drain |
| `NOW_RELOAD_INTERVAL` | `1h` | Minimum interval between supplied-certificate reload attempts |
| `NOW_SERVICE_COOLDOWN` | `3s` | Egress reconnect and failed-seed backoff |
| `NOW_EGRESS_TLS_POOL_MAX` | `128` | Maximum pending connections in the [TLS Hydra pool](egress.md#tls-hydra) per process |
| `NOW_PORTAL_TLS_IDLE_MAX` | `128` | [Portal-wide TLS Egress pending capacity](egress.md#registration-ownership-and-lifetime), 1–1023 |
| `NOW_TRANSPORT_MEMORY_PROFILE` | `throughput` | QUIC window profile |
| `NOW_MORPH_TCP_PRELUDE` | `fade` | [Morph TCP Prelude policy](#tcp-morph-prelude): `fade`, `full8` or `low7` |
| `NOW_MORPH_UDP_PRELUDE` | `fade` | [Morph UDP Prelude policy](#udp-morph-prelude): `fade`, `full8` or `low7` |

### Timeout semantics

When `NOW_HANDSHAKE_TIMEOUT` is unset, each instance derives its default once
from the URL-decoded, validated Shared Key bytes:

```text
digest = HMAC-SHA256(key = SharedKey, data = "nowhere/handshake-timeout")
value = BE64(digest[0..8])
timeout = (3000 + 100 * (value % 271)) ms
```

The key is used as ASCII bytes, without hexadecimal decoding. The label is the
exact ASCII string shown, with no suffix or NUL. The 271 possible values span
3.0–30.0 seconds in 100ms steps. For example, Shared Key
`0123456789abcdef0123456789abcdef` produces `9100ms`. The same key produces the
same default in Portal, Vector, Egress, Probe and certificate fingerprint queries,
regardless of TLS/QUIC or Morph. Instances with different keys are independent.

An explicit value takes precedence, must meet the duration validation above, and
may be outside the derived range. Services save the effective value at startup.
Connections, reconnects and Flows reuse that value. Vector's SOCKS5 handshake
and TLS UDP tunnel close also use the instance value. Flow setup has a separate
20s default deadline, which can expire before a longer handshake budget.

- **Operation Deadline:** one budget for an operation, without restarting it at
  each stage. Vector TCP and UDP setup share `NOW_FLOW_SETUP_TIMEOUT` from the
  start of setup through READY, including DNS, connection acquisition, initial
  TLS/QUIC handshakes, reuse/lock and Stream-credit waits, AuthFrame and request
  writes, and result reads. Handshake stage limits also apply within that budget.
  Probe uses the same Vector setup operation with a separate cleanup budget.
  Portal-to-Egress [Flow setup](egress.md#select-a-registered-connection) uses
  one `NOW_FLOW_SETUP_TIMEOUT`. Egress uses one `NOW_HANDSHAKE_TIMEOUT` for its
  [QUIC registration exchange](egress.md#quic-registration) after connecting.
  `NOW_TCP_READ_TIMEOUT` is a completion deadline for the remaining TCP direction
  after the other direction finishes normally (Half-Close). Traffic does not
  restart it; it is not a timeout on every TCP read.
- **Idle Timeout:** `NOW_UDP_IDLE_TIMEOUT` controls UDP Flow activity and QUIC
  transport idle timeouts. It does not cap the total lifetime of an active
  Flow. Fully open TCP Flows have no read-idle timeout.
- **Fixed TTL:** unused [TLS Egress standbys](egress.md#registration-ownership-and-lifetime)
  expire after `120s` on each peer. UDP fragment reassembly expires after `10s`.

Setup deadlines end at READY; they do not limit established Flow lifetimes.

### QUIC window profiles

| Profile | Stream receive | Connection receive | Send window |
|---|---:|---:|---:|
| `memory` | 4 MiB | 16 MiB | 8 MiB |
| `balanced` | 4 MiB | 16 MiB | 16 MiB |
| `throughput` | 4 MiB | 32 MiB | 32 MiB |

The 4 MiB per-stream window leaves connection credit for other streams when a
reader stalls and limits out-of-order buffering on that stream. It can limit
single-stream throughput on high-RTT paths.

Portal uses a 64 KiB connection receive window before authentication and raises
it after success. Transport windows are separate from UDP application budgets
and do not represent total process memory.

### TCP Morph prelude

`NOW_MORPH_TCP_PRELUDE` selects the base generation policy for Vector,
Egress and certificate inspection. Morph TCP uses that base to encode the
authenticated Prelude. Portal accepts all three distributions through one
decoder. See [Morph TCP Prelude](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#morph-tcp-prelude).

| Policy | Distribution of the 64 base bytes |
|---|---|
| `fade` (default) | Choose independent uniform offsets `A` in 8–12 and `B` in 16–32. Use printable ASCII at `[0,A)`, low7 at `[A,B)` and full8 at `[B,64)`. |
| `full8` | Sample each byte uniformly from `0x00–0xff`. |
| `low7` | Sample each byte uniformly from `0x00–0x7f`. |

Printable ASCII is sampled uniformly from `0x20–0x7e`. All policies use a
cryptographically secure random source. Authentication encoding preserves
the first 32 bytes and the high bit of each tail byte.

### UDP Morph prelude

`NOW_MORPH_UDP_PRELUDE` selects the generation policy for each new Morph QUIC
client socket of Vector or Egress. The setting is local to the sender. See
[Morph UDP envelope](https://github.com/NodePassProject/Nowhere-Protocol/blob/main/PROTOCOL.md#morph-udp-envelope).

| Policy | Distribution of the 12 bytes |
|---|---|
| `fade` (default) | 2 printable ASCII bytes, 8 low7 bytes and 2 full8 bytes |
| `full8` | 12 full8 bytes |
| `low7` | 12 low7 bytes |

On `WouldBlock`, Nowhere retries the same pending Prelude bytes. A successful
submission consumes the Prelude even if the QUIC datagram must be retried.
Other Prelude send errors propagate through the QUIC socket.
