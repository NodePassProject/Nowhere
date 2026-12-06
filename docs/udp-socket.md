# UDP Socket Extension

An NW3 UDP Flow carries addressed datagrams in both directions. A single Flow
can send to multiple destinations and receive datagrams from their actual
sources. The same Request and datagram formats apply on the Vector–Portal
and Portal–Egress legs.

## Request and READY

The TCP Request is `00 || Target`. The UDP Request is the single byte `01`.
Bit 0 of FlowStart selects the Flow kind. A UDP receiver has the full Request
as soon as it reads that byte.

READY confirms that the UDP outlet is available. A Direct outlet binds at
least one permitted address family. A SOCKS5 outlet establishes its UDP
Association before READY. An Egress bridge waits for the selected Egress to
return READY before confirming the upstream Flow. DNS resolution and delivery
for each destination take place after READY.

## Datagram body

Each datagram contains `Address || Payload`. Address identifies the
destination on upload and the actual source on download. It uses the Core
Target encoding with a big-endian, nonzero port.

| Type | Address encoding |
|---|---|
| IPv4 | `01`, 4 address bytes, 2 port bytes |
| Domain | `03`, 1 length byte, 1–253 ASCII domain bytes, 2 port bytes |
| IPv6 | `04`, 16 address bytes, 2 port bytes |

Use the Core DNS label rules and ASCII IDNA wire form for domains. The complete
body is at most 65,535 bytes. A valid Address followed by zero bytes represents
an empty UDP payload. The local socket or relay may impose a smaller limit.

UoT prefixes the complete body with its two-byte length. QUIC DATA carries
the same body. QUIC FRAGMENT divides that body and uses its length as
`total_len`. The receiver parses the address after reassembly. For example,
`00 07 01 7f 00 00 01 00 35` is an empty UDP payload addressed to
`127.0.0.1:53` over UoT.

## Forwarding and lifetime

- Vector opens one NW3 Flow on the first valid packet from a SOCKS5 UDP
  Association and accepts datagrams from the association's client IP and port.
  If the upstream Flow ends while the SOCKS control connection is open, the
  next valid packet can open another Flow.
- Direct uses one unconnected UDP socket per available address family on the
  Flow. The dial policy governs source binding and eligible DNS candidates.
  Replies carry the sender IP and port reported by the bound socket.
- A Direct outlet resolves a domain and port on first use and records the
  endpoint after the local socket accepts the complete datagram. Each Flow
  retains up to 64 mappings, allocated on demand. Domain comparison is ASCII
  case-insensitive. A hit reuses the endpoint and marks it as most recently
  used. A successful insertion into a full cache evicts the least recently
  used mapping. The cache has no TTL and is released when the Flow closes.
- A send error or timeout on a cached endpoint drops the datagram and retains
  the mapping. If the endpoint's address family has been marked permanently
  failed, Direct discards that mapping on use and resolves again using the
  remaining socket. IP destinations use their supplied endpoint directly.
  Domain resolution takes place at the Direct outlet, on Portal or Egress.
- Outbound SOCKS5 uses one Association per Flow. Its UDP relay header adds
  three zero bytes before the NW3 body. Fragmented SOCKS UDP frames are
  discarded. The relay's returned address is preserved, including Domain.
- Portal reassembles and forwards the complete body unchanged to or from
  Egress. Each bridge leg applies its own Flow ID, stream framing or
  fragmentation.

Invalid addresses, oversize datagrams and per-target delivery failures drop a
single datagram. Truncated UoT frames, control shutdown and idle timeout end the
affected Flow. UDP byte counters, rate limits and NW3 byte budgets measure the
complete addressed body. Carrier framing, SOCKS prefix bytes and
retransmissions are outside this measurement.

## Interoperability

UDP peers use the addressed datagram format on both ends of each leg.
The ALPN is `nw3`. [Interoperability](interoperability.md) covers endpoint
authentication, Morph and Flow validation.
