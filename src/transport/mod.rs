// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Transport connections, Morph, flow control, and asynchronous I/O.

mod client;
mod datagram;
mod morph;
mod owned_io;
mod quic;
mod quic_runtime;
mod turbo;

pub(crate) use client::{
    CarrierMode, ClientTls, PortalClientConfig, connect_quic, fetch_certificate_fingerprint,
    require_quic_nw3,
};
pub(crate) use datagram::{UdpDatagramSend, send_quic_udp_packet};
pub(crate) use morph::{
    AuthenticatedPrelude, ClientPrelude, MorphKeys, MorphTcpStream, UdpRole, configure_morph_mtu,
    morph_endpoint_config, parse_morph, validate_tcp_prelude_env, validate_udp_prelude_env,
    wrap_morph_client_udp_socket, wrap_morph_udp_socket,
};
pub(crate) use owned_io::{AsyncReadAny, AsyncWriteAny, read_with_flush};
pub(crate) use quic::transport_flow_control;
pub(crate) use quic_runtime::{QuicConnection, QuicOwner, UdpRoute};
pub(crate) use turbo::{parse_turbo, turbo_query, wrap_turbo_udp_socket};
