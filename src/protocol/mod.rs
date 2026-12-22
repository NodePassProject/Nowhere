// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Nowhere wire codecs and the shared application protocol identifier.

mod auth;
mod datagram;
mod flow;
mod reassembly;
mod request;
mod result;
mod uot;
mod util;

pub(crate) use auth::{
    AUTH_EXPORTER_LABEL, AuthTransport, ConnectionRole, Credentials, TLS_EXPORTER_LEN, TlsExporter,
    encode_auth_frame, read_auth_frame,
};
pub(crate) use datagram::{
    DatagramReassembler, OwnedUdpFrame, ReassemblyConfig, ReassemblyOutcome, UDP_HEADER_LEN,
    UDP_PACKET_MAX, decode_udp_frame_owned, encode_udp_close, encode_udp_data_header,
    encode_udp_fragments,
};
pub(crate) use flow::{Carrier, FlowId, FlowKind, MAX_FLOW_ID, read_flow_start, udp_flow_id};
pub(crate) use request::{
    FlowRequest, TARGET_MAX_ENCODED_LEN, Target, TargetRef, decode_target, decode_target_ref,
    encode_flow_request_into, encode_target_into, read_request,
};
pub(crate) use result::{SetupResult, read_setup_result, write_setup_result};
pub(crate) use uot::write_udp_packet;

pub const ALPN: &[u8] = b"nw3";

#[cfg(test)]
#[path = "../tests/protocol/support.rs"]
pub(crate) mod test_support;
#[cfg(test)]
#[path = "../tests/protocol/mod.rs"]
mod tests;
