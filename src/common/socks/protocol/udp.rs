// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! SOCKS5 UDP packet headers and payload framing.

use crate::protocol::{UDP_PACKET_MAX, decode_target_ref};
use crate::transport::reserve_bounded;

pub(crate) fn unwrap_socks_datagram(packet: &[u8]) -> Option<&[u8]> {
    let body = packet.strip_prefix(&[0, 0, 0])?;
    (body.len() <= UDP_PACKET_MAX && decode_target_ref(body).is_ok()).then_some(body)
}

pub(crate) fn wrap_socks_datagram(packet: &mut Vec<u8>, datagram: &[u8]) {
    packet.clear();
    reserve_bounded(packet, 3 + datagram.len(), 3 + UDP_PACKET_MAX);
    packet.extend_from_slice(&[0, 0, 0]);
    packet.extend_from_slice(datagram);
}
