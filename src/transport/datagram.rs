// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! QUIC DATAGRAM transmission, framing, and MTU retry.

use std::future::Future;

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};

use crate::protocol::{FlowId, UDP_HEADER_LEN, encode_udp_data_header, encode_udp_fragments};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UdpDatagramSend {
    Sent,
    DroppedTooLarge,
}

pub(crate) async fn send_quic_udp_packet(
    conn: &quinn::Connection,
    flow_id: FlowId,
    next_packet_id: &mut u32,
    payload: &[u8],
    prepared: Option<&Bytes>,
) -> Result<UdpDatagramSend> {
    send_quic_udp_packet_with(
        flow_id,
        next_packet_id,
        payload,
        prepared,
        || conn.max_datagram_size(),
        |frame| conn.send_datagram_wait(frame),
    )
    .await
}

async fn send_quic_udp_packet_with<F>(
    flow_id: FlowId,
    next_packet_id: &mut u32,
    payload: &[u8],
    prepared: Option<&Bytes>,
    mut max_size: impl FnMut() -> Option<usize>,
    mut send: impl FnMut(Bytes) -> F,
) -> Result<UdpDatagramSend>
where
    F: Future<Output = std::result::Result<(), quinn::SendDatagramError>> + Send,
{
    for _ in 0..2 {
        let max_size = max_size().ok_or_else(|| anyhow!("QUIC DATAGRAM unsupported"))?;
        if payload.len().saturating_add(UDP_HEADER_LEN) <= max_size {
            let frame = match prepared {
                Some(frame) => frame.clone(),
                None => {
                    let header = encode_udp_data_header(flow_id)?;
                    let mut frame = BytesMut::with_capacity(UDP_HEADER_LEN + payload.len());
                    frame.extend_from_slice(&header);
                    frame.extend_from_slice(payload);
                    frame.freeze()
                }
            };
            match send(frame).await {
                Ok(()) => return Ok(UdpDatagramSend::Sent),
                Err(quinn::SendDatagramError::TooLarge) => continue,
                Err(error) => return Err(error.into()),
            }
        }

        let packet_id = take_packet_id(next_packet_id);
        let Ok(fragments) = encode_udp_fragments(flow_id, packet_id, payload, max_size) else {
            return Ok(UdpDatagramSend::DroppedTooLarge);
        };
        let mut retry = false;
        for fragment in fragments {
            match send(Bytes::from(fragment)).await {
                Ok(()) => {}
                Err(quinn::SendDatagramError::TooLarge) => {
                    retry = true;
                    break;
                }
                Err(error) => return Err(error.into()),
            }
        }
        if !retry {
            return Ok(UdpDatagramSend::Sent);
        }
    }
    Ok(UdpDatagramSend::DroppedTooLarge)
}

fn take_packet_id(next: &mut u32) -> u32 {
    let packet_id = (*next).max(1);
    *next = packet_id.wrapping_add(1).max(1);
    packet_id
}

#[cfg(test)]
#[path = "../tests/transport/datagram.rs"]
mod tests;
