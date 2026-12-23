// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! UDP packet ownership, transport I/O, and byte accounting.

use std::ops::Range;
use std::sync::atomic::Ordering;

use anyhow::{Result, bail};
use bytes::{Bytes, BytesMut};
use tokio::io::AsyncWriteExt;

use crate::common::BudgetedDatagram;
use crate::protocol::{
    UDP_HEADER_LEN, UDP_PACKET_MAX, decode_target_ref, encode_udp_data_header, write_udp_packet,
};
use crate::transport::UdpDatagramSend;

use super::{UdpReceiveTransport, UdpSendTransport, UdpTunnelReceiver, UdpTunnelSender};

impl UdpTunnelSender {
    pub(crate) async fn send(&mut self, payload: &[u8]) -> Result<bool> {
        self.send_inner(payload, None).await
    }

    pub(in crate::vector) async fn send_prefixed(&mut self, mut frame: BytesMut) -> Result<bool> {
        let UdpSendTransport::Quic { id, .. } = &self.transport else {
            bail!("prefixed UDP packet requires QUIC");
        };
        frame[..UDP_HEADER_LEN].copy_from_slice(&encode_udp_data_header(*id)?);
        let frame = frame.freeze();
        self.send_inner(&frame[UDP_HEADER_LEN..], Some(&frame))
            .await
    }

    async fn send_inner(&mut self, payload: &[u8], prepared: Option<&Bytes>) -> Result<bool> {
        if self.cancel.is_cancelled() {
            bail!("UDP Flow closed");
        }
        if payload.len() > UDP_PACKET_MAX {
            return Ok(false);
        }
        let sent = match &mut self.transport {
            UdpSendTransport::Stream { writer, .. } => {
                write_udp_packet(writer, payload).await?;
                writer.flush().await?;
                true
            }
            UdpSendTransport::Quic {
                connection,
                id,
                packet_id,
            } => {
                crate::transport::send_quic_udp_packet(
                    &connection.connection,
                    *id,
                    packet_id,
                    payload,
                    prepared,
                )
                .await?
                    == UdpDatagramSend::Sent
            }
        };
        if sent && self.account {
            self.stats
                .udp_upload_bytes
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
        }
        Ok(sent)
    }
}

impl UdpTunnelReceiver {
    pub(crate) async fn recv_into(
        &mut self,
        payload: &mut Vec<u8>,
    ) -> Result<Option<ReceivedUdpPacket>> {
        self.recv_into_with_prefix(payload, 0).await
    }

    pub(in crate::vector) async fn recv_into_with_prefix(
        &mut self,
        payload: &mut Vec<u8>,
        prefix_len: usize,
    ) -> Result<Option<ReceivedUdpPacket>> {
        while let Some(packet) = self.recv_body_with_prefix(payload, prefix_len).await? {
            if decode_target_ref(packet.payload(payload)).is_err() {
                continue;
            }
            if self.account {
                self.stats
                    .udp_download_bytes
                    .fetch_add(packet.len() as u64, Ordering::Relaxed);
            }
            return Ok(Some(packet));
        }
        Ok(None)
    }

    pub(crate) async fn recv_body(
        &mut self,
        payload: &mut Vec<u8>,
    ) -> Result<Option<ReceivedUdpPacket>> {
        self.recv_body_with_prefix(payload, 0).await
    }

    async fn recv_body_with_prefix(
        &mut self,
        payload: &mut Vec<u8>,
        prefix_len: usize,
    ) -> Result<Option<ReceivedUdpPacket>> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Ok(None),
            packet = async {
                match &mut self.transport {
                    UdpReceiveTransport::Stream { reader, framing } => {
                        Ok(framing.read_packet(reader, payload, prefix_len).await?
                            .map(|size| ReceivedUdpPacket::Buffered(prefix_len..prefix_len + size)))
                    }
                    UdpReceiveTransport::Quic(datagrams) => {
                        Ok(datagrams.recv().await.map(ReceivedUdpPacket::Owned))
                    }
                }
            } => packet,
        }
    }
}

pub(crate) enum ReceivedUdpPacket {
    Buffered(Range<usize>),
    Owned(BudgetedDatagram),
}

impl ReceivedUdpPacket {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Buffered(range) => range.len(),
            Self::Owned(bytes) => bytes.payload.len(),
        }
    }

    pub(crate) fn payload<'a>(&'a self, buffer: &'a [u8]) -> &'a [u8] {
        match self {
            Self::Buffered(range) => &buffer[range.clone()],
            Self::Owned(bytes) => &bytes.payload,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/vector/udp_flow/io.rs"]
mod tests;
