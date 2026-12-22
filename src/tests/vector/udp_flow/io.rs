// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! UDP stream send completion, packet payload ownership, and receive-budget tests.

use std::future::poll_fn;
use std::io::{Error, ErrorKind};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{BufWriter, DuplexStream, duplex};
use tokio::time::timeout;

use crate::protocol::Target;
use crate::protocol::test_support::{addressed_datagram, read_udp_packet};
use crate::transport::Stats;

use super::*;

fn buffered_stream_sender(writer: DuplexStream) -> UdpTunnelSender {
    UdpTunnelSender {
        transport: UdpSendTransport::Stream {
            writer: Box::pin(BufWriter::with_capacity(64, writer)),
            handshake_timeout: Duration::from_secs(1),
        },
        stats: Arc::new(Stats::default()),
        account: true,
        cancel: tokio_util::sync::CancellationToken::new(),
    }
}

#[tokio::test]
async fn stream_send_flushes_a_single_packet_after_backpressure() {
    let (writer, mut peer) = duplex(1);
    let mut sender = buffered_stream_sender(writer);
    let stats = Arc::clone(&sender.stats);
    let body = b"\x01\x7f\x00\x00\x01\x00\x35ok";
    let send = sender.send(body);
    tokio::pin!(send);

    poll_fn(|cx| {
        assert!(send.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert_eq!(stats.udp_upload_bytes.load(Ordering::Relaxed), 0);

    let (sent, received) = timeout(Duration::from_secs(1), async {
        tokio::join!(send, read_udp_packet(&mut peer))
    })
    .await
    .expect("single UDP frame stalled after the peer began reading");
    assert!(sent.unwrap());
    assert_eq!(received.unwrap().as_deref(), Some(body.as_slice()));
    assert_eq!(
        stats.udp_upload_bytes.load(Ordering::Relaxed),
        body.len() as u64
    );
}

#[tokio::test]
async fn stream_send_propagates_flush_error_without_accounting() {
    let (writer, peer) = duplex(1);
    let mut sender = buffered_stream_sender(writer);
    drop(peer);

    let error = timeout(
        Duration::from_secs(1),
        sender.send(b"\x01\x7f\x00\x00\x01\x00\x35ok"),
    )
    .await
    .expect("UDP send stalled with a closed peer")
    .expect_err("UDP send succeeded despite a flush error");
    assert_eq!(
        error.downcast_ref::<Error>().map(Error::kind),
        Some(ErrorKind::BrokenPipe)
    );
    assert_eq!(sender.stats.udp_upload_bytes.load(Ordering::Relaxed), 0);
}

#[test]
fn buffered_packet_borrows_the_original_payload_range_including_empty_packets() {
    let buffer = b"SOCKS headerpayload";
    for range in [
        0..buffer.len(),
        12..buffer.len(),
        buffer.len()..buffer.len(),
    ] {
        let packet = ReceivedUdpPacket::Buffered(range.clone());
        assert_eq!(packet.len(), range.len());
        let payload = packet.payload(buffer);
        assert_eq!(payload, &buffer[range.clone()]);
        assert_eq!(payload.as_ptr(), buffer[range].as_ptr());
    }
}

#[test]
fn owned_quic_packet_retains_budget_until_consumed() {
    let payload = Bytes::from_static(b"zero-copy");
    let pointer = payload.as_ptr();
    let budget = Arc::new(tokio::sync::Semaphore::new(9));
    let permit = crate::common::reserve_udp_budget(budget.clone(), 9).unwrap();
    let packet = ReceivedUdpPacket::Owned(BudgetedDatagram::new(payload, permit));
    assert_eq!(packet.payload(&[]).as_ptr(), pointer);
    assert_eq!(budget.available_permits(), 0);
    drop(packet);
    assert_eq!(budget.available_permits(), 9);
}

#[tokio::test]
async fn owned_quic_receive_does_not_allocate_stream_storage() {
    let (sender, datagrams) = tokio::sync::mpsc::channel(1);
    let body = b"\x01\x7f\x00\x00\x01\x00\x35ok";
    let budget = Arc::new(tokio::sync::Semaphore::new(body.len()));
    let permit = crate::common::reserve_udp_budget(budget.clone(), body.len()).unwrap();
    sender
        .send(BudgetedDatagram::new(Bytes::from_static(body), permit))
        .await
        .unwrap();
    let mut receiver = UdpTunnelReceiver {
        transport: UdpReceiveTransport::Quic(datagrams),
        stats: Arc::new(crate::transport::Stats::default()),
        account: true,
        cancel: tokio_util::sync::CancellationToken::new(),
    };
    let mut buffer = Vec::new();
    let packet = receiver.recv_into(&mut buffer).await.unwrap().unwrap();
    assert_eq!(packet.payload(&buffer), body);
    assert_eq!(buffer.capacity(), 0);
    assert_eq!(budget.available_permits(), 0);
    drop(packet);
    assert_eq!(budget.available_permits(), 9);
}

#[tokio::test]
async fn invalid_quic_body_releases_budget_before_next_valid_packet() {
    let (sender, datagrams) = tokio::sync::mpsc::channel(2);
    let invalid = Bytes::from_static(b"\x01\x7f");
    let valid = Bytes::from_static(b"\x01\x7f\x00\x00\x01\x00\x35");
    let budget = Arc::new(tokio::sync::Semaphore::new(invalid.len() + valid.len()));
    for payload in [invalid, valid.clone()] {
        let permit = crate::common::reserve_udp_budget(budget.clone(), payload.len()).unwrap();
        sender
            .send(BudgetedDatagram::new(payload, permit))
            .await
            .unwrap();
    }
    drop(sender);
    let mut receiver = UdpTunnelReceiver {
        transport: UdpReceiveTransport::Quic(datagrams),
        stats: Arc::new(Stats::default()),
        account: false,
        cancel: tokio_util::sync::CancellationToken::new(),
    };
    let mut buffer = Vec::new();
    let packet = receiver
        .recv_into_with_prefix(&mut buffer, 3)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buffer.capacity(), 0);
    assert_eq!(packet.payload(&[]), valid);
    assert_eq!(budget.available_permits(), 2);
    assert_eq!(receiver.stats.udp_download_bytes.load(Ordering::Relaxed), 0);
    drop(packet);
    assert_eq!(budget.available_permits(), 9);
}

#[tokio::test]
async fn prefixed_stream_receive_validates_and_accounts_only_the_addressed_body() {
    let (reader, mut writer) = duplex(128 * 1024);
    let mut receiver = UdpTunnelReceiver {
        transport: UdpReceiveTransport::Stream {
            reader: Box::pin(reader),
            framing: Default::default(),
        },
        stats: Arc::new(Stats::default()),
        account: true,
        cancel: tokio_util::sync::CancellationToken::new(),
    };
    let mut buffer = Vec::new();
    let target = Target::domain("Sender.test", 53).unwrap();
    let mut total = 0;
    for size in [UDP_PACKET_MAX - target.encoded_len().unwrap(), 0, 5] {
        let body = addressed_datagram(&target, &vec![42; size]);
        write_udp_packet(&mut writer, &[]).await.unwrap();
        write_udp_packet(&mut writer, &[3, 1, b'-', 0, 53])
            .await
            .unwrap();
        write_udp_packet(&mut writer, &body).await.unwrap();
        let packet = receiver
            .recv_into_with_prefix(&mut buffer, 3)
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(&packet, ReceivedUdpPacket::Buffered(range) if *range == (3..3 + body.len()))
        );
        assert_eq!(packet.payload(&buffer), body);
        assert_eq!(packet.payload(&buffer).as_ptr(), buffer[3..].as_ptr());
        assert_eq!(packet.len(), body.len());
        assert!(buffer.capacity() <= UDP_PACKET_MAX + 3);
        total += body.len() as u64;
        assert_eq!(
            receiver.stats.udp_download_bytes.load(Ordering::Relaxed),
            total
        );
    }
    receiver.cancel.cancel();
    assert!(
        receiver
            .recv_into_with_prefix(&mut buffer, 3)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        receiver.stats.udp_download_bytes.load(Ordering::Relaxed),
        total
    );
}
