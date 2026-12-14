// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! UDP route activation, Egress validation, idle timeout, and SOCKS receive storage tests.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::DuplexStream;
use tokio::net::{TcpListener, UdpSocket};

use crate::common::{
    COMMAND_UDP_ASSOCIATE, DialPolicy, OutboundDialer, REPLY_SUCCEEDED, SocksAddress, SocksConfig,
    authenticate, encode_udp_packet_into, read_request, write_reply,
};
use crate::protocol::Target;
use crate::protocol::test_support::{addressed_datagram, encode_udp_data, read_udp_packet};

use super::*;

#[tokio::test]
async fn pending_udp_route_survives_flow_id_exhaustion_after_ready() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let (_server, _endpoint, peer, connection, forward) =
            crate::portal::tests::quic_forwarder().await;
        let (mut request, mut response) = peer.open_bi().await.unwrap();
        request.write_all(&[1]).await.unwrap();
        let (send, mut recv) = connection.connection.accept_bi().await.unwrap();
        assert_eq!(
            crate::protocol::read_flow_start(&mut recv).await.unwrap(),
            Some(crate::protocol::FlowKind::Udp)
        );
        let id = connection.flow_id(u64::from(send.id())).unwrap();
        let pending = connection.register(id).unwrap();
        let mut incoming = Incoming::Quic {
            send,
            recv,
            connection: connection.clone(),
        };
        incoming.result(SetupResult::Ready).await.unwrap();
        assert_eq!(
            crate::protocol::read_setup_result(&mut response)
                .await
                .unwrap(),
            SetupResult::Ready
        );
        assert!(
            connection
                .flow_id(u64::from(crate::protocol::MAX_FLOW_ID) * 4)
                .is_err()
        );
        assert!(connection.draining.is_cancelled());
        let mut tunnel = incoming
            .into_udp(
                forward.stats.clone(),
                forward.runtime.handshake_timeout,
                Some(pending),
            )
            .unwrap();
        tunnel.activate();
        let body = addressed_datagram(&Target::Ip("127.0.0.1:53".parse().unwrap()), b"ready");
        peer.send_datagram(encode_udp_data(id, &body).unwrap().into())
            .unwrap();
        let mut buffer = Vec::new();
        let packet = tunnel.recv_into(&mut buffer).await.unwrap().unwrap();
        assert_eq!(packet.payload(&buffer), body);
        tunnel.close().await;
        connection.close();
    })
    .await
    .unwrap();
}

fn stream_tunnel(stream: DuplexStream, stats: Arc<crate::transport::Stats>) -> UdpTunnel {
    let (reader, writer) = tokio::io::split(stream);
    UdpTunnel::stream(
        Box::pin(reader),
        Box::pin(writer),
        crate::vector::TcpTunnelGuard { _flow: None },
        stats,
        false,
        Duration::from_secs(1),
    )
}

fn egress_bridge(
    idle: Duration,
) -> (
    Arc<Forwarder>,
    DuplexStream,
    DuplexStream,
    tokio::task::JoinHandle<Result<()>>,
) {
    let mut portal = crate::Portal::new(
        url::Url::parse("portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000?out=egress")
            .unwrap(),
        crate::common::Logger,
    )
    .unwrap();
    let forward = &mut Arc::get_mut(&mut portal.inner).unwrap().forward;
    Arc::get_mut(forward).unwrap().runtime.udp_idle_timeout = idle;
    let (input, client) = tokio::io::duplex(4096);
    let (output, egress) = tokio::io::duplex(4096);
    let mut input = stream_tunnel(input, forward.stats.clone());
    let target = stream_tunnel(output, forward.stats.clone());
    let input_cancel = input.cancellation();
    let target_cancel = target.cancellation();
    let task = tokio::spawn({
        let forward = forward.clone();
        async move {
            relay_udp(
                &forward,
                &mut input,
                &mut UdpTarget::Tunnel(target),
                CancellationToken::new(),
                input_cancel,
                target_cancel,
                &mut Vec::new(),
            )
            .await
        }
    });
    (forward.clone(), client, egress, task)
}

#[tokio::test]
async fn egress_bridge_drops_only_invalid_bodies_in_both_directions() {
    let (forward, mut client, mut egress, task) = egress_bridge(Duration::from_secs(3));
    let invalid = [
        vec![],
        vec![9],
        vec![1, 127, 0],
        vec![1, 127, 0, 0, 1, 0, 0],
        vec![3, 0, 0, 53],
        vec![3, 3, b'a', b' ', b'b', 0, 53],
    ];
    let bodies = [
        addressed_datagram(&Target::domain("Upstream.test", 3478).unwrap(), b""),
        addressed_datagram(&Target::Ip("192.0.2.1:53".parse().unwrap()), b"payload"),
        addressed_datagram(&Target::Ip("[2001:db8::1]:53".parse().unwrap()), b"v6"),
    ];
    let mut total = 0;
    tokio::time::timeout(Duration::from_secs(2), async {
        for bad in invalid {
            for good in &bodies {
                crate::protocol::write_udp_packet(&mut client, &bad)
                    .await
                    .unwrap();
                crate::protocol::write_udp_packet(&mut client, good)
                    .await
                    .unwrap();
                assert_eq!(read_udp_packet(&mut egress).await.unwrap().unwrap(), *good);
                crate::protocol::write_udp_packet(&mut egress, &bad)
                    .await
                    .unwrap();
                crate::protocol::write_udp_packet(&mut egress, good)
                    .await
                    .unwrap();
                assert_eq!(read_udp_packet(&mut client).await.unwrap().unwrap(), *good);
                total += good.len() as u64;
            }
        }
        while forward.stats.udp_download_bytes.load(Ordering::Relaxed) != total {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        forward.stats.udp_upload_bytes.load(Ordering::Relaxed),
        total
    );
    assert_eq!(
        forward.stats.udp_download_bytes.load(Ordering::Relaxed),
        total
    );
    forward.shutdown.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn invalid_bridge_packets_do_not_extend_idle_timeout() {
    let idle = Duration::from_millis(150);
    let (forward, mut client, mut egress, task) = egress_bridge(idle);
    let start = tokio::time::Instant::now();
    tokio::select! {
        biased;
        result = task => result.unwrap().unwrap(),
        _ = async {
            loop {
                crate::protocol::write_udp_packet(&mut client, &[9]).await.unwrap();
                crate::protocol::write_udp_packet(&mut egress, &[9]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        } => unreachable!(),
        _ = tokio::time::sleep(idle * 4) => panic!("invalid datagrams kept the bridge alive"),
    }
    assert!(start.elapsed() >= idle);
    assert_eq!(forward.stats.udp_upload_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(forward.stats.udp_download_bytes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn socks_target_receiver_preserves_address_and_releases_storage_before_waiting() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_address = relay.local_addr().unwrap();
        let config = SocksConfig::from_url(
            &url::Url::parse(&format!("portal://key@127.0.0.1:2000?out={}", listener.local_addr().unwrap())).unwrap(),
        ).unwrap();
        let proxy = tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            authenticate(&mut control, None).await.unwrap();
            assert_eq!(read_request(&mut control).await.unwrap().command, COMMAND_UDP_ASSOCIATE);
            write_reply(&mut control, REPLY_SUCCEEDED, &SocksAddress::Ip(relay_address)).await.unwrap();
            let mut request = [0; 64];
            let (_, client) = relay.recv_from(&mut request).await.unwrap();
            let mut frame = Vec::new();
            for payload in [b"payload".as_slice(), b""] {
                encode_udp_packet_into(&mut frame, &SocksAddress::Ip("192.0.2.1:53".parse().unwrap()), payload).unwrap();
                relay.send_to(&frame, client).await.unwrap();
            }
            control
        });
        let socket = OutboundDialer::new(DialPolicy::default(), config)
            .open_udp(Duration::from_secs(1))
            .await.unwrap();
        assert!(socket.send(&addressed_datagram(&Target::domain("example.com", 53).unwrap(), b"request"), &mut UdpSendState::default()).await);
        let _control = proxy.await.unwrap();
        let mut receiver = TargetReceiver::Network(&socket);
        let mut buffer = Vec::with_capacity(u16::MAX as usize + 262);
        for expected in [b"payload".as_slice(), b""] {
            let packet = receiver.recv(&mut buffer).await.unwrap().unwrap();
            assert!(matches!(&packet, crate::vector::ReceivedUdpPacket::Buffered(range) if range.start == 0));
            let body = addressed_datagram(&Target::try_from("192.0.2.1:53").unwrap(), expected);
            assert_eq!(packet.payload(&buffer), body);
            assert_eq!(buffer.len(), body.len());
        }
        let mut receiving = Box::pin(receiver.recv(&mut buffer));
        std::future::poll_fn(|cx| {
            assert!(receiving.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        }).await;
        drop(receiving);
        assert_eq!(buffer.capacity(), 0);
    }).await.unwrap();
}

#[tokio::test]
async fn blocked_download_retains_only_the_payload_and_still_cancels_or_times_out() {
    for timeout in [false, true] {
        let portal = crate::Portal::new(
            url::Url::parse("portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000").unwrap(),
            crate::common::Logger,
        )
        .unwrap();
        let mut inner = portal.inner;
        let forward =
            std::sync::Arc::get_mut(&mut std::sync::Arc::get_mut(&mut inner).unwrap().forward)
                .unwrap();
        forward.runtime.udp_idle_timeout = Duration::from_millis(100);
        let socket = OutboundDialer::new("127.0.0.1".into(), None)
            .open_udp(Duration::from_secs(1))
            .await
            .unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let probe = addressed_datagram(&Target::Ip(peer.local_addr().unwrap()), b"probe");
        assert!(socket.send(&probe, &mut UdpSendState::default()).await);
        let (_, source) = peer.recv_from(&mut [0; 16]).await.unwrap();
        peer.connect(source).await.unwrap();
        let mut target = UdpTarget::Network(socket);
        let (stream, mut downstream) = tokio::io::duplex(1);
        let (reader, writer) = tokio::io::split(stream);
        let mut input = UdpTunnel::stream(
            Box::pin(reader),
            Box::pin(writer),
            crate::vector::TcpTunnelGuard { _flow: None },
            forward.stats.clone(),
            false,
            forward.runtime.handshake_timeout,
        );
        let cancel = CancellationToken::new();
        let mut buffer = Vec::new();
        peer.send(&[42; 8000]).await.unwrap();
        let input_cancel = input.cancellation();
        let mut relay = Box::pin(relay_udp(
            forward,
            &mut input,
            &mut target,
            cancel.clone(),
            input_cancel,
            CancellationToken::new(),
            &mut buffer,
        ));
        if timeout {
            tokio::time::timeout(Duration::from_secs(1), &mut relay)
                .await
                .unwrap()
                .unwrap();
        } else {
            let mut header = [0; 1];
            tokio::time::timeout(Duration::from_secs(1), async {
                tokio::select! {
                    result = &mut relay => panic!("relay exited before blocked write: {result:?}"),
                    result = tokio::io::AsyncReadExt::read_exact(&mut downstream, &mut header) => { result.unwrap(); }
                }
            }).await.unwrap();
            cancel.cancel();
            tokio::time::timeout(Duration::from_secs(1), &mut relay)
                .await
                .unwrap()
                .unwrap();
        }
        drop(relay);
        assert_eq!(buffer.len(), 8007);
        assert_eq!(buffer.capacity(), 8007);
        assert_eq!(forward.stats.udp_download_bytes.load(Ordering::Relaxed), 0);
    }
}
