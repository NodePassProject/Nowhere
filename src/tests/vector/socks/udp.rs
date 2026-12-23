// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! SOCKS5 UDP source validation and association shutdown tests.

use std::time::Duration;

use tokio::net::TcpListener;
use url::Url;

use crate::common::{Logger, encode_udp_packet_into};
use crate::flow::TcpTunnelGuard;
use crate::protocol::test_support::{addressed_datagram, read_udp_packet};
use crate::protocol::{Target, write_udp_packet};
use crate::vector::VectorRuntime as Vector;

use super::*;

#[test]
fn source_request_rejects_other_ips_and_domains() {
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(
        validate_udp_source_request(&SocksAddress::Ip("127.0.0.2:1234".parse().unwrap()), peer,)
            .is_err()
    );
    assert!(
        validate_udp_source_request(&SocksAddress::Domain("localhost".into(), 1234), peer).is_err()
    );
}

#[test]
fn source_endpoint_locks_first_port() {
    let mut endpoint = None;
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(accept_udp_source(
        &mut endpoint,
        peer,
        "127.0.0.1:1000".parse().unwrap()
    ));
    assert!(accept_udp_source(
        &mut endpoint,
        peer,
        "127.0.0.1:1000".parse().unwrap()
    ));
    assert!(!accept_udp_source(
        &mut endpoint,
        peer,
        "127.0.0.1:1001".parse().unwrap()
    ));
}

#[tokio::test]
async fn pending_flow_setup_does_not_block_control_shutdown() {
    let portal = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let portal_addr = portal.local_addr().unwrap();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let portal_task = tokio::spawn(async move {
        let (stream, _) = portal.accept().await.unwrap();
        let _ = accepted_tx.send(());
        let _stream = stream;
        tokio::time::sleep(Duration::from_secs(10)).await;
    });
    let vector = Vector::new(
        Url::parse(&format!(
            "vector://0123456789abcdef0123456789abcdef@{portal_addr}?in=127.0.0.1:1080"
        ))
        .unwrap(),
        Logger,
    )
    .unwrap();

    let controls = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let connecting = TcpStream::connect(controls.local_addr().unwrap());
    let (accepted, client) = tokio::join!(controls.accept(), connecting);
    let (server, peer) = accepted.unwrap();
    let mut client = client.unwrap();
    let association = tokio::spawn(run_udp_association(
        vector.inner.clone(),
        server,
        peer,
        SocksAddress::unspecified(),
        CancellationToken::new(),
    ));

    let mut reply = [0u8; 10];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply[..4], &[5, REPLY_SUCCEEDED, 0, 1]);
    let udp_endpoint = SocketAddr::from((
        [reply[4], reply[5], reply[6], reply[7]],
        u16::from_be_bytes([reply[8], reply[9]]),
    ));
    let local_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut packet = Vec::new();
    encode_udp_packet_into(
        &mut packet,
        &SocksAddress::Ip("192.0.2.1:53".parse().unwrap()),
        b"request",
    )
    .unwrap();
    let budget = &vector.inner.local_udp_budget;
    let available = budget.available_permits();
    local_udp.send_to(&packet, udp_endpoint).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), accepted_rx)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(budget.available_permits(), available - (packet.len() - 3));
    drop(client);
    tokio::time::timeout(Duration::from_millis(500), association)
        .await
        .expect("association stayed blocked on Flow setup")
        .unwrap()
        .unwrap();
    assert_eq!(budget.available_permits(), available);
    portal_task.abort();
}

#[tokio::test]
async fn idle_association_exits_on_control_close_and_cancellation() {
    for cancel in [false, true] {
        let vector = Vector::new(
            Url::parse("vector://0123456789abcdef0123456789abcdef@127.0.0.1:9?in=127.0.0.1:1080")
                .unwrap(),
            Logger,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (control, peer) = listener.accept().await.unwrap();
        let shutdown = CancellationToken::new();
        let task = tokio::spawn(run_udp_association(
            vector.inner.clone(),
            control,
            peer,
            SocksAddress::unspecified(),
            shutdown.clone(),
        ));
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], REPLY_SUCCEEDED);
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        if cancel {
            shutdown.cancel();
        } else {
            drop(client);
        }
        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            vector.inner.local_udp_budget.available_permits(),
            4 * 1024 * 1024
        );
    }
}

#[tokio::test]
async fn stream_relay_sends_socks_header_and_original_domain_body() {
    let vector = Vector::new(
        Url::parse("vector://0123456789abcdef0123456789abcdef@127.0.0.1:9?in=127.0.0.1:1080")
            .unwrap(),
        Logger,
    )
    .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let endpoint = local.local_addr().unwrap();
    let source = socket.local_addr().unwrap();
    let (stream, mut peer) = tokio::io::duplex(128 * 1024);
    let (reader, writer) = tokio::io::split(stream);
    let stats = vector.inner.stats.clone();
    let mut tunnel = UdpTunnel::stream(
        Box::pin(reader),
        Box::pin(writer),
        TcpTunnelGuard { _flow: None },
        stats.clone(),
        true,
        Duration::from_secs(1),
    );
    let cancel = tunnel.cancellation();
    let body = addressed_datagram(&Target::domain("Server.test", 53).unwrap(), b"");
    let permit = reserve_udp_budget(vector.inner.local_udp_budget.clone(), body.len()).unwrap();
    let first = LocalDatagram::Stream(BudgetedDatagram::new(Bytes::copy_from_slice(&body), permit));
    let relay = relay_udp(&vector.inner, &socket, endpoint, &mut tunnel, first);
    let exchange = async {
        assert_eq!(read_udp_packet(&mut peer).await.unwrap().unwrap(), body);
        let mut total = 0;
        for payload in [b"".as_slice(), b"reply", b"x"] {
            let body = addressed_datagram(&Target::domain("Server.test", 53).unwrap(), payload);
            write_udp_packet(&mut peer, &[3, 1, b'-', 0, 53])
                .await
                .unwrap();
            write_udp_packet(&mut peer, &body).await.unwrap();
            let mut packet = [0; 128];
            let (size, sender) = local.recv_from(&mut packet).await.unwrap();
            assert_eq!(sender, source);
            assert_eq!(size, body.len() + 3);
            assert_eq!(&packet[..3], &[0, 0, 0]);
            assert_eq!(&packet[3..size], body);
            total += body.len() as u64;
            assert_eq!(
                stats
                    .udp_download_bytes
                    .load(std::sync::atomic::Ordering::Relaxed),
                total
            );
        }
        cancel.cancel();
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(relay, exchange)
    })
    .await
    .unwrap();
    result.unwrap();
}

#[tokio::test]
async fn local_quic_packets_reserve_only_body_and_release_budget_on_drop() {
    let vector = Vector::new(
        Url::parse("vector://0123456789abcdef0123456789abcdef@127.0.0.1/udp:9?in=127.0.0.1:1080")
            .unwrap(),
        Logger,
    )
    .unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut endpoint = None;
    let budget = &vector.inner.local_udp_budget;
    let available = budget.available_permits();
    let body = addressed_datagram(&Target::domain("Server.test", 53).unwrap(), b"payload");
    let mut wire = vec![0; 3];
    wire.extend_from_slice(&body);
    for _ in 0..2 {
        local
            .send_to(&wire, socket.local_addr().unwrap())
            .await
            .unwrap();
        let (packet, _) = tokio::time::timeout(
            Duration::from_secs(1),
            read_local(
                &vector.inner,
                &socket,
                &mut endpoint,
                local.local_addr().unwrap().ip(),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let LocalDatagram::Quic(frame, _) = &packet else {
            panic!("expected a QUIC frame");
        };
        assert_eq!(&frame[..UDP_HEADER_LEN], &[0; UDP_HEADER_LEN]);
        assert_eq!(&frame[UDP_HEADER_LEN..], body);
        assert_eq!(frame.capacity(), UDP_HEADER_LEN + body.len());
        assert_eq!(budget.available_permits(), available - body.len());
        drop(packet);
        assert_eq!(budget.available_permits(), available);
    }
}
