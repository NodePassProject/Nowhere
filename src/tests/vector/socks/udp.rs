// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! SOCKS5 UDP source validation and association shutdown tests.

use std::time::Duration;

use tokio::net::TcpListener;
use url::Url;

use crate::common::{Logger, encode_udp_packet_into};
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
    local_udp.send_to(&packet, udp_endpoint).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), accepted_rx)
        .await
        .unwrap()
        .unwrap();

    drop(client);
    tokio::time::timeout(Duration::from_millis(500), association)
        .await
        .expect("association stayed blocked on Flow setup")
        .unwrap()
        .unwrap();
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
