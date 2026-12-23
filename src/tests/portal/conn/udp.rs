// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Portal udp connection regression tests.

use std::sync::atomic::Ordering;

use crate::protocol::test_support::{addressed_datagram, encode_udp_data};
use crate::protocol::{OwnedUdpFrame, decode_udp_frame_owned};

use super::*;

fn send_udp_data(q: &quinn::Connection, id: u32, target: &Target, payload: &[u8]) {
    let body = addressed_datagram(target, payload);
    q.send_datagram(encode_udp_data(id, &body).unwrap().into())
        .unwrap();
}

#[tokio::test]
async fn persistent_udp_control_fin_reclaims_without_close_datagram() {
    let h = Harness::new("direct", false).await;
    let (target, echo) = udp_echo().await;
    let (endpoint, q) = connect(&h).await;
    let (mut send, mut recv) = q.open_bi().await.unwrap();
    send.write_all(&tag(&q, false)).await.unwrap();
    send.finish().unwrap();
    recv.read_to_end(0).await.unwrap();
    let (mut send, mut recv) = q.open_bi().await.unwrap();
    let id = crate::protocol::udp_flow_id(u64::from(send.id()), false).unwrap();
    request(&mut send, 0xff, &target).await;
    assert_eq!(result(&mut recv).await, SetupResult::Ready);
    assert!(
        tokio::time::timeout(Duration::from_millis(40), recv.read_to_end(0))
            .await
            .is_err()
    );
    let body = addressed_datagram(&target, b"packet");
    let frame = encode_udp_data(id, &body).unwrap();
    q.send_datagram(bytes::Bytes::from(frame)).unwrap();
    let response = tokio::time::timeout(Duration::from_secs(1), q.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(crate::protocol::decode_udp_frame_owned(response).unwrap(),crate::protocol::OwnedUdpFrame::Data {payload,..} if payload==body)
    );
    send.finish().unwrap();
    tokio::time::timeout(Duration::from_secs(2), recv.read_to_end(0))
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while h
            .inner
            .forward
            .stats
            .udp_active
            .load(std::sync::atomic::Ordering::Relaxed)
            != 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    send_udp_data(&q, id, &target, b"late");
    let deadline = tokio::time::Instant::now() + Duration::from_millis(40);
    while let Ok(Ok(bytes)) = tokio::time::timeout_at(deadline, q.read_datagram()).await {
        assert!(matches!(
            crate::protocol::decode_udp_frame_owned(bytes).unwrap(),
            crate::protocol::OwnedUdpFrame::Close { .. }
        ));
    }
    q.close(0u32.into(), b"test");
    endpoint.wait_idle().await;
    h.close().await;
    echo.abort();
}

#[tokio::test]
async fn udp_reset_and_stop_sending_reclaim_only_the_owned_flow() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let h = Harness::new("direct", false).await;
        let (target, echo) = udp_echo().await;
        let late = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let late_target = Target::Ip(late.local_addr().unwrap());
        let (endpoint, q) = connect(&h).await;
        let (mut auth, mut response) = q.open_bi().await.unwrap();
        auth.write_all(&tag(&q, false)).await.unwrap();
        auth.finish().unwrap();
        response.read_to_end(0).await.unwrap();
        let forward = &h.inner.forward;
        let permits = forward.flows.available_permits();
        let wait_flows = async |expected: usize| {
            while forward.stats.udp_active.load(Ordering::Relaxed) != expected as i32
                || forward.flows.available_permits() != permits - expected
            {
                tokio::task::yield_now().await;
            }
        };
        let open = async |expected| {
            let (mut send, mut recv) = q.open_bi().await.unwrap();
            let id = crate::protocol::udp_flow_id(u64::from(send.id()), false).unwrap();
            request(&mut send, 1, &target).await;
            assert_eq!(result(&mut recv).await, SetupResult::Ready);
            wait_flows(expected).await;
            (id, send, recv)
        };
        let exchange = async |id, data: &[u8]| {
            send_udp_data(&q, id, &target, data);
            loop {
                let bytes = q.read_datagram().await.unwrap();
                match decode_udp_frame_owned(bytes).unwrap() {
                    OwnedUdpFrame::Close { flow_id } if flow_id != id => continue,
                    OwnedUdpFrame::Data { flow_id, payload } => {
                        assert_eq!(flow_id, id);
                        assert_eq!(payload, addressed_datagram(&target, data));
                        break;
                    }
                    _ => panic!("unexpected UDP frame"),
                }
            }
        };
        let (other, mut control, _response) = open(1).await;
        exchange(other, b"before").await;
        for reset in [true, false] {
            let (id, mut send, mut recv) = open(2).await;
            exchange(id, b"packet").await;
            if reset {
                send.reset(7u32.into()).unwrap();
            } else {
                recv.stop(7u32.into()).unwrap();
            }
            wait_flows(1).await;
            assert!(q.close_reason().is_none());
            send_udp_data(&q, id, &late_target, b"late");
            exchange(other, b"after").await;
            assert!(
                tokio::time::timeout(Duration::from_millis(40), late.recv(&mut [0; 16]))
                    .await
                    .is_err(),
                "closed flow forwarded a late datagram"
            );
        }
        control.finish().unwrap();
        wait_flows(0).await;
        q.close(0u32.into(), b"test");
        endpoint.wait_idle().await;
        h.close().await;
        echo.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_udp_without_datagram_capability_rejects_flow() {
    let h = Harness::new("direct", false).await;

    let (config, _) =
        crate::vector::config::parse_probe_url(&h.url("vector", "udp", false)).unwrap();
    let tls = crate::transport::ClientTls::new(&config).unwrap();
    let mut client = tls.quic_client_config().unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(None);
    client.transport_config(Arc::new(transport));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(client);
    let q = endpoint.connect(h.udp, "127.0.0.1").unwrap().await.unwrap();
    let (mut send, mut recv) = q.open_bi().await.unwrap();
    send.write_all(&tag(&q, false)).await.unwrap();
    send.finish().unwrap();
    recv.read_to_end(0).await.unwrap();
    let (target, echo) = udp_echo().await;
    let (mut send, mut recv) = q.open_bi().await.unwrap();
    request(&mut send, 1, &target).await;
    assert_eq!(result(&mut recv).await, SetupResult::InternalError);
    assert!(q.close_reason().is_none());
    q.close(0u32.into(), b"test");
    endpoint.wait_idle().await;
    h.close().await;
    echo.abort();
}

#[tokio::test]
async fn pre_ready_unknown_and_auth_only_datagrams_never_reach_target() {
    let h = Harness::new("direct", false).await;
    let (endpoint, q) = connect(&h).await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ip(socket.local_addr().unwrap());
    send_udp_data(&q, 1, &target, b"auth-only");
    let (mut auth, mut response) = q.open_bi().await.unwrap();
    auth.write_all(&tag(&q, false)).await.unwrap();
    auth.finish().unwrap();
    response.read_to_end(0).await.unwrap();
    let (mut send, mut recv) = q.open_bi().await.unwrap();
    let id = crate::protocol::udp_flow_id(u64::from(send.id()), false).unwrap();
    send_udp_data(&q, id, &target, b"before request");
    tokio::time::sleep(Duration::from_millis(30)).await;
    request(&mut send, 1, &target).await;
    assert_eq!(result(&mut recv).await, SetupResult::Ready);
    send_udp_data(&q, 1, &target, b"still auth-only");
    let mut bytes = [0; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), socket.recv(&mut bytes))
            .await
            .is_err()
    );
    send_udp_data(&q, id, &target, b"ready");
    let size = tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes[..size], b"ready");
    send.finish().unwrap();
    let _ = recv.read_to_end(0).await;
    q.close(0u32.into(), b"test");
    endpoint.wait_idle().await;
    h.close().await;
}

#[tokio::test]
async fn a_full_udp_flow_queue_does_not_block_another_flow_and_counters_reclaim() {
    let h = Harness::new("direct", false).await;
    let (target, echo) = udp_echo().await;
    let client = h.client("udp", false);
    let mut slow = crate::vector::udp_flow::open_udp(client.clone())
        .await
        .unwrap();
    let mut fast = crate::vector::udp_flow::open_udp(client.clone())
        .await
        .unwrap();
    for i in 0..256 {
        assert!(
            slow.send(&addressed_datagram(&target, &[i as u8; 256]))
                .await
                .unwrap()
        );
        tokio::time::sleep(Duration::from_micros(100)).await;
    }
    let body = addressed_datagram(&target, b"independent");
    assert!(fast.send(&body).await.unwrap());
    let mut buffer = Vec::new();
    let packet = tokio::time::timeout(Duration::from_secs(1), fast.recv_into(&mut buffer))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(packet.payload(&buffer), body);
    assert_eq!(
        client
            .stats
            .udp_active
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    slow.close().await;
    fast.close().await;
    drop(slow);
    drop(fast);
    tokio::time::timeout(Duration::from_secs(1), async {
        while h
            .inner
            .forward
            .stats
            .udp_active
            .load(std::sync::atomic::Ordering::Relaxed)
            != 0
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        client
            .stats
            .udp_active
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    client
        .close(tokio::time::Instant::now() + Duration::from_secs(1))
        .await;
    h.close().await;
    echo.abort();
}

#[tokio::test]
async fn datagrams_queued_before_auth_cannot_become_first_udp_flow_payload() {
    let h = Harness::new("direct", false).await;
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ip(socket.local_addr().unwrap());
    let (endpoint, q) = connect(&h).await;
    send_udp_data(&q, 1, &target, b"early");
    let (mut send, mut recv) = q.open_bi().await.unwrap();
    send.write_all(&tag(&q, false)).await.unwrap();
    request(&mut send, 1, &target).await;
    assert_eq!(result(&mut recv).await, SetupResult::Ready);
    let mut buffer = [0; 32];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), socket.recv(&mut buffer))
            .await
            .is_err()
    );
    send_udp_data(&q, 1, &target, b"ready");
    let size = tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buffer[..size], b"ready");
    send.finish().unwrap();
    q.close(0u32.into(), b"test");
    endpoint.wait_idle().await;
    h.close().await;
}

#[tokio::test]
async fn malformed_udp_datagrams_and_control_close_preserve_concurrent_tcp() {
    let h = Harness::new("direct", false).await;
    let client = h.client("udp", false);
    let (tcp_target, tcp_echo) = tcp_echo().await;
    let (udp_target, udp_echo) = udp_echo().await;
    let mut tcp = client.open_tcp(&tcp_target).await.unwrap();
    let mut udp = crate::vector::udp_flow::open_udp(client.clone())
        .await
        .unwrap();
    let body = addressed_datagram(&udp_target, b"valid after invalid");
    let mut buffer = Vec::new();

    tokio::time::timeout(Duration::from_secs(3), async {
        assert!(udp.send(&[1, 0]).await.unwrap());
        tcp.write_all(b"before").await.unwrap();
        let mut first = [0; 6];
        tcp.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"before");
        assert!(udp.send(&body).await.unwrap());
        let received = udp.recv_into(&mut buffer).await.unwrap().unwrap();
        assert_eq!(received.payload(&buffer), body);
        udp.close().await;
        tcp.write_all(b"after").await.unwrap();
        tcp.shutdown().await.unwrap();
        buffer.clear();
        tcp.read_to_end(&mut buffer).await.unwrap();
        assert_eq!(buffer, b"after");
    })
    .await
    .unwrap();
    client
        .close(tokio::time::Instant::now() + Duration::from_secs(1))
        .await;
    tcp_echo.abort();
    udp_echo.abort();
    h.close().await;
}
