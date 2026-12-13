// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Portal egress connection regression tests.

use std::sync::atomic::Ordering;

use crate::protocol::test_support::{addressed_datagram, encode_udp_data};

use super::*;

async fn register_quic(h: &Harness) -> (quinn::Endpoint, quinn::Connection) {
    let (endpoint, peer) = connect(h).await;
    let (mut auth, mut reply) = peer.open_bi().await.unwrap();
    auth.write_all(&tag(&peer, true)).await.unwrap();
    auth.finish().unwrap();
    assert_eq!(reply.read_to_end(1).await.unwrap(), [0]);
    peer.set_max_concurrent_bi_streams(1024u32.into());
    (endpoint, peer)
}

async fn accept_tcp(peer: &quinn::Connection) -> (quinn::SendStream, quinn::RecvStream) {
    let (mut send, mut recv) = peer.accept_bi().await.unwrap();
    assert_eq!(
        crate::protocol::read_flow_start(&mut recv).await.unwrap(),
        Some(crate::protocol::FlowKind::Tcp)
    );
    assert_eq!(
        crate::protocol::read_request(&mut recv).await.unwrap(),
        Target::Ip("127.0.0.1:80".parse().unwrap())
    );
    crate::protocol::write_flow_result(&mut send, crate::protocol::FlowResult::Ready)
        .await
        .unwrap();
    (send, recv)
}

#[tokio::test]
async fn egress_quic_close_reclaims_tcp_flow_blocked_on_ingress_write() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let h = Harness::new("egress", false).await;
        let (endpoint, peer) = register_quic(&h).await;
        let forward = h.inner.forward.clone();
        let permits = forward.flows.available_permits();
        let (incoming, mut client) = tokio::io::duplex(1);
        let (reader, writer) = tokio::io::split(incoming);
        let serving = tokio::spawn(forward.clone().serve(
            crate::portal::forward::Incoming::Tls {
                reader: Box::pin(reader),
                writer: Box::pin(writer),
                guard: crate::vector::TcpTunnelGuard { _flow: None },
            },
            CancellationToken::new(),
        ));
        client
            .write_all(&[0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let (mut send, _recv) = accept_tcp(&peer).await;
        assert_eq!(client.read_u8().await.unwrap(), SetupResult::Ready as u8);
        send.write_all(b"blocked").await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), b'b');
        assert_eq!(forward.stats.tcp_download_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(forward.stats.tcp_active.load(Ordering::Relaxed), 1);
        assert_eq!(forward.flows.available_permits(), permits - 1);
        peer.close(0u32.into(), b"test");
        tokio::time::timeout(Duration::from_secs(1), serving)
            .await
            .expect("blocked TCP flow survived Egress connection close")
            .unwrap();
        assert_eq!(forward.stats.tcp_active.load(Ordering::Relaxed), 0);
        assert_eq!(forward.flows.available_permits(), permits);
        assert_eq!(forward.buffers.cached_tcp_buffers(), 2);
        endpoint.wait_idle().await;
        h.close().await;
    })
    .await
    .unwrap();
}

#[test]
fn egress_exhaustion_drains_until_peer_shutdown_or_deadline() {
    for case in ["peer", "shutdown", "direction", "deadline"] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "portal::tests::conn::egress::egress_exhaustion_child",
                "--nocapture",
            ])
            .env("NOW_TEST_EGRESS_DRAIN_CASE", case)
            .env("NOW_SHUTDOWN_TIMEOUT", "1s")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{case}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[tokio::test]
async fn egress_exhaustion_child() {
    let Ok(case) = std::env::var("NOW_TEST_EGRESS_DRAIN_CASE") else {
        return;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        let h = Harness::new("egress", false).await;
        let forward = &h.inner.forward;
        let permits = forward.flows.available_permits();
        let (endpoint, peer) = register_quic(&h).await;
        let registry = h.inner.egress_registry.as_ref().unwrap();
        let owned = loop {
            if let Some(q) = registry.registered_quic() {
                break q;
            }
            tokio::task::yield_now().await;
        };
        let client = h.client("tcp", false);
        let target = Target::Ip("127.0.0.1:80".parse().unwrap());
        let (tunnel, (mut send, mut recv)) = tokio::join!(client.open_tcp(&target), accept_tcp(&peer));
        let mut tunnel = tunnel.unwrap();
        let (udp_tunnel, (udp_id, _udp_send, _udp_recv)) = tokio::join!(
            crate::vector::udp_flow::open_udp(client.clone()),
            async {
                let (mut send, mut recv) = peer.accept_bi().await.unwrap();
                let id = crate::protocol::udp_flow_id(u64::from(recv.id()), true).unwrap();
                assert_eq!(
                    crate::protocol::read_flow_start(&mut recv).await.unwrap(),
                    Some(crate::protocol::FlowKind::Udp),
                );
                crate::protocol::write_flow_result(&mut send, crate::protocol::FlowResult::Ready)
                    .await.unwrap();
                (id, send, recv)
            }
        );
        let mut udp_tunnel = udp_tunnel.unwrap();
        let last_stream = (u64::from(crate::protocol::MAX_FLOW_ID) - 1) * 4 + 1;
        assert_eq!(owned.flow_id(last_stream).unwrap(), crate::protocol::MAX_FLOW_ID);
        let started = tokio::time::Instant::now();
        assert!(owned.flow_id(last_stream + 4).is_err());
        while registry.online() {
            tokio::task::yield_now().await;
        }
        assert!(
            peer.close_reason().is_none(),
            "draining closed an active bridge"
        );
        send.write_all(b"download").await.unwrap();
        send.finish().unwrap();
        let mut download = Vec::new();
        tunnel.read_to_end(&mut download).await.unwrap();
        assert_eq!(download, b"download");
        tunnel.write_all(b"upload").await.unwrap();
        tunnel.flush().await.unwrap();
        let mut upload = [0; 6];
        recv.read_exact(&mut upload).await.unwrap();
        assert_eq!(&upload, b"upload");
        let body = addressed_datagram(&Target::domain("Upstream.test", 53).unwrap(), b"udp");
        assert!(udp_tunnel.send(&[9]).await.unwrap());
        assert!(udp_tunnel.send(&body).await.unwrap());
        let datagram = peer.read_datagram().await.unwrap();
        assert!(matches!(
            crate::protocol::decode_udp_frame_owned(datagram).unwrap(),
            crate::protocol::OwnedUdpFrame::Data { flow_id, payload }
                if flow_id == udp_id && payload == body
        ));
        for payload in [&[9][..], &body] {
            peer.send_datagram(encode_udp_data(udp_id, payload).unwrap().into()).unwrap();
        }
        let mut udp_buffer = Vec::new();
        let packet = udp_tunnel.recv_into(&mut udp_buffer).await.unwrap().unwrap();
        assert_eq!(packet.payload(&udp_buffer), body);
        assert_eq!(forward.stats.udp_upload_bytes.load(Ordering::Relaxed), body.len() as u64);
        assert_eq!(forward.stats.udp_download_bytes.load(Ordering::Relaxed), body.len() as u64);
        tokio::select! {
            _ = peer.accept_bi() => panic!("draining Egress accepted another stream or closed early"),
            _ = client.open_tcp(&target) => panic!("new Flow did not wait for a registration"),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
        assert!(peer.close_reason().is_none());
        match case.as_str() {
            "peer" => peer.close(0u32.into(), b"peer closed"),
            "shutdown" => h.inner.forward.shutdown.cancel(),
            "direction" => {
                let (mut illegal, _) = peer.open_bi().await.unwrap();
                illegal.write_all(b"illegal").await.unwrap();
            },
            "deadline" => {}
            _ => panic!("unknown test case"),
        }
        let wait = if case == "deadline" { Duration::from_secs(2) } else { Duration::from_millis(500) };
        tokio::time::timeout(wait, owned.cancel.cancelled())
            .await
            .unwrap();
        if case == "deadline" {
            assert!(started.elapsed() >= crate::common::shutdown_timeout());
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while forward.stats.tcp_active.load(Ordering::Relaxed) != 0
                || forward.stats.udp_active.load(Ordering::Relaxed) != 0
                || forward.flows.available_permits() != permits {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        drop(udp_tunnel);
        drop(tunnel);
        client
            .close(tokio::time::Instant::now() + Duration::from_secs(1))
            .await;
        endpoint.wait_idle().await;
        h.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn multiple_quic_registrations_and_role_direction_cleanup() {
    let h = Harness::new("egress", false).await;
    let (e1, q1) = connect(&h).await;
    let (e2, q2) = connect(&h).await;
    for q in [&q1, &q2] {
        let (mut send, mut recv) = q.open_bi().await.unwrap();
        send.write_all(&tag(q, true)).await.unwrap();
        send.finish().unwrap();
        assert_eq!(recv.read_to_end(1).await.unwrap(), [0]);
    }
    let (mut send, _recv) = q1.open_bi().await.unwrap();
    send.write_all(&[0]).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), q1.closed())
        .await
        .unwrap();
    assert!(h.inner.egress_registry.as_ref().unwrap().online());
    q2.close(0u32.into(), b"test");
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.inner.egress_registry.as_ref().unwrap().online() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    e2.wait_idle().await;
    e1.wait_idle().await;
    h.close().await;
}

#[tokio::test]
async fn egress_source_binding_applies_only_to_targets_and_does_not_fallback() {
    let h = Harness::new("egress", false).await;
    let mut url = h.url("egress", "udp", false);
    url.query_pairs_mut().append_pair("dial", "192.0.2.254");
    let egress = crate::Egress::new(url, Logger).unwrap();
    let task = tokio::spawn(egress.run());
    tokio::time::timeout(Duration::from_secs(2), async {
        while !h.inner.egress_registry.as_ref().unwrap().online() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (tcp, tcp_task) = tcp_echo().await;
    for net in ["tcp", "udp"] {
        let client = h.client(net, false);
        assert_eq!(
            client.open_tcp(&tcp).await.err().unwrap().setup_result(),
            Some(SetupResult::DialFailed)
        );
        assert_eq!(
            crate::vector::udp_flow::open_udp(client.clone())
                .await
                .err()
                .unwrap()
                .setup_result(),
            Some(SetupResult::DialFailed)
        );
        client
            .close(tokio::time::Instant::now() + Duration::from_secs(1))
            .await;
        assert!(h.inner.egress_registry.as_ref().unwrap().online());
    }
    task.abort();
    let _ = task.await;
    h.close().await;
    tcp_task.abort();
}

async fn tls_register(
    h: &Harness,
) -> tokio_rustls::client::TlsStream<crate::transport::MorphTcpStream<tokio::net::TcpStream>> {
    let (config, credentials) =
        PortalClientConfig::from_probe_url(&h.url("vector", "tcp", false)).unwrap();
    let tls = crate::vector::tls::ClientTls::new(&config).unwrap();
    let (mut stream, exporter) = tls
        .connect_tcp(
            &h.tcp.to_string(),
            &config.dial_policy,
            crate::common::AddressFamily::Any,
        )
        .await
        .unwrap();
    stream
        .write_all(&encode_auth_frame(
            credentials.egress_key,
            AuthTransport::TlsTcp,
            &exporter,
        ))
        .await
        .unwrap();
    stream.flush().await.unwrap();
    stream
}

#[tokio::test]
async fn portal_passes_udp_domain_and_payload_unchanged_to_egress() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let h = Harness::new("egress", false).await;
        let mut stream = tls_register(&h).await;
        assert_eq!(stream.read_u8().await.unwrap(), 0);
        let request = addressed_datagram(&Target::domain("Upstream.test", 3478).unwrap(), b"udp");
        let reply = addressed_datagram(&Target::Ip("192.0.2.1:3478".parse().unwrap()), b"reply");
        let peer = tokio::spawn({
            let request = request.clone();
            let reply = reply.clone();
            async move {
                assert_eq!(
                    crate::protocol::read_flow_start(&mut stream).await.unwrap(),
                    Some(crate::protocol::FlowKind::Udp),
                );
                crate::protocol::write_flow_result(
                    &mut stream,
                    crate::protocol::FlowResult::from(SetupResult::Ready),
                )
                .await
                .unwrap();
                stream.flush().await.unwrap();
                let size = stream.read_u16().await.unwrap() as usize;
                let mut received = vec![0; size];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(received, request);
                crate::protocol::write_udp_packet(&mut stream, &reply)
                    .await
                    .unwrap();
                stream.flush().await.unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            }
        });
        let client = h.client("tcp", false);
        let mut tunnel = crate::vector::udp_flow::open_udp(client.clone())
            .await
            .unwrap();
        assert!(tunnel.send(&request).await.unwrap());
        let mut buffer = Vec::new();
        let packet = tunnel.recv_into(&mut buffer).await.unwrap().unwrap();
        assert_eq!(packet.payload(&buffer), reply);
        tunnel.close().await;
        peer.await.unwrap();
        client
            .close(tokio::time::Instant::now() + Duration::from_secs(1))
            .await;
        h.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn tls_capacity_busy_and_registration_permits_are_released() {
    let h = Harness::new("egress", false).await;
    let registry = h.inner.egress_registry.as_ref().unwrap();
    let capacity: Vec<_> = (0..128).map(|_| registry.reserve_tls().unwrap()).collect();
    let mut busy = tls_register(&h).await;
    assert_eq!(busy.read_u8().await.unwrap(), 1);
    drop(capacity);
    let mut accepted = tls_register(&h).await;
    assert_eq!(accepted.read_u8().await.unwrap(), 0);
    assert!(h.inner.connection_admission.available_permits() < 1024);
    drop(accepted);
    tokio::time::timeout(Duration::from_secs(2), async {
        while registry.online() || h.inner.connection_admission.available_permits() != 1024 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(registry.reserve_tls().unwrap().num_permits(), 1);
    h.close().await;
}

#[tokio::test]
async fn portal_expires_idle_tls_registration() {
    let ttl = Duration::from_millis(200);
    let h = Harness::with_egress_ttl(ttl).await;
    let started = tokio::time::Instant::now();
    let mut stream = tls_register(&h).await;
    assert_eq!(stream.read_u8().await.unwrap(), 0);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !h.inner.egress_registry.as_ref().unwrap().online() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.inner.egress_registry.as_ref().unwrap().online() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(started.elapsed() >= ttl);
    assert_eq!(h.inner.connection_admission.available_permits(), 1024);
    drop(stream);
    h.close().await;
}

#[tokio::test]
async fn claimed_tls_flow_keeps_connection_permit_and_outlives_standby_ttl() {
    let ttl = Duration::from_millis(200);
    let h = Harness::with_egress_ttl(ttl).await;
    let mut stream = tls_register(&h).await;
    assert_eq!(stream.read_u8().await.unwrap(), 0);
    let peer = tokio::spawn(async move {
        assert_eq!(
            crate::protocol::read_flow_start(&mut stream).await.unwrap(),
            Some(crate::protocol::FlowKind::Tcp)
        );
        crate::protocol::read_request(&mut stream).await.unwrap();
        crate::protocol::write_flow_result(
            &mut stream,
            crate::protocol::FlowResult::from(SetupResult::Ready),
        )
        .await
        .unwrap();
        stream.flush().await.unwrap();
        let mut byte = [0];
        while stream.read_exact(&mut byte).await.is_ok() {
            if stream.write_all(&byte).await.is_err() || stream.flush().await.is_err() {
                break;
            }
        }
    });
    let client = h.client("tcp", false);
    let mut tunnel = client
        .open_tcp(&Target::Ip("127.0.0.1:80".parse().unwrap()))
        .await
        .unwrap();
    assert_eq!(h.inner.connection_admission.available_permits(), 1022);
    tokio::time::sleep(ttl + Duration::from_millis(50)).await;
    tunnel.write_all(b"x").await.unwrap();
    tunnel.flush().await.unwrap();
    let mut byte = [0];
    tokio::time::timeout(Duration::from_secs(2), tunnel.read_exact(&mut byte))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&byte, b"x");
    drop(tunnel);
    peer.abort();
    let _ = peer.await;
    client
        .close(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    let inner = h.inner.clone();
    h.close().await;
    assert_eq!(inner.connection_admission.available_permits(), 1024);
}

#[tokio::test]
async fn selected_tls_failure_never_falls_back_to_healthy_quic() {
    let h = Harness::new("egress", false).await;
    let mut stream = tls_register(&h).await;
    assert_eq!(stream.read_u8().await.unwrap(), 0);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !h.inner.egress_registry.as_ref().unwrap().online() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let egress = crate::Egress::new(h.url("egress", "udp", false), Logger).unwrap();
    let task = tokio::spawn(egress.run());
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.inner.egress_registry.as_ref().unwrap().registered_count() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let peer = tokio::spawn(async move {
        crate::protocol::read_flow_start(&mut stream).await.unwrap();
        crate::protocol::read_request(&mut stream).await.unwrap();
        crate::protocol::write_flow_result(
            &mut stream,
            crate::protocol::FlowResult::from(SetupResult::DialFailed),
        )
        .await
        .unwrap();
        stream.flush().await.unwrap();
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::Ip(listener.local_addr().unwrap());
    let client = h.client("tcp", false);
    assert_eq!(
        client.open_tcp(&target).await.err().unwrap().setup_result(),
        Some(SetupResult::DialFailed)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err()
    );
    peer.await.unwrap();
    task.abort();
    let _ = task.await;
    client
        .close(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    h.close().await;
}

#[tokio::test]
async fn concurrent_tls_claim_and_disconnect_release_every_permit() {
    let h = Harness::new("egress", false).await;
    for _ in 0..16 {
        let mut stream = tls_register(&h).await;
        assert_eq!(stream.read_u8().await.unwrap(), 0);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !h.inner.egress_registry.as_ref().unwrap().online() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let client = h.client("tcp", false);
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let opening = tokio::spawn({
            let client = client.clone();
            let barrier = barrier.clone();
            async move {
                barrier.wait().await;
                let target = Target::Ip("127.0.0.1:80".parse().unwrap());
                let _ = tokio::time::timeout(Duration::from_millis(100), client.open_tcp(&target))
                    .await;
            }
        });
        let closing = tokio::spawn({
            let barrier = barrier.clone();
            async move {
                barrier.wait().await;
                drop(stream);
            }
        });
        barrier.wait().await;
        closing.await.unwrap();
        opening.await.unwrap();
        client
            .close(tokio::time::Instant::now() + Duration::from_secs(1))
            .await;
        tokio::time::timeout(Duration::from_secs(1), async {
            while h.inner.egress_registry.as_ref().unwrap().online()
                || h.inner.connection_admission.available_permits() != 1024
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
    h.close().await;
}

#[tokio::test]
async fn aborted_listener_reclaims_quic_registration_and_connection() {
    let mut h = Harness::new("egress", false).await;
    let (endpoint, connection) = connect(&h).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&tag(&connection, true)).await.unwrap();
    send.finish().unwrap();
    assert_eq!(recv.read_to_end(1).await.unwrap(), [0]);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !h.inner.egress_registry.as_ref().unwrap().online() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let listener = h.tasks.remove(1);
    listener.abort();
    let _ = listener.await;
    tokio::time::timeout(Duration::from_secs(2), connection.closed())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while h.inner.egress_registry.as_ref().unwrap().online()
            || h.inner.connection_admission.available_permits() != 1024
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    endpoint.close(0u32.into(), b"test");
    h.close().await;
}
