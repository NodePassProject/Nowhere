// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! QUIC Turbo forwarding, pre-validation responses, and path changes.

use std::sync::atomic::Ordering;
use std::time::Instant;

use quinn_proto::{DatagramEvent, EndpointConfig, RandomConnectionIdGenerator};
use tokio::net::UdpSocket;
use tokio::time::timeout;

use super::*;

#[tokio::test]
async fn turbo_preserves_vector_and_egress_flow_delivery_and_accounting() {
    let (tcp, tcp_task) = tcp_echo().await;
    let (udp, udp_task) = udp_echo().await;
    for morph in [false, true] {
        for portal in [false, true] {
            let h =
                Harness::configured_quic("egress", morph, "127.0.0.1", "aes", portal, |_| {}).await;
            for (vector_turbo, egress_turbo) in [("0", "0"), ("1", "0"), ("0", "1"), ("1", "1")] {
                let mut url = h.url("egress", "udp", morph);
                url.query_pairs_mut().append_pair("turbo", egress_turbo);
                let egress = crate::Egress::new(url, Logger).unwrap();
                let task = tokio::spawn(egress.run());
                let registry = h.inner.egress_registry.as_ref().unwrap();
                timeout(Duration::from_secs(5), async {
                    while !registry.online() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
                let mut url = h.url("vector", "udp", morph);
                url.query_pairs_mut().append_pair("turbo", vector_turbo);
                let vector = h.vector(url);
                timeout(Duration::from_secs(10), exchange(&vector, &tcp, &udp))
                    .await
                    .unwrap();
                vector
                    .close(tokio::time::Instant::now() + Duration::from_secs(2))
                    .await;
                task.abort();
                let _ = task.await;
                timeout(Duration::from_secs(3), async {
                    while registry.online() {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .unwrap();
            }
            let stats = &h.inner.forward.stats;
            let bytes = 4 * udp_sizes()
                .iter()
                .map(|size| udp.encoded_len().unwrap() + size)
                .sum::<usize>() as u64;
            assert_eq!(stats.tcp_upload_bytes.load(Ordering::Relaxed), 4 * 131072);
            assert_eq!(stats.tcp_download_bytes.load(Ordering::Relaxed), 4 * 131072);
            assert_eq!(stats.udp_upload_bytes.load(Ordering::Relaxed), bytes);
            assert_eq!(stats.udp_download_bytes.load(Ordering::Relaxed), bytes);
            h.close().await;
        }
    }
    tcp_task.abort();
    udp_task.abort();
}

#[tokio::test]
async fn client_duplicates_initial_and_finishes_one_handshake_with_repeated_retry() {
    for morph in [false, true] {
        let h = Harness::configured_quic("direct", morph, "127.0.0.1", "aes", true, |_| {}).await;
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut url = h.url("vector", "udp", morph);
        url.set_path(&format!("/udp:{}", relay.local_addr().unwrap().port()));
        url.query_pairs_mut().append_pair("turbo", "1");
        let (config, _) = crate::vector::config::parse_probe_url(&url).unwrap();
        let tls = crate::transport::ClientTls::new(&config).unwrap();
        let handshake = async {
            let (endpoint, q) = crate::transport::connect_quic(&config, &tls).await.unwrap();
            let (mut send, mut recv) = q.open_bi().await.unwrap();
            send.write_all(&tag(&q, false)).await.unwrap();
            send.finish().unwrap();
            recv.read_to_end(0).await.unwrap();
            q.close(0u32.into(), b"test");
            drop(endpoint);
        };
        let relay_packets = async {
            let mut buf = [0; 2048];
            if morph {
                assert_eq!(relay.recv_from(&mut buf).await.unwrap().0, 12);
            }
            let (n, client) = relay.recv_from(&mut buf).await.unwrap();
            let first = buf[..n].to_vec();
            let (n, from) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, client);
            let second = &buf[..n];
            if let Some(keys) = &h.inner.morph_keys {
                assert_ne!(&first[..12], &second[..12]);
                assert_eq!(
                    keys.test_udp_client_plain(&first),
                    keys.test_udp_client_plain(second)
                );
            } else {
                assert_eq!(first, second);
            }
            relay.send_to(&first, h.udp).await.unwrap();
            let mut delayed = None;
            let mut retries = 0;
            loop {
                let (n, from) = relay.recv_from(&mut buf).await.unwrap();
                let packet = &buf[..n];
                if from == client {
                    relay.send_to(packet, h.udp).await.unwrap();
                    continue;
                }
                assert_eq!(from, h.udp);
                if retries < 2 {
                    let plain = h
                        .inner
                        .morph_keys
                        .as_ref()
                        .map_or_else(|| packet.to_vec(), |keys| keys.test_udp_plain(packet));
                    assert_eq!(plain[0] & 0xf0, 0xf0);
                    retries += 1;
                    if retries == 2 {
                        delayed = Some(packet.to_vec());
                        continue;
                    }
                }
                relay.send_to(packet, client).await.unwrap();
                if let Some(late) = delayed.take() {
                    relay.send_to(&late, client).await.unwrap();
                }
            }
        };
        timeout(Duration::from_secs(5), async {
            tokio::select! {
                () = handshake => {}
                () = relay_packets => unreachable!(),
            }
        })
        .await
        .unwrap();
        h.close().await;
    }
}

fn initial(
    h: &Harness,
    short_cid: bool,
) -> (quinn_proto::Endpoint, quinn_proto::Connection, Vec<u8>) {
    let (config, _) = crate::vector::config::parse_probe_url(&h.url(
        "vector",
        "udp",
        h.inner.morph_keys.is_some(),
    ))
    .unwrap();
    let tls = crate::transport::ClientTls::new(&config).unwrap();
    let mut client = tls.quic_client_config().unwrap();
    if short_cid {
        client.initial_dst_cid_provider(Arc::new(|| quinn_proto::ConnectionId::new(&[1; 7])));
    }
    let mut endpoint = quinn_proto::Endpoint::new(Arc::default(), None, true, None);
    let now = Instant::now();
    let (_, mut connection) = endpoint.connect(now, client, h.udp, "127.0.0.1").unwrap();
    let mut data = Vec::new();
    let transmit = connection.poll_transmit(now, 1, &mut data).unwrap();
    assert_eq!(transmit.size, data.len());
    assert!(data.len() >= 1200);
    (endpoint, connection, data)
}

fn wire_packet(h: &Harness, packet: &[u8]) -> Vec<u8> {
    match &h.inner.morph_keys {
        Some(keys) => {
            let mut nonce = [0; 12];
            getrandom::fill(&mut nonce).unwrap();
            keys.test_udp_wire(packet, nonce)
        }
        None => packet.to_vec(),
    }
}

async fn expect_silence(h: &Harness, socket: &UdpSocket, packet: &[u8]) {
    let input = wire_packet(h, packet);
    socket.send_to(&input, h.udp).await.unwrap();
    assert!(
        timeout(Duration::from_millis(60), socket.recv_from(&mut [0; 1500]))
            .await
            .is_err()
    );
}

async fn response_pair(h: &Harness, socket: &UdpSocket, packet: &[u8]) -> Vec<u8> {
    let input = wire_packet(h, packet);
    socket.send_to(&input, h.udp).await.unwrap();
    let mut replies = [Vec::new(), Vec::new()];
    let mut buf = [0; 2048];
    for reply in &mut replies {
        let (n, addr) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(addr, h.udp);
        reply.extend_from_slice(&buf[..n]);
    }
    let output = replies.iter().map(Vec::len).sum::<usize>();
    assert!(output <= 3 * input.len(), "{} -> {output}", input.len());
    assert!(
        timeout(Duration::from_millis(40), socket.recv_from(&mut buf))
            .await
            .is_err()
    );
    if let Some(keys) = &h.inner.morph_keys {
        assert_ne!(replies[0][..12], replies[1][..12]);
        for reply in &mut replies {
            *reply = keys.test_udp_plain(reply);
        }
    }
    let [first, second] = replies;
    assert_eq!(first, second);
    first
}

#[tokio::test]
async fn turbo_bounds_unvalidated_replies_and_stateless_reset_feedback() {
    for (morph, cipher) in [(false, "aes"), (true, "chacha"), (true, "aes")] {
        let h = Harness::configured_quic("direct", morph, "127.0.0.1", cipher, true, |_| {}).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let (mut endpoint, mut connection, first) = initial(&h, false);
        expect_silence(&h, &socket, &first[..1199]).await;
        let retry = response_pair(&h, &socket, &first).await;
        assert_eq!(retry[0] & 0xf0, 0xf0);
        let again = response_pair(&h, &socket, &first).await;
        assert_eq!(again[0] & 0xf0, 0xf0);
        let now = Instant::now();
        let Some(DatagramEvent::ConnectionEvent(_, event)) = endpoint.handle(
            now,
            h.udp,
            None,
            None,
            retry.as_slice().into(),
            &mut Vec::new(),
        ) else {
            panic!("expected Retry");
        };
        connection.handle_event(event);
        let mut retried = Vec::new();
        let transmit = connection.poll_transmit(now, 1, &mut retried).unwrap();
        assert_eq!(transmit.size, retried.len());
        assert!(retried.len() >= 1200);
        let rebound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rejected = response_pair(&h, &rebound, &retried).await;
        assert_eq!(rejected[0] & 0xf0, 0xc0);
        assert!(rejected.len() < 1200);

        let close = response_pair(&h, &socket, &initial(&h, true).2).await;
        assert_eq!(close[0] & 0xf0, 0xc0);
        assert!(close.len() <= 1200);
        let mut unsupported = first.clone();
        unsupported[1..5].copy_from_slice(&0x0a1a2a3au32.to_be_bytes());
        expect_silence(&h, &socket, &unsupported[..1199]).await;
        if morph {
            expect_silence(&h, &socket, &unsupported).await;
        } else {
            let negotiation = response_pair(&h, &socket, &unsupported).await;
            assert_eq!(&negotiation[1..5], &[0; 4]);
        }
        let scid = 6 + usize::from(retry[5]);
        let cid = &retry[scid + 1..scid + 1 + usize::from(retry[scid])];
        let mut short = [0x40; 41];
        short[1..1 + cid.len()].copy_from_slice(cid);
        expect_silence(&h, &socket, &short[..21]).await;
        let minimum = response_pair(&h, &socket, &short[..22]).await;
        assert_eq!(minimum.len(), 21);
        let reset = response_pair(&h, &socket, &short).await;
        assert!(reset.len() < short.len());
        assert_eq!(reset[0] & 0xc0, 0x40);
        let other =
            Harness::configured_quic("direct", morph, "127.0.0.1", cipher, true, |_| {}).await;
        for _ in 0..2 {
            let wire = wire_packet(&other, &reset);
            socket.send_to(&wire, other.udp).await.unwrap();
        }
        assert!(
            timeout(Duration::from_millis(100), socket.recv_from(&mut [0; 1500]))
                .await
                .is_err()
        );
        other.close().await;
        h.close().await;
    }
}

#[tokio::test]
async fn only_turbo_portal_disables_remote_migration() {
    for turbo in [false, true] {
        let h = Harness::configured_quic("direct", false, "127.0.0.1", "aes", turbo, |_| {}).await;
        let (endpoint, q) = connect(&h).await;
        let (mut send, mut recv) = q.open_bi().await.unwrap();
        send.write_all(&tag(&q, false)).await.unwrap();
        send.finish().unwrap();
        recv.read_to_end(0).await.unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        endpoint.rebind(socket).unwrap();
        let (mut send, mut recv) = q.open_bi().await.unwrap();
        send.write_all(&[0xfe]).await.unwrap();
        send.finish().unwrap();
        let response = timeout(Duration::from_secs(1), read_setup_result(&mut recv)).await;
        if turbo {
            assert!(response.is_err());
            assert!(q.close_reason().is_none());
        } else {
            assert_eq!(response.unwrap().unwrap(), SetupResult::InvalidRequest);
        }
        q.close(0u32.into(), b"test");
        h.close().await;
    }
}

#[test]
fn closely_spaced_reset_pairs_shrink_even_when_both_peers_accept_every_connection_id() {
    let mut config = EndpointConfig::default();
    config.cid_generator(|| Box::new(RandomConnectionIdGenerator::new(8)));
    let config = Arc::new(config);
    let mut peers = [
        quinn_proto::Endpoint::new(config.clone(), None, true, None),
        quinn_proto::Endpoint::new(config, None, true, None),
    ];
    let remote = "127.0.0.1:2000".parse().unwrap();
    let mut now = Instant::now();
    let mut packet = vec![0x40; 41];
    for size in (22..=41).rev() {
        let peer = &mut peers[size % 2];
        let mut reply = Vec::new();
        let mut handle = |when| {
            peer.handle(
                when,
                remote,
                None,
                None,
                packet.as_slice().into(),
                &mut reply,
            )
        };
        assert!(matches!(handle(now), Some(DatagramEvent::Response(_))));
        assert!(handle(now + Duration::from_millis(19)).is_none());
        assert_eq!(reply.len(), size - 1);
        packet = reply;
        now += Duration::from_millis(20);
    }
    for peer in &mut peers {
        assert!(
            peer.handle(
                now,
                remote,
                None,
                None,
                packet.as_slice().into(),
                &mut Vec::new()
            )
            .is_none()
        );
    }
}
