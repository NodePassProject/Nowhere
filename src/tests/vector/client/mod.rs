// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Vector client fixtures, setup cancellation, and shutdown deadline tests.

mod deadlines;
mod quic;

use std::sync::atomic::Ordering;

use tokio::time::timeout;

use crate::common::Logger;
use crate::protocol::AUTH_EXPORTER_LABEL as EXPORTER_LABEL;
use crate::protocol::test_support::{addressed_datagram, encode_udp_data};
use crate::protocol::{
    ConnectionRole, FlowKind, read_auth_frame, read_request, write_setup_result,
};

use super::*;

impl PortalClient {
    async fn cached_quic(&self) -> Arc<QuicConnection> {
        self.quic.lock().await.upgrade().unwrap().q.clone()
    }
}

async fn check_udp_exchange(peer: &quinn::Connection, flow: &mut UdpTunnel, id: u32) {
    let target = Target::Ip("127.0.0.1:53".parse().unwrap());
    let body = addressed_datagram(&target, b"still active");
    assert!(flow.send(&body).await.unwrap());
    let frame = peer.read_datagram().await.unwrap();
    assert_eq!(frame, encode_udp_data(id, &body).unwrap());
    peer.send_datagram(frame).unwrap();
    let mut buffer = Vec::new();
    let reply = flow.recv_into(&mut buffer).await.unwrap().unwrap();
    assert_eq!(reply.payload(&buffer), body);
}

fn quic_fixture() -> (quinn::Endpoint, Arc<PortalClient>) {
    quic_fixture_with_transport(|_| {})
}

fn quic_fixture_with_transport(
    configure: impl FnOnce(&mut quinn::TransportConfig),
) -> (quinn::Endpoint, Arc<PortalClient>) {
    let (endpoint, url) = quic_server(configure);
    let (config, credentials) = crate::vector::config::parse_probe_url(&url).unwrap();
    let client = PortalClient::new(
        config,
        &credentials,
        4 * 1024 * 1024,
        Arc::new(Stats::default()),
        true,
        CancellationToken::new(),
    )
    .unwrap();
    (endpoint, client)
}

fn quic_server(configure: impl FnOnce(&mut quinn::TransportConfig)) -> (quinn::Endpoint, url::Url) {
    let url = url::Url::parse("portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000").unwrap();
    let (_, tls, mut server) = crate::common::new_server_configs_with_reload_interval(
        &url,
        std::time::Duration::from_secs(3600),
        Logger,
    )
    .unwrap();
    let pin = crate::tls_test_support::server_certificate_pin(&tls);
    Arc::get_mut(&mut server.transport)
        .unwrap()
        .datagram_receive_buffer_size(Some(65536))
        .max_concurrent_bidi_streams(1024u32.into());
    configure(Arc::get_mut(&mut server.transport).unwrap());
    let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let url = url::Url::parse(&format!(
        "vector://0123456789abcdef0123456789abcdef@127.0.0.1/udp:{}?morph=0&pin={pin}",
        endpoint.local_addr().unwrap().port(),
    ))
    .unwrap();
    (endpoint, url)
}

async fn read_first_request(
    connection: &quinn::Connection,
    credentials: &Credentials,
) -> (quinn::SendStream, quinn::RecvStream, FlowKind) {
    let (send, mut recv) = connection.accept_bi().await.unwrap();
    let mut exporter = [0; 32];
    connection
        .export_keying_material(&mut exporter, EXPORTER_LABEL, b"")
        .unwrap();
    assert_eq!(
        read_auth_frame(&mut recv, credentials, AuthTransport::Quic, &exporter)
            .await
            .unwrap(),
        ConnectionRole::Vector
    );
    let kind = crate::protocol::read_flow_start(&mut recv)
        .await
        .unwrap()
        .unwrap();
    if kind == FlowKind::Tcp {
        read_request(&mut recv).await.unwrap();
    }
    (send, recv, kind)
}

#[tokio::test]
async fn close_deadline_bounds_a_suspended_first_flow() {
    let (endpoint, client) = quic_fixture();
    let pending = client.open_quic_flow(FlowRequest::Udp);
    tokio::pin!(pending);
    let connection = timeout(std::time::Duration::from_secs(2), async {
        tokio::select! {
            _ = &mut pending => panic!("setup completed without READY"),
            connection = async {
                let connection = endpoint.accept().await.unwrap().await.unwrap();
                let streams = read_first_request(&connection, &client.credentials).await;
                (connection, streams)
            } => connection,
        }
    })
    .await
    .unwrap();
    assert!(client.quic.try_lock().unwrap().upgrade().is_some());
    timeout(
        std::time::Duration::from_secs(1),
        client.close(Instant::now() + std::time::Duration::from_millis(20)),
    )
    .await
    .expect("close ignored its deadline while setup was suspended");
    assert!(client.shutdown.is_cancelled());
    assert!(client.quic.lock().await.upgrade().is_none());
    timeout(std::time::Duration::from_secs(1), connection.0.closed())
        .await
        .expect("shutdown depended on polling the suspended setup");
    assert!(matches!(pending.await, Err(OpenFlowError::Cancelled)));
    endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn cancelling_the_first_udp_setup_closes_the_temporary_connection() {
    let (endpoint, client) = quic_fixture();
    let opening = client.clone();
    let task = tokio::spawn(async move { opening.open_quic_flow(FlowRequest::Udp).await });
    let connection = timeout(std::time::Duration::from_secs(2), async {
        endpoint.accept().await.unwrap().await.unwrap()
    })
    .await
    .unwrap();
    let (_send, _recv, kind) = timeout(
        std::time::Duration::from_secs(2),
        read_first_request(&connection, &client.credentials),
    )
    .await
    .unwrap();
    assert_eq!(kind, FlowKind::Udp);
    timeout(
        std::time::Duration::from_secs(1),
        client.close(Instant::now()),
    )
    .await
    .unwrap();
    assert!(matches!(task.await.unwrap(), Err(OpenFlowError::Cancelled)));
    timeout(std::time::Duration::from_secs(1), connection.closed())
        .await
        .unwrap();
    assert!(client.quic.lock().await.upgrade().is_none());
    assert_eq!(client.stats.udp_active.load(Ordering::Relaxed), 0);
    endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn cancelling_a_reused_udp_setup_releases_its_route_and_preserves_the_connection() {
    timeout(std::time::Duration::from_secs(3), async {
        let (endpoint, client) = quic_fixture();
        let peer_endpoint = endpoint.clone();
        let credentials = client.credentials.clone();
        let (seen, mut request_seen) = tokio::sync::oneshot::channel();
        let peer = tokio::spawn(async move {
            let connection = peer_endpoint.accept().await.unwrap().await.unwrap();
            let (mut send, _recv, _) = read_first_request(&connection, &credentials).await;
            write_setup_result(&mut send, SetupResult::Ready)
                .await
                .unwrap();
            send.finish().unwrap();
            let (send, mut recv) = connection.accept_bi().await.unwrap();
            assert_eq!(
                crate::protocol::read_flow_start(&mut recv).await.unwrap(),
                Some(FlowKind::Udp)
            );
            seen.send(()).unwrap();
            let _ = recv.read_to_end(0).await;
            drop((send, recv));
            let (mut send, mut recv) = connection.accept_bi().await.unwrap();
            assert_eq!(
                crate::protocol::read_flow_start(&mut recv).await.unwrap(),
                Some(FlowKind::Udp)
            );
            write_setup_result(&mut send, SetupResult::Ready)
                .await
                .unwrap();
            send.finish().unwrap();
            connection.closed().await;
        });
        let target = Target::domain("example.com", 53).unwrap();
        drop(
            client
                .open_quic_flow(FlowRequest::Tcp(&target))
                .await
                .unwrap(),
        );
        let cached = client.cached_quic().await;
        {
            let pending = client.open_quic_flow(FlowRequest::Udp);
            tokio::pin!(pending);
            tokio::select! {
                _ = &mut pending => panic!("setup completed without READY"),
                result = &mut request_seen => result.unwrap(),
            }
        }
        drop(
            cached
                .register(2)
                .expect("cancelled setup retained its UDP route"),
        );
        drop(client.open_quic_flow(FlowRequest::Udp).await.unwrap());
        assert!(Arc::ptr_eq(&client.cached_quic().await, &cached));
        assert!(!cached.cancel.is_cancelled());
        client.close(Instant::now()).await;
        peer.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn shutdown_cancels_an_in_progress_quic_handshake_and_releases_the_cache_lock() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (config, credentials) = crate::vector::config::parse_probe_url(
        &url::Url::parse(&format!(
            "vector://0123456789abcdef0123456789abcdef@127.0.0.1/udp:{}?morph=0&pin={}",
            silent.local_addr().unwrap().port(),
            "00".repeat(32),
        ))
        .unwrap(),
    )
    .unwrap();
    let client = PortalClient::new(
        config,
        &credentials,
        4 * 1024 * 1024,
        Arc::new(Stats::default()),
        true,
        CancellationToken::new(),
    )
    .unwrap();
    let opening = client.clone();
    let task = tokio::spawn(async move { opening.open_quic_flow(FlowRequest::Udp).await });
    let mut packet = [0; 2048];
    timeout(std::time::Duration::from_secs(2), silent.recv(&mut packet))
        .await
        .unwrap()
        .unwrap();
    timeout(
        std::time::Duration::from_secs(1),
        client.close(Instant::now() + std::time::Duration::from_millis(500)),
    )
    .await
    .expect("client close remained blocked by the QUIC handshake");
    let result = timeout(std::time::Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(OpenFlowError::Cancelled)));
    assert!(client.quic.lock().await.upgrade().is_none());
}
