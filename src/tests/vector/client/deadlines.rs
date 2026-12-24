// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Whole-operation setup deadlines and resource reclamation across carriers.

use tokio::io::AsyncReadExt;

use crate::transport::MorphTcpStream;

use super::*;

fn assert_elapsed(error: OpenFlowError) {
    let OpenFlowError::Transport(error) = error else {
        panic!("expected setup timeout, got {error}");
    };
    assert!(
        error
            .downcast_ref::<tokio::time::error::Elapsed>()
            .is_some(),
        "{error:#}"
    );
}

#[tokio::test]
async fn tls_tcp_and_udp_share_handshake_and_ready_budget() {
    for kind in [FlowKind::Tcp, FlowKind::Udp] {
        let url =
            url::Url::parse("portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000").unwrap();
        let (_, tls, _) = crate::common::new_server_configs_with_reload_interval(
            &url,
            Duration::from_secs(3600),
            Logger,
        )
        .unwrap();
        let pin = crate::tls_test_support::server_certificate_pin(&tls);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (config, credentials) = crate::vector::config::parse_probe_url(
            &url::Url::parse(&format!(
                "vector://0123456789abcdef0123456789abcdef@{}/tcp:{}?morph=0&pin={pin}",
                listener.local_addr().unwrap().ip(),
                listener.local_addr().unwrap().port(),
            ))
            .unwrap(),
        )
        .unwrap();
        let mut client = PortalClient::new(
            config,
            &credentials,
            4 * 1024 * 1024,
            Arc::new(Stats::default()),
            true,
            CancellationToken::new(),
        )
        .unwrap();
        Arc::get_mut(&mut client).unwrap().flow_setup_timeout = Duration::from_millis(600);
        let peer = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let (stream, _) = MorphTcpStream::accept_bootstrap(stream, None)
                .await
                .unwrap();
            let mut stream = tokio_rustls::TlsAcceptor::from(tls)
                .accept(stream)
                .await
                .unwrap();
            let mut auth = [0; 16];
            stream.read_exact(&mut auth).await.unwrap();
            assert_eq!(
                crate::protocol::read_flow_start(&mut stream).await.unwrap(),
                Some(kind)
            );
            if kind == FlowKind::Tcp {
                read_request(&mut stream).await.unwrap();
            }
            let mut byte = [0];
            assert!(!matches!(stream.read(&mut byte).await, Ok(n) if n > 0));
        });
        let started = Instant::now();
        let target = Target::domain("example.com", 53).unwrap();
        let error = timeout(Duration::from_millis(850), async {
            if kind == FlowKind::Tcp {
                client.open_tcp(&target).await.err().unwrap()
            } else {
                crate::vector::client::open_udp(client.clone())
                    .await
                    .err()
                    .unwrap()
            }
        })
        .await
        .expect("setup restarted the budget after the handshake");
        assert_elapsed(error);
        assert!(started.elapsed() >= Duration::from_millis(600));
        timeout(Duration::from_secs(1), peer)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.stats.tcp_active.load(Ordering::Relaxed), 0);
        assert_eq!(client.stats.udp_active.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn first_quic_timeout_releases_connection_cache_lock_and_udp_route() {
    for kind in [FlowKind::Tcp, FlowKind::Udp] {
        let target = Target::domain("example.com", 53).unwrap();
        let (endpoint, mut client) = quic_fixture();
        Arc::get_mut(&mut client).unwrap().flow_setup_timeout = Duration::from_millis(600);
        let opening = client.clone();
        let task = tokio::spawn(async move {
            opening
                .open_quic_flow(match kind {
                    FlowKind::Tcp => FlowRequest::Tcp(&target),
                    FlowKind::Udp => FlowRequest::Udp,
                })
                .await
        });
        let connection = endpoint.accept().await.unwrap().await.unwrap();
        let (_send, _recv, observed) = read_first_request(&connection, &client.credentials).await;
        assert_eq!(observed, kind);
        assert_elapsed(
            timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .err()
                .unwrap(),
        );
        assert!(client.quic.try_lock().unwrap().upgrade().is_none());
        assert_eq!(client.stats.udp_active.load(Ordering::Relaxed), 0);
        timeout(Duration::from_secs(1), connection.closed())
            .await
            .unwrap();
        endpoint.close(0u32.into(), b"done");
    }
}

#[tokio::test]
async fn first_udp_timeout_preserves_the_later_flow_that_confirmed_the_session() {
    timeout(Duration::from_secs(3), async {
        let (endpoint, mut client) = quic_fixture();
        Arc::get_mut(&mut client).unwrap().flow_setup_timeout = Duration::from_millis(600);
        let opening = client.clone();
        let first = tokio::spawn(async move { opening.open_quic_flow(FlowRequest::Udp).await });
        let peer = endpoint.accept().await.unwrap().await.unwrap();
        let _streams = read_first_request(&peer, &client.credentials).await;
        let (second, _control) = tokio::join!(open_udp(client.clone()), async {
            let (mut send, mut recv) = peer.accept_bi().await.unwrap();
            assert_eq!(
                crate::protocol::read_flow_start(&mut recv).await.unwrap(),
                Some(FlowKind::Udp)
            );
            write_setup_result(&mut send, SetupResult::Ready)
                .await
                .unwrap();
            (send, recv)
        });
        let mut active = second.unwrap();
        assert!(!first.is_finished());
        assert_elapsed(first.await.unwrap().err().unwrap());
        let q = client.cached_quic().await;
        drop(
            q.register(1)
                .expect("timed-out first setup retained its UDP route"),
        );
        check_udp_exchange(&peer, &mut active, 2).await;
        client.close(Instant::now()).await;
        peer.closed().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn quic_lock_wait_and_reused_ready_share_one_budget_without_closing_active_flows() {
    let (endpoint, mut client) = quic_fixture();
    Arc::get_mut(&mut client).unwrap().flow_setup_timeout = Duration::from_millis(600);
    let peer_endpoint = endpoint.clone();
    let credentials = client.credentials.clone();
    let (ready, pending) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let connection = peer_endpoint.accept().await.unwrap().await.unwrap();
        let (mut send, recv, _) = read_first_request(&connection, &credentials).await;
        write_setup_result(&mut send, SetupResult::Ready)
            .await
            .unwrap();
        let (blocked_send, mut blocked_recv) = connection.accept_bi().await.unwrap();
        assert_eq!(
            crate::protocol::read_flow_start(&mut blocked_recv)
                .await
                .unwrap(),
            Some(FlowKind::Udp)
        );
        ready.send(()).unwrap();
        let _ = blocked_recv.read_to_end(0).await;
        drop((blocked_send, blocked_recv));
        send.write_all(&[42]).await.unwrap();
        let (_send, mut recv_next) = connection.accept_bi().await.unwrap();
        assert_eq!(
            crate::protocol::read_flow_start(&mut recv_next)
                .await
                .unwrap(),
            Some(FlowKind::Udp)
        );
        connection.closed().await;
        drop(recv);
    });
    let target = Target::domain("example.com", 53).unwrap();
    let mut active = client
        .open_quic_flow(FlowRequest::Tcp(&target))
        .await
        .unwrap();
    let state = client.quic.lock().await;
    let cached = state.upgrade().unwrap().q.clone();
    let opening = client.clone();
    let task = tokio::spawn(async move { opening.open_quic_flow(FlowRequest::Udp).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(state);
    pending.await.unwrap();
    let error = timeout(Duration::from_millis(550), task)
        .await
        .expect("lock waiting restarted the setup budget")
        .unwrap()
        .err()
        .unwrap();
    assert_elapsed(error);
    drop(
        cached
            .register(2)
            .expect("timed-out setup retained its UDP route"),
    );
    assert!(!cached.cancel.is_cancelled());
    assert!(Arc::ptr_eq(&client.cached_quic().await, &cached));
    let mut byte = [0];
    active.recv.read_exact(&mut byte).await.unwrap();
    assert_eq!(byte, [42]);
    let opening = client.clone();
    let next = tokio::spawn(async move { opening.open_quic_flow(FlowRequest::Udp).await });
    assert_elapsed(
        timeout(Duration::from_secs(1), next)
            .await
            .unwrap()
            .unwrap()
            .err()
            .unwrap(),
    );
    drop(
        cached
            .register(3)
            .expect("subsequent setup retained its UDP route"),
    );
    client.close(Instant::now() + Duration::from_secs(1)).await;
    peer.await.unwrap();
    endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn quic_setup_bounds_blocked_stream_credit_and_request_writes() {
    for (blocked_write, handshake_first) in [(false, false), (true, false), (false, true)] {
        timeout(Duration::from_secs(5), async {
            let (endpoint, mut client) = quic_fixture_with_transport(|transport| {
                if blocked_write {
                    transport.stream_receive_window(0u32.into());
                } else {
                    transport.max_concurrent_bidi_streams(0u32.into());
                }
            });
            let prepared = if handshake_first {
                let (connected, accepted) = tokio::join!(
                    client.connect_quic_session(),
                    async { endpoint.accept().await.unwrap().await.unwrap() },
                );
                let (session, _) = connected.unwrap();
                let client = Arc::get_mut(&mut client).unwrap();
                client.config.handshake_timeout = Duration::from_millis(100);
                *client.quic.get_mut() = Arc::downgrade(&session);
                Some((accepted, session))
            } else {
                Arc::get_mut(&mut client).unwrap().flow_setup_timeout = Duration::from_millis(400);
                None
            };
            let opening = client.open_quic_flow(FlowRequest::Udp);
            tokio::pin!(opening);
            let connection = match &prepared {
                Some((connection, _)) => connection.clone(),
                None => tokio::select! {
                    result = &mut opening => panic!("setup ended before transport connected: {:?}", result.err()),
                    connection = async { endpoint.accept().await.unwrap().await.unwrap() } => connection,
                },
            };
            assert_elapsed(
                timeout(Duration::from_secs(1), &mut opening)
                    .await
                    .expect("blocked setup ignored its shorter budget")
                    .err()
                    .unwrap(),
            );
            assert_eq!(client.quic.try_lock().unwrap().upgrade().is_some(), handshake_first);
            client.close(Instant::now() + Duration::from_secs(1)).await;
            connection.closed().await;
            endpoint.close(0u32.into(), b"done");
        })
        .await
        .expect("QUIC setup test exceeded its total deadline");
    }
}
