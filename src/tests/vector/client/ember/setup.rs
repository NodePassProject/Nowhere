// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Flow setup, deadline, failure and cancellation behavior with Ember.

use super::*;

#[tokio::test]
async fn first_cold_request_refills_before_ready_and_tcp_udp_share_inventory() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        assert_eq!(fixture.client.ember_ready_count(), 0);
        fixture.no_accept().await;
        let target = Target::domain("example.com", 443).unwrap();
        let opening = fixture.client.open_tcp(&target);
        tokio::pin!(opening);
        let (socket, _) = tokio::select! {
            socket = fixture.listener.accept() => socket.unwrap(),
            _ = &mut opening => panic!("cold setup ended before connection"),
        };
        assert_eq!(fixture.ember().state.lock().unwrap().credit, 0.0);
        tokio::select! {
            _ = &mut opening => panic!("setup ended before TLS"),
            _ = fixture.no_accept() => {},
        }
        let peer = async {
            let mut cold = fixture.authenticate(socket).await;
            request(&mut cold, FlowKind::Tcp).await;
            let mut warm = fixture.accept().await;
            wait_for(|| fixture.client.ember_ready_count() == 1).await;
            assert_eq!(fixture.client.stats.tcp_active.load(Ordering::Relaxed), 0);
            assert!(
                timeout(Duration::from_millis(20), warm.read_u8())
                    .await
                    .is_err()
            );
            reply(&mut cold, SetupResult::Ready).await;
            (cold, warm)
        };
        let (tunnel, (_cold, mut warm)) = tokio::join!(&mut opening, peer);
        let tunnel = tunnel.unwrap();
        assert_eq!(fixture.client.stats.tcp_active.load(Ordering::Relaxed), 1);
        let (udp, ()) = tokio::join!(
            crate::vector::udp_flow::open_udp(fixture.client.clone()),
            async {
                request(&mut warm, FlowKind::Udp).await;
                reply(&mut warm, SetupResult::Ready).await;
            }
        );
        let udp = udp.unwrap();
        assert_eq!(fixture.client.stats.udp_active.load(Ordering::Relaxed), 1);
        drop((udp, tunnel));
        fixture.close().await;
        assert_eq!(fixture.client.stats.tcp_active.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.client.stats.udp_active.load(Ordering::Relaxed), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_request_retries_cold_once_without_double_credit() {
    timeout(LIMIT, async {
        for second_result in [SetupResult::Ready, SetupResult::InvalidRequest] {
            let fixture = Fixture::new(LIMIT, true).await;
            let mut warm = inject(&fixture).await;
            suppress_refill(&fixture);
            let target = Target::domain("example.com", 443).unwrap();
            let (result, ()) = tokio::join!(fixture.client.open_tcp(&target), async {
                request(&mut warm, FlowKind::Tcp).await;
                reply(&mut warm, SetupResult::InvalidRequest).await;
                let mut cold = fixture.accept().await;
                request(&mut cold, FlowKind::Tcp).await;
                reply(&mut cold, second_result).await;
            });
            match second_result {
                SetupResult::Ready => assert!(result.is_ok()),
                _ => assert_eq!(result.err().unwrap().setup_result(), Some(second_result)),
            }
            assert_eq!(fixture.ember().state.lock().unwrap().credit, 1.0);
            fixture.no_accept().await;
            fixture.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn rejection_and_cancellation_preserve_other_ready_connections() {
    timeout(LIMIT, async {
        for result in [
            Some(SetupResult::FlowLimit as u8),
            Some(SetupResult::DialFailed as u8),
            Some(SetupResult::InternalError as u8),
            Some(99),
            None,
        ] {
            let fixture = Fixture::new(LIMIT, true).await;
            let mut warm = inject(&fixture).await;
            let _spare = inject(&fixture).await;
            suppress_refill(&fixture);
            {
                let opening = fixture.client.open_tls_flow(FlowRequest::Udp);
                tokio::pin!(opening);
                tokio::select! {
                    _ = &mut opening => panic!("setup returned before request"),
                    _ = request(&mut warm, FlowKind::Udp) => {},
                }
                if let Some(result) = result {
                    warm.write_u8(result).await.unwrap();
                    assert!(opening.await.is_err());
                }
            }
            assert_eq!(fixture.client.ember_ready_count(), 1);
            fixture.no_accept().await;
            fixture.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn blackhole_and_eof_invalidate_ready_but_preserve_connecting() {
    timeout(LIMIT, async {
        for eof in [false, true] {
            let fixture = Fixture::new(Duration::from_millis(200), true).await;
            let mut warm = inject(&fixture).await;
            let mut spare = inject(&fixture).await;
            suppress_refill(&fixture);
            let connecting = reservation(fixture.ember());
            let (result, ()) =
                tokio::join!(fixture.client.open_tls_flow(FlowRequest::Udp), async {
                    request(&mut warm, FlowKind::Udp).await;
                    if eof {
                        warm.shutdown().await.unwrap();
                    }
                });
            assert!(result.is_err());
            assert_eq!(fixture.client.ember_ready_count(), 0);
            assert_eq!(fixture.ember().state.lock().unwrap().connecting, 1);
            assert_eq!(spare.read(&mut [0]).await.unwrap(), 0);
            fixture.no_accept().await;
            drop(connecting);
            fixture.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn delayed_blackhole_preserves_connections_published_after_claim() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(Duration::from_millis(500), true).await;
        let mut warm = inject(&fixture).await;
        let mut old = inject(&fixture).await;
        let connecting = reservation(fixture.ember());
        let pending = reservation(fixture.ember());
        let (stream, mut pending_peer) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(stream);
        let expires_at = Instant::now() + LIMIT;
        let shutdown = fixture.client.shutdown.clone();
        let (publish, published) = oneshot::channel();
        fixture.ember().tasks.lock().unwrap().spawn(async move {
            published.await.unwrap();
            standby(
                (Box::pin(reader), Box::pin(writer), TcpTunnelGuard { _flow: None }),
                pending,
                expires_at,
                &shutdown,
            ).await;
        });

        let opening = fixture.client.open_tls_flow(FlowRequest::Udp);
        tokio::pin!(opening);
        poll_fn(|cx| {
            assert!(opening.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        assert_eq!(fixture.client.ember_ready_count(), 1);
        assert_eq!(fixture.ember().state.lock().unwrap().connecting, 2);

        let mut during_handoff = inject(&fixture).await;
        suppress_refill(&fixture);
        tokio::select! {
            _ = &mut opening => panic!("setup ended before request"),
            _ = request(&mut warm, FlowKind::Udp) => {},
        }
        let mut new = inject(&fixture).await;
        publish.send(()).unwrap();
        wait_for(|| fixture.client.ember_ready_count() == 4).await;
        assert!(matches!(opening.await, Err(OpenFlowError::Transport(error)) if error.is::<tokio::time::error::Elapsed>()));
        assert_eq!(fixture.client.ember_ready_count(), 3);
        assert_eq!(fixture.ember().state.lock().unwrap().connecting, 1);
        assert_eq!(old.read(&mut [0]).await.unwrap(), 0);

        let ((_, mut writer, _), _) = fixture.ember().claim().await.unwrap();
        writer.write_u8(b'h').await.unwrap();
        assert_eq!(during_handoff.read_u8().await.unwrap(), b'h');
        let ((_, mut writer, _), _) = fixture.ember().claim().await.unwrap();
        writer.write_u8(b'n').await.unwrap();
        assert_eq!(new.read_u8().await.unwrap(), b'n');
        let ((_, mut writer, _), _) = fixture.ember().claim().await.unwrap();
        writer.write_u8(b'p').await.unwrap();
        assert_eq!(pending_peer.read_u8().await.unwrap(), b'p');
        fixture.no_accept().await;
        drop(connecting);
        fixture.close().await;
    }).await.unwrap();
}

struct BrokenWriter {
    flush: bool,
    writes: usize,
}

impl AsyncWrite for BrokenWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writes += 1;
        if self.flush {
            Poll::Ready(Ok(bytes.len()))
        } else if self.writes == 1 {
            Poll::Ready(Ok(1))
        } else {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn partial_write_and_flush_failures_never_replay_or_credit() {
    timeout(LIMIT, async {
        for flush in [false, true] {
            let fixture = Fixture::new(LIMIT, true).await;
            let (reader, _peer) = tokio::io::duplex(64);
            insert(
                &fixture,
                Box::pin(reader),
                Box::pin(BrokenWriter { flush, writes: 0 }),
                LIMIT,
            )
            .await;
            let _spare = inject(&fixture).await;
            let target = Target::domain("example.com", 443).unwrap();
            assert!(fixture.client.open_tcp(&target).await.is_err());
            assert_eq!(fixture.ember().state.lock().unwrap().credit, 0.0);
            assert_eq!(fixture.client.ember_ready_count(), 0);
            fixture.no_accept().await;
            fixture.close().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn one_shot_client_never_refills() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, false).await;
        let (result, ()) = tokio::join!(fixture.client.open_tls_flow(FlowRequest::Udp), async {
            let mut cold = fixture.accept().await;
            request(&mut cold, FlowKind::Udp).await;
            reply(&mut cold, SetupResult::Ready).await;
        });
        assert!(result.is_ok());
        assert!(fixture.client.ember.is_none());
        fixture.no_accept().await;
        fixture.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn invalid_request_fallback_uses_original_deadline() {
    timeout(LIMIT, async {
        let budget = Duration::from_millis(500);
        let fixture = Fixture::new(budget, true).await;
        let mut warm = inject(&fixture).await;
        let _spare = inject(&fixture).await;
        suppress_refill(&fixture);
        let started = Instant::now();
        let (result, ()) = tokio::join!(fixture.client.open_tls_flow(FlowRequest::Udp), async {
            request(&mut warm, FlowKind::Udp).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            reply(&mut warm, SetupResult::InvalidRequest).await;
            let mut cold = fixture.accept().await;
            request(&mut cold, FlowKind::Udp).await;
            assert_eq!(cold.read(&mut [0]).await.unwrap_or(0), 0);
        });
        assert!(matches!(result, Err(OpenFlowError::Transport(error)) if error.is::<tokio::time::error::Elapsed>()));
        assert!(started.elapsed() >= budget);
        assert!(started.elapsed() < Duration::from_millis(750));
        assert_eq!(fixture.ember().state.lock().unwrap().credit, 1.0);
        assert_eq!(fixture.client.ember_ready_count(), 1);
        fixture.close().await;
    }).await.unwrap();
}

#[test]
fn quic_service_has_no_ember() {
    let url = url::Url::parse(&format!(
        "vector://0123456789abcdef0123456789abcdef@127.0.0.1/udp:2000?morph=0&pin={}",
        "00".repeat(32),
    ))
    .unwrap();
    let (config, credentials) = crate::vector::config::parse_probe_url(&url).unwrap();
    let client = PortalClient::for_service(
        config,
        &credentials,
        4096,
        Arc::new(Stats::default()),
        CancellationToken::new(),
    )
    .unwrap();
    assert!(client.ember.is_none());
}

struct GatedWriter {
    written: Option<oneshot::Sender<()>>,
    flushed: oneshot::Receiver<()>,
}

impl AsyncWrite for GatedWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(written) = self.written.take() {
            let _ = written.send(());
        }
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.flushed)
            .poll(cx)
            .map(|result| result.map_err(io::Error::other))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn successful_flush_is_the_only_refill_trigger() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let (reader, mut peer) = tokio::io::duplex(64);
        let (written, seen) = oneshot::channel();
        let (flush, flushed) = oneshot::channel();
        insert(
            &fixture,
            Box::pin(reader),
            Box::pin(GatedWriter {
                written: Some(written),
                flushed,
            }),
            LIMIT,
        )
        .await;
        let opening = fixture.client.open_tls_flow(FlowRequest::Udp);
        tokio::pin!(opening);
        tokio::select! {
            _ = &mut opening => panic!("setup returned before flush"),
            seen = seen => seen.unwrap(),
        }
        assert_eq!(fixture.ember().state.lock().unwrap().credit, 0.0);
        tokio::select! {
            _ = &mut opening => panic!("setup returned before flush"),
            _ = fixture.no_accept() => {},
        }
        flush.send(()).unwrap();
        let mut warm = tokio::select! {
            _ = &mut opening => panic!("setup returned before READY"),
            warm = fixture.accept() => warm,
        };
        assert_eq!(fixture.ember().state.lock().unwrap().credit, 1.0);
        reply(&mut peer, SetupResult::Ready).await;
        assert!(opening.await.is_ok());
        fixture.close().await;
        assert_eq!(warm.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cold_failure_does_not_invalidate_new_ready_inventory() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let opening = fixture.client.open_tls_flow(FlowRequest::Udp);
        tokio::pin!(opening);
        let (socket, _) = tokio::select! {
            socket = fixture.listener.accept() => socket.unwrap(),
            _ = &mut opening => panic!("setup ended before connecting"),
        };
        let _spare = inject(&fixture).await;
        drop(socket);
        assert!(opening.await.is_err());
        assert_eq!(fixture.client.ember_ready_count(), 1);
        assert_eq!(fixture.ember().state.lock().unwrap().credit, 0.0);
        fixture.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn interrupted_close_keeps_ownership_and_forced_close_aborts_stalled_shutdown() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let (reader, mut peer) = tokio::io::duplex(64);
        let (_flush, flushed) = oneshot::channel();
        insert(
            &fixture,
            Box::pin(reader),
            Box::pin(GatedWriter {
                written: None,
                flushed,
            }),
            LIMIT,
        )
        .await;
        assert!(
            timeout(
                Duration::from_millis(20),
                fixture.client.close(Instant::now() + LIMIT)
            )
            .await
            .is_err()
        );
        assert_eq!(fixture.client.ember_ready_count(), 0);
        fixture.client.close(Instant::now()).await;
        fixture.close().await;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expired_setup_never_sends_a_request_after_a_delayed_handoff() {
    timeout(LIMIT, async {
        let budget = Duration::from_millis(100);
        let fixture = Fixture::new(budget, true).await;
        let mut peer = inject(&fixture).await;
        let opening = fixture.client.open_tls_flow(FlowRequest::Udp);
        tokio::pin!(opening);
        poll_fn(|cx| {
            assert!(opening.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        wait_for(|| {
            fixture
                .ember()
                .tasks
                .lock()
                .unwrap()
                .try_join_next()
                .is_some()
        })
        .await;
        tokio::time::sleep(budget + Duration::from_millis(10)).await;
        assert!(matches!(opening.await, Err(OpenFlowError::Transport(_))));
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(fixture.ember().state.lock().unwrap().credit, 0.0);
        fixture.close().await;
    })
    .await
    .unwrap();
}
