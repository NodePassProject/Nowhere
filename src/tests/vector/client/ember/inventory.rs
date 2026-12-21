// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Demand credit, inventory limits, standby lifetime and task release.

use std::sync::mpsc;

use tokio::sync::Barrier;

use super::*;

#[test]
fn credit_decay_saturation_and_ttl_boundaries() {
    let mut state = State::default();
    let now = Instant::now();
    assert_eq!(state.credit, 0.0);
    assert_eq!(state.demand(now), 1);
    assert_eq!(state.demand(now), 2);
    assert_eq!(state.demand(now + CREDIT_TAU), 1);
    assert!((state.credit - (1.0 + 2.0 / std::f64::consts::E)).abs() < 1e-12);
    for _ in 0..20 {
        state.demand(now + CREDIT_TAU);
    }
    assert_eq!(state.credit, TARGET as f64);
    assert_eq!(state.demand(now + Duration::from_secs(100)), 1);
    assert_eq!(
        standby_ttl(Duration::from_millis(1)),
        Duration::from_micros(500)
    );
    for (hs_ms, ttl_ms) in [
        (200, 100),
        (500, 250),
        (501, 1),
        (1000, 500),
        (3000, 2500),
        (5000, 4500),
        (9100, 8190),
        (30000, 27000),
        (120000, 27000),
    ] {
        assert_eq!(
            standby_ttl(Duration::from_millis(hs_ms)).as_micros(),
            ttl_ms * 1000
        );
    }
    assert!(standby_ttl(Duration::from_nanos(1)).is_zero());
}

#[test]
fn backoff_coalesces_failures_and_ignores_old_generations() {
    let mut state = State::default();
    let mut now = Instant::now();
    for seconds in [3, 6, 12, 24, 30, 30] {
        let generation = state.generation;
        state.failed(generation, now);
        let until = now + Duration::from_secs(seconds);
        assert_eq!(state.cooldown_until, Some(until));
        state.failed(generation, now + Duration::from_millis(1));
        state.failed(generation, until + Duration::from_secs(1));
        assert_eq!(state.cooldown_until, Some(until));
        now = until;
    }
    let stale = state.generation;
    state.succeeded();
    assert_eq!(state.backoff, Duration::ZERO);
    assert!(state.cooldown_until.is_none());
    state.failed(stale, now);
    assert!(state.cooldown_until.is_none());
    state.failed(state.generation, now);
    assert_eq!(state.cooldown_until, Some(now + BACKOFF_MIN));
}

#[test]
fn backoff_same_batch_success_and_failure_follow_completion_order() {
    let now = Instant::now();
    let mut state = State::default();
    let generation = state.generation;
    state.succeeded();
    assert_eq!(state.generation, generation);
    state.failed(generation, now);
    assert_eq!(state.backoff, BACKOFF_MIN);
    assert_eq!(state.cooldown_until, Some(now + BACKOFF_MIN));
    assert_eq!(state.generation, generation + 1);

    let mut state = State::default();
    let generation = state.generation;
    state.failed(generation, now);
    assert_eq!(state.backoff, BACKOFF_MIN);
    state.succeeded();
    assert_eq!(state.backoff, Duration::ZERO);
    assert!(state.cooldown_until.is_none());
    assert_eq!(state.generation, generation + 2);
    state.failed(generation, now);
    assert_eq!(state.backoff, Duration::ZERO);
    assert!(state.cooldown_until.is_none());
    assert_eq!(state.generation, generation + 2);
}

#[test]
fn backoff_late_failures_are_ignored_and_late_success_resets_newer_batches() {
    for success_first in [false, true] {
        let mut state = State::default();
        let now = Instant::now();
        let old = state.generation;
        state.failed(old, now);
        let now = state.cooldown_until.unwrap();
        let current = state.generation;
        state.failed(old, now);
        assert_eq!(state.backoff, BACKOFF_MIN);
        assert_eq!(state.cooldown_until, Some(now));
        assert_eq!(state.generation, current);

        if success_first {
            state.succeeded();
            state.failed(current, now);
        } else {
            state.failed(current, now);
            assert_eq!(state.backoff, BACKOFF_MIN * 2);
            assert_eq!(state.cooldown_until, Some(now + BACKOFF_MIN * 2));
            state.failed(old, now);
            assert_eq!(state.cooldown_until, Some(now + BACKOFF_MIN * 2));
            assert_eq!(state.generation, current + 1);
            state.succeeded();
        }
        assert_eq!(state.backoff, Duration::ZERO);
        assert!(state.cooldown_until.is_none());
        let fresh = state.generation;
        assert_eq!(fresh, current + if success_first { 1 } else { 2 });
        state.failed(old, now);
        state.failed(current, now);
        assert_eq!(state.generation, fresh);
        assert_eq!(state.backoff, Duration::ZERO);
        assert!(state.cooldown_until.is_none());
        state.failed(fresh, now);
        assert_eq!(state.backoff, BACKOFF_MIN);
        assert_eq!(state.cooldown_until, Some(now + BACKOFF_MIN));
    }
}

#[tokio::test]
async fn fifo_single_claim_expiration_and_disconnect() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let mut first = inject(&fixture).await;
        let mut second = inject(&fixture).await;
        let (a, b) = tokio::join!(fixture.ember().claim(), fixture.ember().claim());
        let ((_, mut a, _), _) = a.unwrap();
        let ((_, mut b, _), _) = b.unwrap();
        a.write_all(b"a").await.unwrap();
        b.write_all(b"b").await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'a');
        assert_eq!(second.read_u8().await.unwrap(), b'b');
        assert!(fixture.ember().claim().await.is_none());
        let mut unexpected = inject(&fixture).await;
        unexpected.write_all(&[0]).await.unwrap();
        wait_for(|| fixture.client.ember_ready_count() == 0).await;
        assert_eq!(unexpected.read(&mut [0]).await.unwrap(), 0);
        let ended = inject(&fixture).await;
        drop(ended);
        wait_for(|| fixture.client.ember_ready_count() == 0).await;
        let (stream, mut peer) = tokio::io::duplex(32);
        let (reader, writer) = tokio::io::split(stream);
        insert(
            &fixture,
            Box::pin(reader),
            Box::pin(writer),
            Duration::from_millis(100),
        )
        .await;
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert!(fixture.ember().claim().await.is_none());
        fixture.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_refills_cap_connecting_and_force_close() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let mut tasks = JoinSet::new();
        for _ in 0..32 {
            let client = fixture.client.clone();
            tasks.spawn(async move {
                client.ember.as_ref().unwrap().refill(&client);
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        {
            let state = fixture.ember().state.lock().unwrap();
            assert_eq!(state.connecting, TARGET);
            drop(state);
            assert_eq!(fixture.ember().tasks.lock().unwrap().len(), TARGET);
        }
        let mut sockets = Vec::new();
        for _ in 0..TARGET {
            sockets.push(fixture.listener.accept().await.unwrap().0);
        }
        fixture.no_accept().await;
        fixture.client.close(Instant::now()).await;
        fixture.close().await;
        for mut socket in sockets {
            let mut bytes = Vec::new();
            let _ = socket.read_to_end(&mut bytes).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn stalled_handshakes_back_off_without_blocking_cold_flows_and_recover() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(Duration::from_millis(300), true).await;
        for _ in 0..3 {
            fixture.ember().refill(&fixture.client);
        }
        let (first, _) = fixture.listener.accept().await.unwrap();
        let (second, _) = fixture.listener.accept().await.unwrap();
        wait_for(|| {
            let state = fixture.ember().state.lock().unwrap();
            state.connecting == 0 && state.cooldown_until.is_some()
        })
        .await;
        drop((first, second));
        assert_eq!(fixture.ember().state.lock().unwrap().backoff, BACKOFF_MIN);
        fixture.ember().refill(&fixture.client);
        fixture.no_accept().await;
        let (result, ()) = tokio::join!(fixture.client.open_tls_flow(FlowRequest::Udp), async {
            let mut cold = fixture.accept().await;
            request(&mut cold, FlowKind::Udp).await;
            reply(&mut cold, SetupResult::Ready).await;
        });
        assert!(result.is_ok());
        fixture.no_accept().await;
        {
            let mut state = fixture.ember().state.lock().unwrap();
            state.cooldown_until = Some(Instant::now());
            state.credit = 0.0;
        }
        fixture.ember().refill(&fixture.client);
        let mut ready = fixture.accept().await;
        wait_for(|| fixture.client.ember_ready_count() == 1).await;
        assert_eq!(
            fixture.ember().state.lock().unwrap().backoff,
            Duration::ZERO
        );
        fixture.close().await;
        assert_eq!(ready.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn establishing_connections_are_not_claimed_and_completion_sets_fifo_order() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        for _ in 0..3 {
            fixture.ember().refill(&fixture.client);
        }
        let (first, _) = fixture.listener.accept().await.unwrap();
        let (second, _) = fixture.listener.accept().await.unwrap();
        assert!(fixture.ember().claim().await.is_none());
        let (cold, ()) = tokio::join!(fixture.client.open_tls_flow(FlowRequest::Udp), async {
            let mut cold = fixture.accept().await;
            request(&mut cold, FlowKind::Udp).await;
            reply(&mut cold, SetupResult::Ready).await;
        });
        assert!(cold.is_ok());
        let mut second = fixture.authenticate(second).await;
        wait_for(|| fixture.client.ember_ready_count() == 1).await;
        let mut first = fixture.authenticate(first).await;
        wait_for(|| fixture.client.ember_ready_count() == 2).await;
        let ((_, mut writer, _), _) = fixture.ember().claim().await.unwrap();
        writer.write_all(b"b").await.unwrap();
        writer.flush().await.unwrap();
        assert_eq!(second.read_u8().await.unwrap(), b'b');
        let ((_, mut writer, _), _) = fixture.ember().claim().await.unwrap();
        writer.write_all(b"a").await.unwrap();
        writer.flush().await.unwrap();
        assert_eq!(first.read_u8().await.unwrap(), b'a');
        fixture.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unused_real_tls_connection_expires_with_close_notify() {
    timeout(LIMIT, async {
        let mut fixture = Fixture::new(LIMIT, true).await;
        Arc::get_mut(&mut fixture.client)
            .unwrap()
            .config
            .handshake_timeout = Duration::from_millis(800);
        fixture.ember().refill(&fixture.client);
        let mut standby = fixture.accept().await;
        wait_for(|| fixture.client.ember_ready_count() == 1).await;
        assert_eq!(standby.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(fixture.client.ember_ready_count(), 0);
        assert!(fixture.ember().claim().await.is_none());
        fixture.no_accept().await;
        fixture.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn cancelled_claim_and_owner_drop_release_pending_tasks() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let mut peer = inject(&fixture).await;
        {
            let claim = fixture.ember().claim();
            tokio::pin!(claim);
            poll_fn(|cx| {
                assert!(claim.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
        }
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        assert_eq!(fixture.client.ember_ready_count(), 0);
        let mut pending = inject(&fixture).await;
        let state = Arc::downgrade(&fixture.ember().state);
        drop(fixture);
        wait_for(|| state.upgrade().is_none()).await;
        assert_eq!(pending.read(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn expiry_and_peer_disconnect_win_over_claim() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let mut expired = inject(&fixture).await;
        fixture
            .ember()
            .state
            .lock()
            .unwrap()
            .ready
            .front_mut()
            .unwrap()
            .expires_at = Instant::now();
        assert!(fixture.ember().claim().await.is_none());
        assert_eq!(expired.read(&mut [0]).await.unwrap(), 0);
        let peer = inject(&fixture).await;
        drop(peer);
        assert!(fixture.ember().claim().await.is_none());
        fixture.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn falling_credit_leaves_existing_ready_connections() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let mut peers = Vec::new();
        for _ in 0..3 {
            peers.push(inject(&fixture).await);
        }
        {
            let mut state = fixture.ember().state.lock().unwrap();
            state.credit = TARGET as f64;
            state.last_demand = Some(Instant::now() - Duration::from_secs(100));
        }
        fixture.ember().refill(&fixture.client);
        assert_eq!(fixture.ember().state.lock().unwrap().credit.floor(), 1.0);
        assert_eq!(fixture.client.ember_ready_count(), 3);
        fixture.no_accept().await;
        fixture.close().await;
        for mut peer in peers {
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();
}

#[test]
fn runtime_shutdown_during_spawn_releases_the_reservation() {
    let (finished, received) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let fixture = runtime.block_on(Fixture::new(LIMIT, true));
        let handle = runtime.handle().clone();
        runtime.shutdown_background();
        let _entered = handle.enter();
        fixture.ember().refill(&fixture.client);
        assert_eq!(fixture.ember().state.lock().unwrap().connecting, 0);
        finished.send(()).unwrap();
    });
    received
        .recv_timeout(LIMIT)
        .expect("reservation release blocked during spawn");
    worker.join().unwrap();
}

#[test]
fn delayed_preparation_spends_its_budget_before_dialing() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let budget = Duration::from_millis(10);
    let fixture = runtime.block_on(Fixture::new(budget, true));
    {
        let _entered = runtime.enter();
        fixture.ember().refill(&fixture.client);
    }
    std::thread::sleep(budget * 2);
    runtime.block_on(async {
        wait_for(|| fixture.ember().state.lock().unwrap().connecting == 0).await;
        fixture.no_accept().await;
        assert_eq!(fixture.ember().state.lock().unwrap().backoff, BACKOFF_MIN);
        fixture.close().await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_claims_deliver_each_standby_exactly_once() {
    timeout(LIMIT, async {
        let fixture = Fixture::new(LIMIT, true).await;
        let mut peers = Vec::new();
        for _ in 0..TARGET {
            peers.push(inject(&fixture).await);
        }
        let contenders = TARGET * 4;
        let barrier = Arc::new(Barrier::new(contenders));
        let mut claims = JoinSet::new();
        for id in 0..contenders {
            let client = fixture.client.clone();
            let barrier = barrier.clone();
            claims.spawn(async move {
                barrier.wait().await;
                if let Some(((_, mut writer, _), _)) = client.ember.as_ref().unwrap().claim().await
                {
                    writer.write_u8(id as u8).await.unwrap();
                    return true;
                }
                false
            });
        }
        let mut hits = 0;
        while let Some(result) = claims.join_next().await {
            hits += usize::from(result.unwrap());
        }
        assert_eq!(hits, TARGET);
        let mut seen = vec![false; contenders];
        for mut peer in peers {
            let id = peer.read_u8().await.unwrap() as usize;
            assert!(!seen[id]);
            seen[id] = true;
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        }
        assert_eq!(fixture.client.ember_ready_count(), 0);
        fixture.close().await;
    })
    .await
    .unwrap();
}
