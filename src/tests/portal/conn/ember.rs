// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Ember admission, Flow accounting, and claimed TLS lifetime with a real Portal.

use std::sync::atomic::Ordering;

use tokio::time::{Instant, sleep, timeout};

use super::*;

async fn wait_for(mut predicate: impl FnMut() -> bool) {
    timeout(Duration::from_secs(3), async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ember_tls_standby_and_claim_hold_only_their_expected_permits() {
    timeout(Duration::from_secs(12), async {
        for morph in [false, true] {
            let h = Harness::new("direct", morph).await;
            let (target, echo) = tcp_echo().await;
            let (mut config, credentials) =
                crate::vector::config::parse_probe_url(&h.url("vector", "tcp", morph)).unwrap();
            config.handshake_timeout = Duration::from_secs(2);
            let client = PortalClient::for_service(
                config,
                &credentials,
                h.inner.runtime.udp_queue_bytes,
                Arc::new(crate::telemetry::Stats::default()),
                CancellationToken::new(),
            )
            .unwrap();
            let forward = &h.inner.forward;
            let connections = &h.inner.connection_admission;
            assert_eq!(connections.available_permits(), 1024);
            assert_eq!(forward.flows.available_permits(), 1024);
            let cold = client.open_tcp(&target).await.unwrap();
            wait_for(|| {
                client.ember_ready_count() == 1
                    && connections.available_permits() == 1022
                    && h.inner.unauthenticated_admission.active() == 0
            })
            .await;
            assert_eq!(forward.flows.available_permits(), 1023);
            assert_eq!(forward.stats.tcp_active.load(Ordering::Relaxed), 1);
            assert_eq!(client.stats.tcp_active.load(Ordering::Relaxed), 1);
            assert_eq!(client.stats.tcp_upload_bytes.load(Ordering::Relaxed), 0);
            assert_eq!(client.stats.tcp_download_bytes.load(Ordering::Relaxed), 0);
            cold.close().await.unwrap();
            wait_for(|| {
                connections.available_permits() == 1023 && forward.flows.available_permits() == 1024
            })
            .await;
            assert_eq!(client.ember_ready_count(), 1);
            assert_eq!(forward.stats.tcp_active.load(Ordering::Relaxed), 0);
            let mut claimed = client.open_tcp(&target).await.unwrap();
            wait_for(|| {
                client.ember_ready_count() == 1
                    && connections.available_permits() == 1022
                    && h.inner.unauthenticated_admission.active() == 0
            })
            .await;
            assert_eq!(forward.flows.available_permits(), 1023);
            sleep(Duration::from_millis(1600)).await;
            wait_for(|| connections.available_permits() == 1023 && client.ember_ready_count() == 0)
                .await;
            assert_eq!(forward.flows.available_permits(), 1023);
            claimed.write_all(b"after ttl").await.unwrap();
            claimed.flush().await.unwrap();
            let mut bytes = [0; 9];
            claimed.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"after ttl");
            claimed.close().await.unwrap();
            wait_for(|| {
                connections.available_permits() == 1024 && forward.flows.available_permits() == 1024
            })
            .await;
            assert_eq!(client.ember_ready_count(), 0);
            assert_eq!(h.inner.unauthenticated_admission.active(), 0);
            client.close(Instant::now() + Duration::from_secs(1)).await;
            h.close().await;
            echo.abort();
            let _ = echo.await;
        }
    })
    .await
    .unwrap();
}
