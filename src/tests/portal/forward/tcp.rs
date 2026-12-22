// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Portal network TCP half-close and cancellation regression tests.

use std::time::Duration;

use tokio::net::TcpListener;

use crate::common::Logger;
use crate::vector::TcpTunnelGuard;

use super::*;

#[tokio::test]
async fn borrowed_target_halves_release_buffers_on_half_close_and_cancel() {
    for cancel_after_half_close in [false, true] {
        let portal = crate::Portal::new(
            url::Url::parse("portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000").unwrap(),
            Logger,
        )
        .unwrap();
        let forward = portal.inner.forward.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = Target::ip(listener.local_addr().unwrap()).unwrap();
        let (incoming, mut client) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(incoming);
        let incoming = Incoming::Tls {
            reader: Box::pin(reader),
            writer: Box::pin(writer),
            guard: TcpTunnelGuard { _flow: None },
        };
        let cancel = CancellationToken::new();
        let child = cancel.clone();
        let relay = tokio::spawn({
            let forward = forward.clone();
            async move { forward.tcp(incoming, &target, child).await }
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            let (mut peer, _) = listener.accept().await.unwrap();
            assert_eq!(client.read_u8().await.unwrap(), SetupResult::Ready as u8);
            peer.write_all(b"reply").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut response = Vec::new();
            client.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"reply");
            assert_eq!(forward.buffers.cached_tcp_buffers(), 1);
            client.write_all(b"upload").await.unwrap();
            let mut received = [0; 6];
            peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"upload");
            if cancel_after_half_close {
                cancel.cancel();
            } else {
                client.shutdown().await.unwrap();
            }
            relay.await.unwrap().unwrap();
        })
        .await
        .unwrap();
        assert_eq!(forward.buffers.cached_tcp_buffers(), 2);
        assert_eq!(forward.stats.tcp_active.load(Ordering::Relaxed), 0);
        assert_eq!(forward.stats.tcp_upload_bytes.load(Ordering::Relaxed), 6);
        assert_eq!(forward.stats.tcp_download_bytes.load(Ordering::Relaxed), 5);
    }
}
