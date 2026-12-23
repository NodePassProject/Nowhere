// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! SOCKS reply mapping and relay lifetimes during half-close and cancellation.

use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use crate::common::Logger;
use crate::flow::ActiveFlow;
use crate::protocol::Carrier;
use crate::vector::VectorRuntime;

use super::*;

#[test]
fn flow_failures_preserve_socks_reply_codes() {
    for (result, reply) in [
        (SetupResult::InvalidRequest, REPLY_CONNECTION_NOT_ALLOWED),
        (SetupResult::FlowLimit, REPLY_CONNECTION_NOT_ALLOWED),
        (SetupResult::DialFailed, REPLY_HOST_UNREACHABLE),
        (SetupResult::InternalError, REPLY_GENERAL_FAILURE),
    ] {
        assert_eq!(socks_reply(&OpenFlowError::Setup(result)), reply);
    }
    assert_eq!(
        socks_reply(&OpenFlowError::Cancelled),
        REPLY_GENERAL_FAILURE
    );
    assert_eq!(
        socks_reply(&OpenFlowError::Transport(anyhow::anyhow!("transport"))),
        REPLY_NETWORK_UNREACHABLE
    );
    assert_eq!(
        socks_reply(&OpenFlowError::Protocol(anyhow::anyhow!("protocol"))),
        REPLY_GENERAL_FAILURE
    );
}

struct BlockedShutdown {
    entered: Arc<AtomicBool>,
}

impl AsyncWrite for BlockedShutdown {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        self.entered.store(true, Ordering::SeqCst);
        Poll::Pending
    }
}

#[tokio::test]
async fn half_close_returns_its_buffer_before_shutdown_and_cancel_returns_the_other() {
    let vector = VectorRuntime::new(
        Url::parse("vector://0123456789abcdef0123456789abcdef@127.0.0.1:9?in=127.0.0.1:1080")
            .unwrap(),
        Logger,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let (reader, _peer) = tokio::io::duplex(64);
    let entered = Arc::new(AtomicBool::new(false));
    let tunnel = TcpTunnel::new(
        Box::pin(reader),
        Box::pin(BlockedShutdown {
            entered: entered.clone(),
        }),
        Carrier::TlsTcp,
        Some(ActiveFlow::new(vector.inner.stats.clone(), false)),
        None,
    );
    let task = tokio::spawn(relay_tcp(vector.inner.clone(), server, tunnel));
    tokio::task::yield_now().await;
    client.write_all(b"payload").await.unwrap();
    client.shutdown().await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while !entered.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(!task.is_finished());
    assert_eq!(vector.inner.buffers.cached_tcp_buffers(), 1);
    assert_eq!(vector.inner.stats.tcp_active.load(Ordering::Relaxed), 1);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(vector.inner.buffers.cached_tcp_buffers(), 2);
    assert_eq!(vector.inner.stats.tcp_active.load(Ordering::Relaxed), 0);
    assert_eq!(
        vector.inner.stats.tcp_upload_bytes.load(Ordering::Relaxed),
        7
    );
    assert_eq!(
        vector
            .inner
            .stats
            .tcp_download_bytes
            .load(Ordering::Relaxed),
        0
    );
}

#[test]
fn connect_target_moves_domain_storage_and_preserves_display_and_validation() {
    let address = SocksAddress::Domain("Example.test".to_owned(), 443);
    let SocksAddress::Domain(host, _) = &address else {
        unreachable!();
    };
    let pointer = host.as_ptr();
    let context = format!("CONNECT {address} failed");
    let target = to_target(address).unwrap();
    assert_eq!(format!("CONNECT {target} failed"), context);
    let Target::Domain { host, port } = target else {
        panic!("expected domain");
    };
    assert_eq!(host.as_ptr(), pointer);
    assert_eq!(port, 443);
    assert!(to_target(SocksAddress::Domain("-bad".to_owned(), 443)).is_err());
    assert!(to_target(SocksAddress::Domain("valid.test".to_owned(), 0)).is_err());
    let ip = "127.0.0.1:443".parse().unwrap();
    assert_eq!(to_target(SocksAddress::Ip(ip)).unwrap(), Target::Ip(ip));
}

#[tokio::test]
async fn stream_relay_keeps_upload_open_after_download_half_close() {
    let vector = VectorRuntime::new(
        Url::parse("vector://0123456789abcdef0123456789abcdef@127.0.0.1:9?in=127.0.0.1:1080")
            .unwrap(),
        Logger,
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    let (stream, mut peer) = tokio::io::duplex(64);
    let (reader, writer) = tokio::io::split(stream);
    let tunnel = TcpTunnel::new(
        Box::pin(reader),
        Box::pin(writer),
        Carrier::TlsTcp,
        Some(ActiveFlow::new(vector.inner.stats.clone(), false)),
        None,
    );
    let task = tokio::spawn(relay_tcp(vector.inner.clone(), server, tunnel));
    tokio::time::timeout(Duration::from_secs(2), async {
        client.write_all(b"before").await.unwrap();
        let mut initial = [0; 6];
        peer.read_exact(&mut initial).await.unwrap();
        assert_eq!(&initial, b"before");
        peer.write_all(b"reply").await.unwrap();
        peer.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
        assert_eq!(vector.inner.buffers.cached_tcp_buffers(), 1);
        assert_eq!(vector.inner.stats.tcp_active.load(Ordering::Relaxed), 1);
        assert!(!task.is_finished());

        client.write_all(b"later").await.unwrap();
        client.shutdown().await.unwrap();
        let mut upload = Vec::new();
        peer.read_to_end(&mut upload).await.unwrap();
        assert_eq!(upload, b"later");
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
    assert_eq!(vector.inner.buffers.cached_tcp_buffers(), 2);
    assert_eq!(vector.inner.stats.tcp_active.load(Ordering::Relaxed), 0);
    assert_eq!(
        vector.inner.stats.tcp_upload_bytes.load(Ordering::Relaxed),
        11
    );
    assert_eq!(
        vector
            .inner
            .stats
            .tcp_download_bytes
            .load(Ordering::Relaxed),
        5
    );
}
