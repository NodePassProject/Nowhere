// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Forwarder construction and preservation of target setup errors.

use std::future::{Future, poll_fn};
use std::task::Poll;

use crate::common::DialPolicy;
use crate::flow::TcpTunnelGuard;
use crate::protocol::Target;

use super::*;

#[tokio::test]
async fn failed_rejection_write_preserves_the_original_tcp_and_udp_error() {
    let target = Target::ip("127.0.0.1:80".parse().unwrap()).unwrap();
    for udp in [false, true] {
        let portal_url = if udp {
            "portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000?dial=192.0.2.254"
        } else {
            "portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000?dial=::1"
        };
        let portal = crate::Portal::new(url::Url::parse(portal_url).unwrap(), Logger).unwrap();
        let (reader, _peer) = tokio::io::duplex(16);
        let (writer, disconnected) = tokio::io::duplex(16);
        drop(disconnected);
        let incoming = Incoming::Tls {
            reader: Box::pin(reader),
            writer: Box::pin(writer),
            guard: TcpTunnelGuard { _flow: None },
        };
        let forward = portal.test_forward();
        let error = if udp {
            forward.udp(incoming, CancellationToken::new()).await
        } else {
            forward
                .tcp(incoming, &target, CancellationToken::new())
                .await
        }
        .unwrap_err();
        if udp {
            assert!(error.downcast_ref::<std::io::Error>().is_some());
        } else {
            assert_eq!(
                error.to_string(),
                "target address family conflicts with dial"
            );
        }
    }
}

#[tokio::test]
async fn forwarding_resources_are_instance_local_and_rate_directions_are_preserved() {
    let make = |rate, etar| {
        let runtime =
            crate::flow::ForwardRuntimeConfig::from_env(std::time::Duration::from_secs(2)).unwrap();
        Forwarder::new(
            runtime,
            Outlet::Network(Arc::new(OutboundDialer::new(DialPolicy::default(), None))),
            Logger,
            rate,
            etar,
        )
    };
    let upload = make(1, 0);
    let download = make(0, 1);
    let unlimited = make(0, 0);
    assert_eq!(upload.flows.available_permits(), 1024);
    assert_eq!(
        upload.buffers.get_tcp_buffer().len(),
        upload.runtime.tcp_data_buf_size
    );
    assert!(!Arc::ptr_eq(&upload.stats, &download.stats));
    assert!(!Arc::ptr_eq(&upload.flows, &download.flows));
    assert!(unlimited.rate.is_none());
    let permit = upload.flows.clone().try_acquire_owned().unwrap();
    assert_eq!(upload.flows.available_permits(), 1023);
    assert_eq!(download.flows.available_permits(), 1024);
    drop(permit);
    upload.shutdown.cancel();
    assert!(!download.shutdown.is_cancelled());
    let upload_rate = upload.rate.as_ref().unwrap();
    let download_rate = download.rate.as_ref().unwrap();
    let a = upload_rate.wait_read(125_000);
    let b = upload_rate.wait_write(125_000);
    let c = download_rate.wait_read(125_000);
    let d = download_rate.wait_write(125_000);
    tokio::pin!(a, b, c, d);
    poll_fn(|cx| {
        assert!(a.as_mut().poll(cx).is_pending());
        assert!(b.as_mut().poll(cx).is_ready());
        assert!(c.as_mut().poll(cx).is_ready());
        assert!(d.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
}
