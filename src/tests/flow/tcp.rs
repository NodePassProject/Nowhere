// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! TCP tunnel active flow ownership and split lifetime.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::telemetry::Stats;

use super::*;

#[tokio::test]
async fn active_count_survives_half_close_and_split_until_owner_drop() {
    let stats = Arc::new(Stats::default());
    let mut tunnel = TcpTunnel::new(
        Box::pin(tokio::io::empty()),
        Box::pin(tokio::io::sink()),
        Carrier::TlsTcp,
        Some(ActiveFlow::new(stats.clone(), false)),
        None,
    );
    assert_eq!(stats.tcp_active.load(Ordering::Relaxed), 1);
    tunnel.shutdown().await.unwrap();
    assert_eq!(stats.tcp_active.load(Ordering::Relaxed), 1);
    let (reader, writer, active, connection) = tunnel.into_parts();
    drop((reader, writer, connection));
    assert_eq!(stats.tcp_active.load(Ordering::Relaxed), 1);
    drop(active);
    assert_eq!(stats.tcp_active.load(Ordering::Relaxed), 0);
    assert_eq!(stats.udp_active.load(Ordering::Relaxed), 0);
}
