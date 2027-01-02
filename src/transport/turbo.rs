// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Local QUIC UDP transmission duplication.

use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

pub(crate) fn parse_turbo(query: &HashMap<String, String>) -> anyhow::Result<bool> {
    match query.get("turbo").map(String::as_str) {
        None | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(_) => anyhow::bail!("turbo must be 0 or 1"),
    }
}

pub(crate) fn turbo_query(quic: bool, enabled: bool) -> &'static str {
    match (quic, enabled) {
        (false, _) => "",
        (true, false) => "&turbo=0",
        (true, true) => "&turbo=1",
    }
}

pub(crate) fn wrap_turbo_udp_socket(
    inner: Arc<dyn AsyncUdpSocket>,
    enabled: bool,
) -> Arc<dyn AsyncUdpSocket> {
    if enabled {
        Arc::new(TurboUdpSocket { inner })
    } else {
        inner
    }
}

#[derive(Debug)]
struct TurboUdpSocket {
    inner: Arc<dyn AsyncUdpSocket>,
}

impl AsyncUdpSocket for TurboUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)?;
        let _ = self.inner.try_send(transmit);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
#[path = "../tests/transport/turbo.rs"]
mod tests;
