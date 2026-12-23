// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared business flows and forwarding.

mod config;
mod error;
pub(crate) mod forward;
pub(crate) mod registered;
mod setup;
mod tcp;
mod udp;

use std::pin::Pin;
use std::sync::Arc;

use crate::telemetry::Stats;
use crate::transport::{AsyncReadAny, AsyncWriteAny};

pub(crate) use config::ForwardRuntimeConfig;
pub(crate) use error::{OpenFlowError, is_normal_close};
pub(crate) use setup::{read_ready, write_start};
pub(crate) use tcp::{TcpTunnel, wait_connection_closed};
pub(crate) use udp::{ReceivedUdpPacket, UdpTunnel, UdpTunnelReceiver, UdpTunnelSender};

pub(crate) type BoxReader = Pin<Box<dyn AsyncReadAny>>;
pub(crate) type BoxWriter = Pin<Box<dyn AsyncWriteAny>>;

pub(crate) struct ActiveFlow {
    stats: Arc<Stats>,
    udp: bool,
}

impl ActiveFlow {
    pub(crate) fn new(stats: Arc<Stats>, udp: bool) -> Self {
        stats.add_flow(udp);
        Self { stats, udp }
    }
}

impl Drop for ActiveFlow {
    fn drop(&mut self) {
        self.stats.remove_flow(self.udp);
    }
}
