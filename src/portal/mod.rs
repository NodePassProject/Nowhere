// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Portal service configuration and shared listener, forwarding, and Egress state.

mod admission;
mod conn;
mod listener;
mod prehello;
mod replay;
mod runtime;
mod setup;

use std::sync::Arc;

use anyhow::Result;
use tokio::sync::Semaphore;
use url::Url;

use crate::common::Logger;
use crate::flow::forward::Forwarder;
use crate::flow::{ForwardRuntimeConfig, registered::EgressRegistry};
use crate::protocol::Credentials;
use crate::transport::MorphKeys;

pub struct Portal {
    inner: Arc<PortalInner>,
}

struct PortalInner {
    credentials: Credentials,
    morph_keys: Option<MorphKeys>,
    turbo: bool,
    prelude_replay: Option<replay::ReplayProtection>,
    tcp_bind_addrs: Vec<std::net::SocketAddr>,
    udp_bind_addrs: Vec<std::net::SocketAddr>,
    allow_tcp_family_degrade: bool,
    allow_udp_family_degrade: bool,
    tls_server_config: Arc<rustls::ServerConfig>,
    quic_server_config: quinn::ServerConfig,
    unauthenticated_admission: Arc<admission::UnauthenticatedAdmission>,
    connection_admission: Arc<Semaphore>,
    forward: Arc<Forwarder>,
    egress_registry: Option<Arc<EgressRegistry>>,
    effective: String,
    runtime: ForwardRuntimeConfig,
}

impl Portal {
    pub fn new(url: Url, logger: Logger) -> Result<Self> {
        Self::new_with_listen_host(url, None, logger)
    }
}

#[cfg(test)]
#[path = "../tests/portal/mod.rs"]
pub(crate) mod tests;
