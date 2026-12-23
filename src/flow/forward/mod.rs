// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared target forwarding for Portal ingress and registered Egress streams.

mod incoming;
mod tcp;
mod udp;

use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::common::{Buffers, Logger, OutboundDialer, RateLimiter, rate_limit_bytes_per_second};
use crate::flow::registered::EgressRegistry;
use crate::protocol::{FlowKind, SetupResult};
use crate::telemetry::Stats;

use self::incoming::IncomingRequest;

pub(crate) use incoming::Incoming;

pub(crate) enum Outlet {
    Network(Arc<OutboundDialer>),
    Egress(Arc<EgressRegistry>),
}

pub(crate) struct Forwarder {
    outbound: Outlet,
    pub(crate) runtime: crate::flow::ForwardRuntimeConfig,
    pub(crate) logger: Logger,
    pub(crate) stats: Arc<Stats>,
    pub(crate) buffers: Buffers,
    rate: Option<Arc<RateLimiter>>,
    pub(crate) flows: Arc<Semaphore>,
    pub(crate) shutdown: CancellationToken,
}

struct ActiveFlow {
    stats: Arc<Stats>,
    udp: bool,
}

impl ActiveFlow {
    fn new(stats: Arc<Stats>, udp: bool) -> Self {
        stats.add_flow(udp);
        Self { stats, udp }
    }
}

impl Drop for ActiveFlow {
    fn drop(&mut self) {
        self.stats.remove_flow(self.udp);
    }
}

impl Forwarder {
    pub(crate) fn new(
        runtime: crate::flow::ForwardRuntimeConfig,
        outbound: Outlet,
        logger: Logger,
        rate_mbps: i32,
        etar_mbps: i32,
    ) -> Arc<Self> {
        Arc::new(Self {
            runtime,
            outbound,
            logger,
            stats: Arc::new(Stats::default()),
            buffers: Buffers::new(runtime.tcp_data_buf_size),
            rate: RateLimiter::new(
                rate_limit_bytes_per_second(rate_mbps) as i64,
                rate_limit_bytes_per_second(etar_mbps) as i64,
            )
            .map(Arc::new),
            flows: Arc::new(Semaphore::new(1024)),
            shutdown: CancellationToken::new(),
        })
    }

    pub(crate) async fn serve(
        self: Arc<Self>,
        incoming: Incoming,
        connection_cancel: CancellationToken,
    ) {
        self.serve_request(incoming, connection_cancel, None).await;
    }

    pub(crate) async fn serve_started(
        self: Arc<Self>,
        incoming: Incoming,
        connection_cancel: CancellationToken,
        kind: FlowKind,
    ) {
        self.serve_request(incoming, connection_cancel, Some(kind))
            .await;
    }

    async fn serve_request(
        self: Arc<Self>,
        mut incoming: Incoming,
        connection_cancel: CancellationToken,
        started: Option<FlowKind>,
    ) {
        let request = tokio::select! {
            _=connection_cancel.cancelled()=>return,
            _=self.shutdown.cancelled()=>return,
            request=tokio::time::timeout(self.runtime.handshake_timeout,incoming.request(started))=>request,
        };
        let request = match request {
            Ok(Ok(Some(request))) => request,
            Ok(Ok(None)) => {
                if matches!(&incoming,Incoming::Quic {send,connection,..} if u64::from(send.id())==0&&!connection.server_initiated)
                {
                    return;
                }
                let _ = incoming.result(SetupResult::InvalidRequest).await;
                return;
            }
            failed => {
                let _ = incoming.result(SetupResult::InvalidRequest).await;
                match failed {
                    Ok(Err(error)) if !crate::flow::is_normal_close(&error) => self
                        .logger
                        .error(format_args!("flow request failed: {error:#}")),
                    Err(error) => self
                        .logger
                        .error(format_args!("flow request timed out: {error:#}")),
                    _ => {}
                }
                return;
            }
        };
        let Ok(_permit) = self.flows.clone().try_acquire_owned() else {
            let _ = incoming.result(SetupResult::FlowLimit).await;
            self.logger
                .error(format_args!("flow resource limit reached"));
            return;
        };
        let result = match request {
            IncomingRequest::Tcp(target) => self.tcp(incoming, &target, connection_cancel).await,
            IncomingRequest::Udp => self.udp(incoming, connection_cancel).await,
        };

        if let Err(error) = result
            && !crate::flow::is_normal_close(&error)
        {
            self.logger
                .error(format_args!("flow forwarding failed: {error:#}"));
        }
    }
}

#[cfg(test)]
#[path = "../../tests/flow/forward/mod.rs"]
mod tests;
