// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Vector client state, TLS flow setup, and bounded connection shutdown.

mod ember;
mod quic;

use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use tokio::time::{Instant, error::Elapsed, timeout_at};
use tokio_util::sync::CancellationToken;

use crate::protocol::{
    AuthTransport, Credentials, FlowRequest, SetupResult, Target, encode_auth_frame,
};
use crate::telemetry::Stats;
use crate::transport::QuicConnection;

use self::ember::Ember;
use crate::flow::{
    BoxReader, BoxWriter, FlowGuard, OpenFlowError, TcpTunnel, TcpTunnelGuard, UdpTunnel,
    read_ready, write_start,
};
use crate::transport::{CarrierMode, ClientTls, PortalClientConfig};

type TlsFlow = (BoxReader, BoxWriter, TcpTunnelGuard);

pub(crate) struct PortalClient {
    pub(crate) config: PortalClientConfig,
    pub(crate) stats: Arc<Stats>,
    pub(super) account_stats: bool,
    credentials: Credentials,
    tls: ClientTls,
    flow_setup_timeout: Duration,
    udp_queue_bytes: usize,
    quic: Mutex<Option<(quinn::Endpoint, Arc<QuicConnection>)>>,
    ember: Option<Ember>,
    pub(super) shutdown: CancellationToken,
}

pub(crate) struct QuicFlow {
    pub(crate) send: quinn::SendStream,
    pub(crate) recv: quinn::RecvStream,
    pub(crate) connection: quinn::Connection,
    pub(crate) udp: Option<(
        crate::transport::UdpRoute,
        tokio::sync::mpsc::Receiver<crate::common::BudgetedDatagram>,
    )>,
}

impl PortalClient {
    pub(crate) fn new(
        config: PortalClientConfig,
        credentials: &Credentials,
        udp_queue_bytes: usize,
        stats: Arc<Stats>,
        account_stats: bool,
        shutdown: CancellationToken,
    ) -> Result<Arc<Self>> {
        crate::common::validate_timeout_env()?;
        let tls = ClientTls::new(&config)?;
        Ok(Arc::new(Self {
            config,
            stats,
            account_stats,
            credentials: credentials.clone(),
            tls,
            flow_setup_timeout: crate::common::flow_setup_timeout(),
            udp_queue_bytes,
            quic: Mutex::new(None),
            ember: None,
            shutdown,
        }))
    }

    pub(crate) fn for_service(
        config: PortalClientConfig,
        credentials: &Credentials,
        udp_queue_bytes: usize,
        stats: Arc<Stats>,
        shutdown: CancellationToken,
    ) -> Result<Arc<Self>> {
        let mut client = Self::new(config, credentials, udp_queue_bytes, stats, true, shutdown)?;
        if client.config.net == CarrierMode::Tcp {
            Arc::get_mut(&mut client).expect("new client").ember = Some(Ember::default());
        }
        Ok(client)
    }

    pub(crate) async fn open_tcp(
        self: &Arc<Self>,
        target: &Target,
    ) -> std::result::Result<TcpTunnel, OpenFlowError> {
        let (reader, writer, mut guard, connection) = if self.config.net == CarrierMode::Tcp {
            let (reader, writer, guard) = self.open_tls_flow(FlowRequest::Tcp(target)).await?;
            (reader, writer, guard, None)
        } else {
            let flow = self.open_quic_flow(FlowRequest::Tcp(target)).await?;
            (
                Box::pin(flow.recv) as BoxReader,
                Box::pin(flow.send) as BoxWriter,
                TcpTunnelGuard { _flow: None },
                Some(flow.connection),
            )
        };
        if self.account_stats {
            self.stats.add_flow(false);
            guard._flow = Some(FlowGuard::new(self.stats.clone(), false));
        }
        Ok(TcpTunnel::new(
            reader,
            writer,
            self.config.net.carrier(),
            guard,
            connection,
        ))
    }

    pub(super) async fn open_tls_flow(
        &self,
        request: FlowRequest<'_>,
    ) -> std::result::Result<TlsFlow, OpenFlowError> {
        let deadline = Instant::now() + self.flow_setup_timeout;
        let mut claimed = None;
        let setup = async {
            let mut demand = self.ember.as_ref();
            if let Some(ember) = demand
                && let Some((stream, publication)) = ember.claim().await
            {
                claimed = Some((ember, publication));
                match self.start_tls_flow(stream, request, demand.take()).await {
                    Err(OpenFlowError::Setup(SetupResult::InvalidRequest)) => claimed = None,
                    result => return result,
                }
            }
            let stream = self
                .open_tls_stream()
                .await
                .map_err(OpenFlowError::Transport)?;
            self.start_tls_flow(stream, request, demand).await
        };
        let result = tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => return Err(OpenFlowError::Cancelled),
            result = tls_setup_until(deadline, setup) => {
                result.unwrap_or_else(|error| Err(OpenFlowError::Transport(error.into())))
            },
        };
        if let Some((ember, publication)) = claimed {
            match &result {
                Err(OpenFlowError::Transport(_)) => ember.invalidate(publication),
                Err(OpenFlowError::Protocol(error)) if error.is::<std::io::Error>() => {
                    ember.invalidate(publication)
                }
                _ => {}
            }
        }
        result
    }

    async fn start_tls_flow(
        &self,
        (mut reader, mut writer, guard): TlsFlow,
        request: FlowRequest<'_>,
        demand: Option<&Ember>,
    ) -> std::result::Result<TlsFlow, OpenFlowError> {
        write_start(&mut writer, request)
            .await
            .map_err(OpenFlowError::Protocol)?;
        if let Some(ember) = demand {
            ember.refill(self);
        }
        read_ready(&mut reader).await?;
        Ok((reader, writer, guard))
    }

    async fn open_tls_stream(&self) -> Result<TlsFlow> {
        if self.shutdown.is_cancelled() {
            bail!("client shutting down");
        }
        connect_tls(&self.config, &self.tls, self.credentials.vector_key).await
    }

    pub(crate) async fn close(&self, deadline: Instant) {
        self.shutdown.cancel();
        if let Some(ember) = &self.ember {
            ember.close(deadline).await;
        }
        let Ok(mut state) = tokio::time::timeout_at(deadline, self.quic.lock()).await else {
            return;
        };
        let cached = state.take();
        drop(state);
        if let Some((endpoint, q)) = cached {
            q.close();
            let _ = tokio::time::timeout_at(deadline, endpoint.wait_idle()).await;
        }
    }
}

async fn tls_setup_until<T>(
    deadline: Instant,
    setup: impl Future<Output = T>,
) -> std::result::Result<T, Elapsed> {
    tokio::pin!(setup);
    timeout_at(
        deadline,
        poll_fn(|cx| {
            if Instant::now() >= deadline {
                Poll::Pending
            } else {
                setup.as_mut().poll(cx)
            }
        }),
    )
    .await
}

async fn connect_tls(
    config: &PortalClientConfig,
    tls: &ClientTls,
    key: [u8; 32],
) -> Result<TlsFlow> {
    let endpoint = config.tcp_endpoint().context("TLS endpoint missing")?;
    let (stream, exporter) = tls
        .connect_tcp(
            &config.remote.carrier_addr(endpoint),
            &config.dial_policy,
            endpoint.family,
        )
        .await?;
    let (reader, mut writer) = tokio::io::split(stream);
    writer
        .write_all(&encode_auth_frame(key, AuthTransport::TlsTcp, &exporter))
        .await?;
    Ok((
        Box::pin(reader),
        Box::pin(writer),
        TcpTunnelGuard { _flow: None },
    ))
}

pub(crate) async fn open_udp(
    client: Arc<PortalClient>,
) -> std::result::Result<UdpTunnel, OpenFlowError> {
    if client.config.net == crate::transport::CarrierMode::Tcp {
        let (reader, writer, guard) = client.open_tls_flow(FlowRequest::Udp).await?;
        Ok(UdpTunnel::stream(
            reader,
            writer,
            guard,
            client.stats.clone(),
            client.account_stats,
            client.config.handshake_timeout,
        ))
    } else {
        let flow = client.open_quic_flow(FlowRequest::Udp).await?;
        let (route, datagrams) = flow.udp.expect("UDP Flow route");
        let tunnel = UdpTunnel::quic(
            route,
            datagrams,
            flow.send,
            flow.recv,
            client.stats.clone(),
            client.account_stats,
        );
        tunnel.activate();
        Ok(tunnel)
    }
}

#[cfg(test)]
#[path = "../../tests/vector/client/mod.rs"]
mod tests;
