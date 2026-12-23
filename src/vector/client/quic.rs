// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Authenticated QUIC connection setup, first flows, and connection reuse.

use std::sync::Arc;

use anyhow::anyhow;
use tokio::time::{Instant, timeout, timeout_at};

use crate::protocol::AUTH_EXPORTER_LABEL as EXPORTER_LABEL;
use crate::protocol::{
    AuthTransport, FlowRequest, SetupResult, encode_auth_frame, encode_flow_request_into,
};
use crate::transport::{QuicConnection, connect_quic};

use super::{OpenFlowError, PortalClient, QuicFlow};

struct ConnectionAttempt(Option<Arc<QuicConnection>>);

impl Drop for ConnectionAttempt {
    fn drop(&mut self) {
        if let Some(q) = &self.0 {
            q.close();
        }
    }
}

impl PortalClient {
    pub(super) async fn open_quic_flow(
        &self,
        request: FlowRequest<'_>,
    ) -> std::result::Result<QuicFlow, OpenFlowError> {
        let deadline = Instant::now() + self.flow_setup_timeout;
        tokio::select! {
            biased;
            _ = self.shutdown.cancelled() => Err(OpenFlowError::Cancelled),
            result = timeout_at(deadline, self.open_quic_flow_inner(request)) => {
                result.map_err(|error| OpenFlowError::Transport(error.into()))?
            },
        }
    }

    async fn open_quic_flow_inner(
        &self,
        request: FlowRequest<'_>,
    ) -> std::result::Result<QuicFlow, OpenFlowError> {
        let mut state = self.quic.lock().await;
        if let Some(q) = state
            .as_ref()
            .filter(|(_, q)| {
                q.connection.close_reason().is_none()
                    && !q.cancel.is_cancelled()
                    && !q.draining.is_cancelled()
            })
            .map(|(_, q)| q.clone())
        {
            drop(state);
            let (flow, result) = self.start_quic_flow(&q, request, None).await?;
            return ready_quic_flow(flow, result);
        }
        let (endpoint, connection) = connect_quic(&self.config, &self.tls)
            .await
            .map_err(OpenFlowError::Transport)?;
        let mut exporter = [0; 32];
        connection
            .export_keying_material(&mut exporter, EXPORTER_LABEL, b"")
            .map_err(|e| OpenFlowError::Transport(anyhow!("exporter failed: {e:?}")))?;
        let auth = encode_auth_frame(self.credentials.vector_key, AuthTransport::Quic, &exporter);
        let q = QuicConnection::new(connection, false, self.udp_queue_bytes);
        let mut attempt = ConnectionAttempt(Some(q.clone()));
        let (flow, result) = self.start_quic_flow(&q, request, Some(auth)).await?;
        let limits =
            crate::transport::transport_flow_control().map_err(OpenFlowError::Transport)?;
        q.connection
            .set_receive_window(limits.connection_receive_window.into());
        let monitor = q.clone();
        tokio::spawn(async move {
            if monitor.connection.accept_bi().await.is_ok() {
                monitor
                    .connection
                    .close(1u32.into(), b"role direction violation");
            }
        });
        *state = Some((endpoint, q));
        attempt.0 = None;
        ready_quic_flow(flow, result)
    }

    async fn start_quic_flow(
        &self,
        q: &Arc<QuicConnection>,
        request: FlowRequest<'_>,
        auth: Option<[u8; 16]>,
    ) -> std::result::Result<(QuicFlow, SetupResult), OpenFlowError> {
        let (mut send, mut recv) = timeout(self.config.handshake_timeout, q.connection.open_bi())
            .await
            .map_err(|e| OpenFlowError::Transport(e.into()))?
            .map_err(|e| OpenFlowError::Transport(e.into()))?;
        let id = q
            .flow_id(u64::from(send.id()))
            .map_err(OpenFlowError::Protocol)?;
        let udp = if matches!(request, FlowRequest::Udp) {
            Some(q.register(id).map_err(OpenFlowError::Transport)?)
        } else {
            None
        };
        let mut bytes = [0; crate::protocol::TARGET_MAX_ENCODED_LEN + 17];
        let prefix = if let Some(auth) = auth {
            bytes[..16].copy_from_slice(&auth);
            16
        } else {
            0
        };
        let size = encode_flow_request_into(request, &mut bytes[prefix..])
            .map_err(OpenFlowError::Protocol)?;
        send.write_all(&bytes[..prefix + size])
            .await
            .map_err(|e| OpenFlowError::Transport(e.into()))?;
        let result = crate::protocol::read_setup_result(&mut recv)
            .await
            .map_err(OpenFlowError::Protocol)?;
        Ok((
            QuicFlow {
                send,
                recv,
                udp,
                connection: q.connection.clone(),
            },
            result,
        ))
    }
}

fn ready_quic_flow(
    flow: QuicFlow,
    result: SetupResult,
) -> std::result::Result<QuicFlow, OpenFlowError> {
    if result == SetupResult::Ready {
        Ok(flow)
    } else {
        Err(OpenFlowError::Setup(result))
    }
}
