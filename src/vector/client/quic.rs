// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Authenticated QUIC connection setup, first flows, and connection reuse.

use std::sync::{Arc, Once};

use anyhow::anyhow;
use tokio::time::{Instant, timeout, timeout_at};

use crate::protocol::AUTH_EXPORTER_LABEL as EXPORTER_LABEL;
use crate::protocol::{
    AuthTransport, FlowRequest, SetupResult, encode_auth_frame, encode_flow_request_into,
};
use crate::transport::{QuicConnection, connect_quic};

use super::{OpenFlowError, PortalClient, QuicFlow, QuicSession};

impl QuicSession {
    fn reusable(&self) -> bool {
        self.q.connection.close_reason().is_none()
            && !self.q.cancel.is_cancelled()
            && !self.q.draining.is_cancelled()
    }

    fn confirm(self: &Arc<Self>) {
        self.confirmed.call_once(|| {
            self.q
                .connection
                .set_receive_window(self.receive_window.into());
            let monitor = self.clone();
            tokio::spawn(async move {
                if monitor.q.connection.accept_bi().await.is_ok() {
                    monitor
                        .q
                        .connection
                        .close(1u32.into(), b"role direction violation");
                }
            });
        });
    }
}

impl Drop for QuicSession {
    fn drop(&mut self) {
        if !self.confirmed.is_completed() {
            self.q.close();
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

    pub(super) async fn connect_quic_session(
        &self,
    ) -> Result<(Arc<QuicSession>, [u8; 16]), OpenFlowError> {
        let (endpoint, connection) = connect_quic(&self.config, &self.tls)
            .await
            .map_err(OpenFlowError::Transport)?;
        let mut exporter = [0; 32];
        connection
            .export_keying_material(&mut exporter, EXPORTER_LABEL, b"")
            .map_err(|e| OpenFlowError::Transport(anyhow!("exporter failed: {e:?}")))?;
        let auth = encode_auth_frame(self.credentials.vector_key, AuthTransport::Quic, &exporter);
        let limits =
            crate::transport::transport_flow_control().map_err(OpenFlowError::Transport)?;
        let session = Arc::new(QuicSession {
            endpoint,
            q: QuicConnection::new(connection, false, self.udp_queue_bytes),
            receive_window: limits.connection_receive_window,
            confirmed: Once::new(),
        });
        Ok((session, auth))
    }

    async fn open_quic_flow_inner(
        &self,
        request: FlowRequest<'_>,
    ) -> std::result::Result<QuicFlow, OpenFlowError> {
        let state = self.quic.lock().await;
        let (session, first) = if let Some(session) = state.upgrade().filter(|s| s.reusable()) {
            drop(state);
            (session, None)
        } else {
            let (session, auth) = self.connect_quic_session().await?;
            (session, Some((state, auth)))
        };
        let q = &session.q;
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
        let prefix = if let Some((_, auth)) = &first {
            bytes[..16].copy_from_slice(auth);
            16
        } else {
            0
        };
        let size = encode_flow_request_into(request, &mut bytes[prefix..])
            .map_err(OpenFlowError::Protocol)?;
        send.write_all(&bytes[..prefix + size])
            .await
            .map_err(|e| OpenFlowError::Transport(e.into()))?;
        if let Some((mut state, _)) = first {
            *state = Arc::downgrade(&session);
        }
        let result = crate::protocol::read_setup_result(&mut recv)
            .await
            .map_err(OpenFlowError::Protocol)?;
        session.confirm();
        if result != SetupResult::Ready {
            return Err(OpenFlowError::Setup(result));
        }
        Ok(QuicFlow {
            send,
            recv,
            udp,
            connection: q.connection.clone(),
        })
    }
}
