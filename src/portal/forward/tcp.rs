// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! TCP target dialing, Egress bridging, half-close relay, and traffic accounting.

use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::portal::egress;
use crate::protocol::{SetupResult, Target};
use crate::vector::TcpTunnel;

use super::{ActiveFlow, Forwarder, Incoming, Outlet};

enum TcpTarget {
    Network(TcpStream),
    Egress(TcpTunnel),
}

impl Forwarder {
    pub(super) async fn tcp(
        &self,
        mut incoming: Incoming,
        target: &Target,
        cancel: CancellationToken,
    ) -> Result<()> {
        let dial = async {
            match &self.outbound {
                Outlet::Network(dialer) => dialer
                    .dial_tcp_target(target, self.runtime.tcp_dial_timeout)
                    .await
                    .map(TcpTarget::Network),
                Outlet::Egress(registry) => {
                    let tunnel = tokio::time::timeout(
                        crate::common::flow_setup_timeout(),
                        egress::open_tcp(registry, target),
                    )
                    .await
                    .context("Egress TCP setup timeout")??;
                    Ok(TcpTarget::Egress(tunnel))
                }
            }
        };
        let dialed = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = self.shutdown.cancelled() => return Ok(()),
            closed = incoming.closed() => { closed?; return Ok(()); },
            result = dial => result,
        };
        let target = match dialed {
            Ok(parts) => parts,
            Err(error) => {
                let _ = incoming
                    .result(
                        error
                            .downcast_ref::<crate::vector::OpenFlowError>()
                            .and_then(|e| e.setup_result())
                            .unwrap_or(SetupResult::DialFailed),
                    )
                    .await;
                return Err(error);
            }
        };
        match target {
            TcpTarget::Network(mut stream) => {
                let (mut reader, mut writer) = stream.split();
                self.relay_tcp(incoming, &mut reader, &mut writer, &None, cancel)
                    .await
            }
            TcpTarget::Egress(tunnel) => {
                let (mut reader, mut writer, _guard, connection) = tunnel.into_parts();
                self.relay_tcp(incoming, &mut reader, &mut writer, &connection, cancel)
                    .await
            }
        }
    }

    async fn relay_tcp(
        &self,
        mut incoming: Incoming,
        target_read: &mut (impl AsyncRead + Unpin),
        target_write: &mut (impl AsyncWrite + Unpin),
        target_connection: &Option<quinn::Connection>,
        cancel: CancellationToken,
    ) -> Result<()> {
        tokio::select! {
            _ = crate::vector::wait_connection_closed(target_connection) => return Ok(()),
            result = incoming.result(SetupResult::Ready) => result?,
        }
        let _active = ActiveFlow::new(self.stats.clone(), false);
        let (mut client_read, mut client_write, _client_guard) = incoming.into_tcp();
        let upload = async {
            let mut buffer = self.buffers.get_tcp_buffer();
            loop {
                let n =
                    crate::transport::read_with_flush(client_read.read(&mut buffer), target_write)
                        .await?;
                if n == 0 {
                    drop(buffer);
                    target_write.shutdown().await?;
                    return Ok::<_, anyhow::Error>(());
                }
                if let Some(rate) = &self.rate {
                    rate.wait_read(n as i64).await;
                }
                target_write.write_all(&buffer[..n]).await?;
                self.stats
                    .tcp_upload_bytes
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        };
        let download = async {
            let mut buffer = self.buffers.get_tcp_buffer();
            loop {
                let n = crate::transport::read_with_flush(
                    target_read.read(&mut buffer),
                    &mut client_write,
                )
                .await?;
                if n == 0 {
                    drop(buffer);
                    client_write.shutdown().await?;
                    return Ok::<_, anyhow::Error>(());
                }
                if let Some(rate) = &self.rate {
                    rate.wait_write(n as i64).await;
                }
                client_write.write_all(&buffer[..n]).await?;
                self.stats
                    .tcp_download_bytes
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        };
        tokio::pin!(upload);
        tokio::pin!(download);
        tokio::select! {
            _ = cancel.cancelled() => Ok(()),
            _ = self.shutdown.cancelled() => Ok(()),
            _ = crate::vector::wait_connection_closed(target_connection) => Ok(()),
            result = async {
                tokio::select! {
                    result = &mut upload => {
                        result?;
                        tokio::time::timeout(self.runtime.tcp_read_timeout, &mut download)
                            .await.context("TCP half-close timeout")?
                    },
                    result = &mut download => {
                        result?;
                        tokio::time::timeout(self.runtime.tcp_read_timeout, &mut upload)
                            .await.context("TCP half-close timeout")?
                    },
                }
            } => result,
        }
    }
}

#[cfg(test)]
#[path = "../../tests/portal/forward/tcp.rs"]
mod tests;
