// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Vector TCP flow setup, SOCKS replies, and bidirectional relay.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::common::{
    REPLY_CONNECTION_NOT_ALLOWED, REPLY_GENERAL_FAILURE, REPLY_HOST_UNREACHABLE,
    REPLY_NETWORK_UNREACHABLE, SocksAddress, tcp_read_timeout,
};
use crate::flow::{OpenFlowError, TcpTunnel, wait_connection_closed};
use crate::protocol::{SetupResult, Target};
use crate::transport::read_with_flush;

use super::{PortalClient, VectorInner};

pub(super) fn to_target(address: SocksAddress) -> Result<Target> {
    match address {
        SocksAddress::Ip(address) => Target::ip(address),
        SocksAddress::Domain(host, port) => Target::domain(host, port),
    }
}

pub(super) fn socks_reply(error: &OpenFlowError) -> u8 {
    match error {
        OpenFlowError::Cancelled => REPLY_GENERAL_FAILURE,
        OpenFlowError::Setup(SetupResult::InvalidRequest | SetupResult::FlowLimit) => {
            REPLY_CONNECTION_NOT_ALLOWED
        }
        OpenFlowError::Setup(SetupResult::DialFailed) => REPLY_HOST_UNREACHABLE,
        OpenFlowError::Setup(_) => REPLY_GENERAL_FAILURE,
        OpenFlowError::Transport(_) => REPLY_NETWORK_UNREACHABLE,
        OpenFlowError::Protocol(_) => REPLY_GENERAL_FAILURE,
    }
}

pub(crate) async fn open_tcp(
    client: Arc<PortalClient>,
    target: &Target,
) -> std::result::Result<TcpTunnel, OpenFlowError> {
    client.open_tcp(target).await
}

pub(in crate::vector) async fn relay_tcp(
    vector: Arc<VectorInner>,
    mut client: TcpStream,
    mut tunnel: TcpTunnel,
) -> Result<()> {
    {
        let (mut client_read, mut client_write) = client.split();
        let (reader, writer, connection) = tunnel.parts_mut();
        let client_to_portal = async {
            let mut buffer = vector.buffers.get_tcp_buffer();
            loop {
                let read = read_with_flush(client_read.read(&mut buffer), writer).await?;
                if read == 0 {
                    drop(buffer);
                    writer.shutdown().await?;
                    return Ok::<(), anyhow::Error>(());
                }
                if let Some(rate) = &vector.rate_limiter {
                    rate.wait_read(read as i64).await;
                }
                writer.write_all(&buffer[..read]).await?;

                vector
                    .stats
                    .tcp_upload_bytes
                    .fetch_add(read as u64, Ordering::Relaxed);
            }
        };
        let portal_to_client = async {
            let mut buffer = vector.buffers.get_tcp_buffer();
            loop {
                let read = read_with_flush(reader.read(&mut buffer), &mut client_write).await?;
                if read == 0 {
                    drop(buffer);
                    client_write.shutdown().await?;
                    return Ok::<(), anyhow::Error>(());
                }
                if let Some(rate) = &vector.rate_limiter {
                    rate.wait_write(read as i64).await;
                }
                client_write.write_all(&buffer[..read]).await?;

                vector
                    .stats
                    .tcp_download_bytes
                    .fetch_add(read as u64, Ordering::Relaxed);
            }
        };
        tokio::pin!(client_to_portal);
        tokio::pin!(portal_to_client);
        let relay = async {
            tokio::select! {
                result = &mut client_to_portal => match result {
                    Ok(()) => timeout(tcp_read_timeout(), &mut portal_to_client).await.unwrap_or_else(|error| Err(error.into())),
                    Err(error) => Err(error),
                },
                result = &mut portal_to_client => match result {
                    Ok(()) => timeout(tcp_read_timeout(), &mut client_to_portal).await.unwrap_or_else(|error| Err(error.into())),
                    Err(error) => Err(error),
                },
            }
        };
        tokio::select! {
            _ = wait_connection_closed(connection) => Ok(()),
            result = relay => result,
        }
    }
}

#[cfg(test)]
#[path = "../tests/vector/flow.rs"]
mod tests;
