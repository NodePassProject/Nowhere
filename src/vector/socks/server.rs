// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! SOCKS5 TCP listener, CONNECT dispatch, and UDP associations.

#[path = "udp.rs"]
mod udp;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::common::{
    COMMAND_BIND, COMMAND_CONNECT, COMMAND_UDP_ASSOCIATE, REPLY_ADDRESS_NOT_SUPPORTED,
    REPLY_COMMAND_NOT_SUPPORTED, SocksAddress, authenticate, bind_udp_addrs, read_request,
    write_reply,
};

use self::udp::run_udp_association;
use super::super::VectorInner;
use super::super::flow::{open_tcp, relay_tcp, socks_reply, to_target};

const TCP_LISTEN_BACKLOG: i32 = 1024;

pub(in crate::vector) fn listen(host: &str, port: u16) -> Result<Vec<TcpListener>> {
    bind_udp_addrs(host, port)?
        .into_iter()
        .map(listen_one)
        .collect()
}

fn listen_one(address: SocketAddr) -> Result<TcpListener> {
    let socket = if address.is_ipv6() {
        let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_only_v6(true)?;
        socket
    } else {
        Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?
    };
    crate::common::configure_tcp_listener(&socket)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(TCP_LISTEN_BACKLOG)?;
    TcpListener::from_std(std::net::TcpListener::from(socket))
        .with_context(|| format!("vector::socks::listen: failed to listen on {address}"))
}

pub(in crate::vector) async fn serve_listener(
    vector: Arc<VectorInner>,
    listener: TcpListener,
    shutdown: CancellationToken,
) {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let Some(admission) = try_admit_client(&vector) else {
                        drop(stream);
                        continue;
                    };
                    let vector = vector.clone();
                    let shutdown = shutdown.clone();
                    clients.spawn(async move {
                        let _admission = admission;
                        if let Err(error) = handle_client(vector.clone(), stream, peer, shutdown).await && !crate::flow::is_normal_close(&error) {
                            vector.logger.error(format_args!(
                                "socks client failed: {error:#}"
                            ));
                        }
                    });
                }
                Err(error) => {
                    let error: anyhow::Error = error.into();
                    vector.logger.error(format_args!(
                        "socks accept failed: {error:#}"
                    ));
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            },
            Some(_) = clients.join_next(), if !clients.is_empty() => {}
        }
    }
    while clients.join_next().await.is_some() {}
}

fn try_admit_client(vector: &Arc<VectorInner>) -> Option<OwnedSemaphorePermit> {
    vector
        .socks_client_admission
        .clone()
        .try_acquire_owned()
        .ok()
}

async fn handle_client(
    vector: Arc<VectorInner>,
    mut stream: TcpStream,
    peer: SocketAddr,
    shutdown: CancellationToken,
) -> Result<()> {
    let request = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return Ok(()),
        request = tokio::time::timeout(vector.config.handshake_timeout, async {
            let credentials = vector
                .config
                .socks
                .credentials
                .as_ref()
                .map(|value| value.as_pair());
            authenticate(&mut stream, credentials).await?;
            read_request(&mut stream).await
        }) => request,
    };
    let request = match request {
        Ok(Ok(request)) => request,
        Ok(Err(error)) => {
            return Err(error);
        }
        Err(_) => {
            return Err(anyhow!("SOCKS5 handshake timeout"));
        }
    };
    match request.command {
        COMMAND_CONNECT => {
            if request.address.port() == 0 {
                write_reply(
                    &mut stream,
                    REPLY_ADDRESS_NOT_SUPPORTED,
                    &SocksAddress::unspecified(),
                )
                .await?;
                return Ok(());
            }
            let target = to_target(request.address)?;
            let opened = tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    return Ok(());
                }
                opened = open_tcp(vector.client.clone(), &target) => opened,
            };
            match opened {
                Ok(tunnel) => {
                    drop(target);
                    let reply = tunnel.socks_reply();
                    let unspecified = SocksAddress::unspecified();
                    tokio::select! {
                        biased;
                        _ = shutdown.cancelled() => {
                            return Ok(());
                        }
                        _ = crate::vector::wait_connection_closed(&tunnel.connection) => return Ok(()),
                        result = write_reply(
                            &mut stream,
                            reply,
                            &unspecified,
                        ) => {
                            if let Err(error) = result && !crate::flow::is_normal_close(&error) {
                                return Err(error);
                            }
                        },
                    }
                    tokio::select! {
                        result = relay_tcp(vector, stream, tunnel) => result,
                        _ = shutdown.cancelled() => Ok(()),
                    }
                }
                Err(error) => {
                    let _ = write_reply(
                        &mut stream,
                        socks_reply(&error),
                        &SocksAddress::unspecified(),
                    )
                    .await;
                    Err(anyhow::Error::new(error).context(format!("CONNECT {target} failed")))
                }
            }
        }
        COMMAND_UDP_ASSOCIATE => {
            run_udp_association(vector, stream, peer, request.address, shutdown).await
        }
        COMMAND_BIND => {
            write_reply(
                &mut stream,
                REPLY_COMMAND_NOT_SUPPORTED,
                &SocksAddress::unspecified(),
            )
            .await
        }
        _ => {
            write_reply(
                &mut stream,
                REPLY_COMMAND_NOT_SUPPORTED,
                &SocksAddress::unspecified(),
            )
            .await
        }
    }
}

#[cfg(test)]
#[path = "../../tests/vector/socks/server.rs"]
mod tests;
