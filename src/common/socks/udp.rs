// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Addressed UDP relay through direct sockets or a SOCKS5 association.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, UdpSocket, lookup_host};

use crate::common::DialPolicy;
use crate::protocol::{
    TARGET_MAX_ENCODED_LEN, Target, UDP_PACKET_MAX, decode_target, encode_target_into,
};
use crate::transport::get_udp_buffer;

use super::protocol::{unwrap_socks_datagram, wrap_socks_datagram};

pub(crate) enum OutboundUdpSocket {
    Direct(DirectUdpSocket),
    Socks(SocksUdpAssociation),
}

impl OutboundUdpSocket {
    pub(crate) async fn send(&self, datagram: &[u8], scratch: &mut Vec<u8>) -> bool {
        if datagram.len() > UDP_PACKET_MAX {
            return false;
        }
        let Ok((address, offset)) = decode_target(datagram) else {
            return false;
        };
        match self {
            Self::Direct(socket) => socket.send(address, &datagram[offset..]).await,
            Self::Socks(association) => {
                wrap_socks_datagram(scratch, datagram);
                matches!(association.socket.send(scratch).await, Ok(size) if size == scratch.len())
            }
        }
    }

    pub(crate) async fn recv_into(&self, output: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Direct(socket) => socket.recv_into(output).await,
            Self::Socks(association) => loop {
                association.readable().await?;
                let mut buffer = get_udp_buffer();
                let size = match association.socket.try_recv(&mut buffer) {
                    Ok(size) => size,
                    Err(error) if udp_packet_error(&error) => continue,
                    Err(error) => return Err(error.into()),
                };
                if let Some(datagram) = unwrap_socks_datagram(&buffer[..size]) {
                    output.clear();
                    output.extend_from_slice(datagram);
                    return Ok(());
                }
            },
        }
    }
}

pub(crate) struct DirectUdpSocket {
    v4: Option<DirectFamily>,
    v6: Option<DirectFamily>,
    timeout: Duration,
}

struct DirectFamily {
    socket: UdpSocket,
    failed: AtomicBool,
}

impl DirectUdpSocket {
    pub(super) fn bind(policy: &DialPolicy, timeout: Duration) -> Result<Self> {
        let bind = |wildcard| {
            if !policy.accepts(wildcard) {
                return Ok(None);
            }
            let address = SocketAddr::new(policy.local_ip(wildcard)?.unwrap_or(wildcard), 0);
            let socket = Socket::new(
                Domain::for_address(address),
                Type::DGRAM,
                Some(Protocol::UDP),
            )?;
            if address.is_ipv6() {
                socket.set_only_v6(true)?;
            }
            socket.set_nonblocking(true)?;
            socket.bind(&address.into())?;
            Ok::<_, anyhow::Error>(Some(DirectFamily {
                socket: UdpSocket::from_std(socket.into())?,
                failed: AtomicBool::new(false),
            }))
        };
        let v4 = bind(Ipv4Addr::UNSPECIFIED.into());
        let v6 = bind(Ipv6Addr::UNSPECIFIED.into());
        if !matches!(v4, Ok(Some(_))) && !matches!(v6, Ok(Some(_))) {
            v4?;
            v6?;
            bail!("no UDP address family available");
        }
        Ok(Self {
            v4: v4.ok().flatten(),
            v6: v6.ok().flatten(),
            timeout,
        })
    }

    async fn send(&self, address: Target, payload: &[u8]) -> bool {
        let send = |address: SocketAddr| async move {
            let socket = match address.ip() {
                IpAddr::V4(_) => &self.v4,
                IpAddr::V6(_) => &self.v6,
            };
            match socket {
                Some(family) if !family.failed.load(Ordering::Relaxed) => {
                    matches!(family.socket.send_to(payload, address).await, Ok(size) if size == payload.len())
                }
                _ => false,
            }
        };
        tokio::time::timeout(self.timeout, async {
            match address {
                Target::Ip(address) => send(address).await,
                Target::Domain { host, port } => {
                    let Ok(addresses) = lookup_host((host.as_str(), port)).await else {
                        return false;
                    };
                    for address in addresses {
                        if send(address).await {
                            return true;
                        }
                    }
                    false
                }
            }
        })
        .await
        .unwrap_or(false)
    }

    async fn recv_into(&self, output: &mut Vec<u8>) -> Result<()> {
        async fn readable(socket: Option<&DirectFamily>) -> io::Result<()> {
            match socket {
                Some(family) => family.socket.readable().await,
                None => std::future::pending().await,
            }
        }
        let mut v4 = self
            .v4
            .as_ref()
            .filter(|family| !family.failed.load(Ordering::Relaxed));
        let mut v6 = self
            .v6
            .as_ref()
            .filter(|family| !family.failed.load(Ordering::Relaxed));
        loop {
            let (socket, ready) = tokio::select! {
                ready = readable(v4) => (&mut v4, ready),
                ready = readable(v6) => (&mut v6, ready),
            };
            let result = ready.and_then(|()| {
                let mut buffer = get_udp_buffer();
                let (size, source) = socket
                    .expect("readable socket")
                    .socket
                    .try_recv_from(&mut buffer)?;
                Ok((buffer, size, source))
            });
            let (buffer, size, source) = match result {
                Ok(received) => received,
                Err(error) if udp_packet_error(&error) => continue,
                Err(error) => {
                    socket
                        .take()
                        .expect("selected UDP socket")
                        .failed
                        .store(true, Ordering::Relaxed);
                    if v4.is_none() && v6.is_none() {
                        return Err(error.into());
                    }
                    continue;
                }
            };
            let mut address = [0; TARGET_MAX_ENCODED_LEN];
            let Ok(offset) =
                Target::ip(source).and_then(|source| encode_target_into(&source, &mut address))
            else {
                continue;
            };
            if offset + size <= UDP_PACKET_MAX {
                output.clear();
                output.reserve_exact(offset + size);
                output.extend_from_slice(&address[..offset]);
                output.extend_from_slice(&buffer[..size]);
                return Ok(());
            }
        }
    }
}

pub(crate) struct SocksUdpAssociation {
    pub(super) control: TcpStream,
    pub(super) socket: UdpSocket,
}

impl SocksUdpAssociation {
    async fn readable(&self) -> Result<()> {
        loop {
            tokio::select! {
                result = self.socket.readable() => return result.context("failed to poll SOCKS UDP relay"),
                result = self.control.readable() => {
                    result.context("failed to poll SOCKS UDP control connection")?;
                    match self.control.try_read(&mut [0]) {
                        Ok(0) => bail!("SOCKS UDP control connection closed"),
                        Ok(_) => bail!("unexpected SOCKS UDP control data"),
                        Err(error) if error.kind() == ErrorKind::WouldBlock => continue,
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
    }
}

pub(crate) fn udp_packet_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
    )
}

#[cfg(test)]
#[path = "../../tests/common/socks/udp.rs"]
mod tests;

#[cfg(test)]
pub(crate) use tests::{decode_udp_packet, encode_udp_packet_into};
