// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! SOCKS5 UDP association routing and relay.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{Result, anyhow};
use bytes::{Bytes, BytesMut};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::common::{
    BudgetedDatagram, REPLY_CONNECTION_NOT_ALLOWED, REPLY_SUCCEEDED, SocksAddress,
    reserve_udp_budget, udp_idle_timeout, udp_packet_error, unwrap_socks_datagram,
    wrap_socks_datagram, write_reply,
};
use crate::protocol::UDP_HEADER_LEN;
use crate::transport::get_udp_buffer;
use crate::vector::VectorInner;
use crate::vector::config::CarrierMode;
use crate::vector::udp_flow::{ReceivedUdpPacket, UdpTunnel, open_udp};

pub(super) async fn run_udp_association(
    vector: Arc<VectorInner>,
    mut control: TcpStream,
    control_peer: SocketAddr,
    requested: SocksAddress,
    shutdown: CancellationToken,
) -> Result<()> {
    let requested_port = validate_udp_source_request(&requested, control_peer.ip());
    let requested_port = match requested_port {
        Ok(port) => port,
        Err(error) => {
            let _ = write_reply(
                &mut control,
                REPLY_CONNECTION_NOT_ALLOWED,
                &SocksAddress::unspecified(),
            )
            .await;
            return Err(error);
        }
    };
    let local_ip = control.local_addr()?.ip();
    let bind = SocketAddr::new(
        if local_ip.is_unspecified() {
            match control_peer.ip() {
                IpAddr::V4(_) => IpAddr::from([0, 0, 0, 0]),
                IpAddr::V6(_) => IpAddr::from([0u16; 8]),
            }
        } else {
            local_ip
        },
        0,
    );
    let udp = UdpSocket::bind(bind).await?;
    let mut advertised = udp.local_addr()?;
    if advertised.ip().is_unspecified() && !local_ip.is_unspecified() {
        advertised.set_ip(local_ip);
    }
    write_reply(&mut control, REPLY_SUCCEEDED, &SocksAddress::Ip(advertised)).await?;

    let mut endpoint = requested_port.map(|port| SocketAddr::new(control_peer.ip(), port));
    let relay = async {
        loop {
            let (first, source) =
                read_local(&vector, &udp, &mut endpoint, control_peer.ip()).await?;
            let mut tunnel = match open_udp(vector.client.clone()).await {
                Ok(tunnel) => tunnel,
                Err(error) => {
                    let error = anyhow::Error::new(error);
                    if !crate::common::is_normal_close(&error) {
                        vector
                            .logger
                            .error(format_args!("udp setup failed: {error:#}"));
                    }
                    continue;
                }
            };
            let result = relay_udp(&vector, &udp, source, &mut tunnel, first).await;
            tunnel.close().await;
            if let Err(error) = result
                && !crate::common::is_normal_close(&error)
            {
                vector
                    .logger
                    .error(format_args!("udp forwarding failed: {error:#}"));
            }
        }
    };

    let mut control_byte = [0];
    tokio::select! {
        _ = shutdown.cancelled() => Ok(()),
        read = control.read(&mut control_byte) => match read? {
            0 => Ok(()),
            _ => Err(anyhow!("unexpected UDP ASSOCIATE control data")),
        },
        result = relay => result,
    }
}

enum LocalDatagram {
    Stream(BudgetedDatagram),
    Quic(BytesMut, OwnedSemaphorePermit),
}

async fn read_local(
    vector: &VectorInner,
    socket: &UdpSocket,
    endpoint: &mut Option<SocketAddr>,
    peer_ip: IpAddr,
) -> Result<(LocalDatagram, SocketAddr)> {
    loop {
        socket.readable().await?;
        let mut buffer = get_udp_buffer();
        let (size, source) = match socket.try_recv_from(&mut buffer) {
            Ok(received) => received,
            Err(error) if udp_packet_error(&error) => continue,
            Err(error) => return Err(error.into()),
        };
        if source.ip() != peer_ip || endpoint.is_some_and(|expected| expected != source) {
            continue;
        }
        let Some(datagram) = unwrap_socks_datagram(&buffer[..size]) else {
            continue;
        };
        if !accept_udp_source(endpoint, peer_ip, source) {
            continue;
        }
        if let Some(permit) = reserve_udp_budget(vector.local_udp_budget.clone(), datagram.len()) {
            let packet = match vector.client.config.net {
                CarrierMode::Tcp => LocalDatagram::Stream(BudgetedDatagram::new(
                    Bytes::copy_from_slice(datagram),
                    permit,
                )),
                CarrierMode::Udp => {
                    let mut frame = BytesMut::with_capacity(UDP_HEADER_LEN + datagram.len());
                    frame.extend_from_slice(&[0; UDP_HEADER_LEN]);
                    frame.extend_from_slice(datagram);
                    LocalDatagram::Quic(frame, permit)
                }
            };
            return Ok((packet, source));
        }
    }
}

async fn relay_udp(
    vector: &VectorInner,
    socket: &UdpSocket,
    endpoint: SocketAddr,
    tunnel: &mut UdpTunnel,
    first: LocalDatagram,
) -> Result<()> {
    let cancel = tunnel.cancellation();
    let (send, recv) = tunnel.split_mut();
    let activity = tokio::sync::Notify::new();
    let upload = async {
        let mut datagram = first;
        let mut expected = Some(endpoint);
        loop {
            if let Some(rate) = &vector.rate_limiter {
                let len = match &datagram {
                    LocalDatagram::Stream(packet) => packet.payload.len(),
                    LocalDatagram::Quic(frame, _) => frame.len() - UDP_HEADER_LEN,
                };
                rate.wait_read(len as i64).await;
            }
            let sent = match datagram {
                LocalDatagram::Stream(packet) => send.send(&packet.payload).await?,
                LocalDatagram::Quic(frame, _permit) => send.send_prefixed(frame).await?,
            };
            if sent {
                activity.notify_one();
            }
            (datagram, _) = read_local(vector, socket, &mut expected, endpoint.ip()).await?;
        }
    };
    let download = async {
        let mut inbound = Vec::new();
        let mut packet = Vec::new();
        while let Some(datagram) = recv.recv_into_with_prefix(&mut inbound, 3).await? {
            if let Some(rate) = &vector.rate_limiter {
                rate.wait_write(datagram.len() as i64).await;
            }
            let reply = match &datagram {
                ReceivedUdpPacket::Buffered(range) => {
                    inbound[..range.start].fill(0);
                    &inbound[..range.end]
                }
                ReceivedUdpPacket::Owned(bytes) => {
                    wrap_socks_datagram(&mut packet, &bytes.payload);
                    &packet
                }
            };
            if socket.send_to(reply, endpoint).await.is_ok() {
                activity.notify_one();
            }
        }
        Ok(())
    };
    tokio::pin!(upload, download);
    let timeout = udp_idle_timeout();
    let idle = tokio::time::sleep(timeout);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = &mut idle => return Ok(()),
            result = &mut upload => return result,
            result = &mut download => return result,
            _ = activity.notified() => idle.as_mut().reset(Instant::now() + timeout),
        }
    }
}

pub(super) fn validate_udp_source_request(
    requested: &SocksAddress,
    peer_ip: IpAddr,
) -> Result<Option<u16>> {
    match requested {
        SocksAddress::Ip(address) => {
            if !address.ip().is_unspecified() && address.ip() != peer_ip {
                return Err(anyhow!("UDP source IP differs from control peer"));
            }
            Ok((address.port() != 0).then_some(address.port()))
        }
        SocksAddress::Domain(_, _) => Err(anyhow!("domain UDP source constraint unsupported")),
    }
}

pub(super) fn accept_udp_source(
    endpoint: &mut Option<SocketAddr>,
    peer_ip: IpAddr,
    source: SocketAddr,
) -> bool {
    if source.ip() != peer_ip {
        return false;
    }
    *endpoint.get_or_insert(source) == source
}

#[cfg(test)]
#[path = "../../tests/vector/socks/udp.rs"]
mod tests;
