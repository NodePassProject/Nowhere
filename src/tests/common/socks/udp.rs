// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Unconnected sockets, addressed packet delivery, and SOCKS UDP validation.

use anyhow::{Result, anyhow};
use tokio::net::TcpListener;

use crate::common::SocksAddress;
use crate::protocol::test_support::{addressed_datagram, encode_target};

use super::*;

pub(crate) fn decode_udp_packet(packet: &[u8]) -> Result<(SocksAddress, &[u8])> {
    let body =
        unwrap_socks_datagram(packet).ok_or_else(|| anyhow!("invalid SOCKS UDP datagram"))?;
    let (target, offset) = decode_target(body)?;
    Ok((SocksAddress::from_target(&target), &body[offset..]))
}

pub(crate) fn encode_udp_packet_into(
    packet: &mut Vec<u8>,
    address: &SocksAddress,
    payload: &[u8],
) -> Result<()> {
    let target = match address {
        SocksAddress::Ip(address) => Target::ip(*address)?,
        SocksAddress::Domain(host, port) => Target::domain(host, *port)?,
    };
    let mut body = encode_target(&target)?;
    body.extend_from_slice(payload);
    wrap_socks_datagram(packet, &body);
    Ok(())
}

#[tokio::test]
async fn direct_socket_shares_source_port_and_reports_actual_reply_source() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = OutboundUdpSocket::Direct(
            DirectUdpSocket::bind(&"127.0.0.1".into(), Duration::from_secs(1)).unwrap(),
        );
        let mut state = UdpSendState::default();
        let mut source = None;
        for peer in [&first, &second] {
            let target = Target::ip(peer.local_addr().unwrap()).unwrap();
            let packet = addressed_datagram(&target, b"");
            assert!(socket.send(&packet, &mut state).await);
            let (size, actual) = peer.recv_from(&mut [0; 16]).await.unwrap();
            assert_eq!(size, 0);
            assert_eq!(*source.get_or_insert(actual), actual);
        }

        assert!(!socket.send(&[0xff], &mut state).await);
        let third = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        third.send_to(b"reply", source.unwrap()).await.unwrap();
        let mut output = Vec::new();
        socket.recv_into(&mut output).await.unwrap();
        assert_eq!(
            output,
            addressed_datagram(&Target::Ip(third.local_addr().unwrap()), b"reply"),
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn socks_malformed_packet_is_local_and_domain_reply_stays_addressed() {
    tokio::time::timeout(Duration::from_secs(2), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_control_peer, _) = listener.accept().await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(relay.local_addr().unwrap()).await.unwrap();
        relay.connect(socket.local_addr().unwrap()).await.unwrap();
        let socket = OutboundUdpSocket::Socks(SocksUdpAssociation {
            control: client,
            socket,
        });
        relay.send(&[0, 0, 0]).await.unwrap();
        relay.send(&[0, 0, 0, 1, 1, 1, 1, 1, 0, 0]).await.unwrap();
        let body = addressed_datagram(&Target::domain("sender.test", 53).unwrap(), b"");
        let mut frame = Vec::new();
        wrap_socks_datagram(&mut frame, &body);
        relay.send(&frame).await.unwrap();
        let mut received = Vec::new();
        socket.recv_into(&mut received).await.unwrap();
        assert_eq!(received, body);
    })
    .await
    .unwrap();
}
