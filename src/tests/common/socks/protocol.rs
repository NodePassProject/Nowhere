// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! SOCKS5 negotiation and packet framing tests.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::protocol::test_support::addressed_datagram;
use crate::protocol::{Target, UDP_PACKET_MAX};

use super::*;

#[tokio::test]
async fn negotiates_no_auth_and_reads_connect() {
    let (mut client, mut server) = tokio::io::duplex(256);
    let task = tokio::spawn(async move {
        authenticate(&mut server, None).await.unwrap();
        read_request(&mut server).await.unwrap()
    });
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut selected = [0u8; 2];
    client.read_exact(&mut selected).await.unwrap();
    assert_eq!(selected, [5, 0]);
    client
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    let request = task.await.unwrap();
    assert_eq!(request.command, COMMAND_CONNECT);
    assert_eq!(request.address.to_string(), "127.0.0.1:80");
}

#[tokio::test]
async fn requires_rfc1929_without_downgrade() {
    let (mut client, mut server) = tokio::io::duplex(256);
    let task = tokio::spawn(async move { authenticate(&mut server, Some(("user", "pass"))).await });
    client.write_all(&[5, 1, 0]).await.unwrap();
    let mut selected = [0u8; 2];
    client.read_exact(&mut selected).await.unwrap();
    assert_eq!(selected, [5, 0xff]);
    assert!(task.await.unwrap().is_err());
}

#[tokio::test]
async fn accepts_matching_rfc1929_credentials() {
    let (mut client, mut server) = tokio::io::duplex(256);
    let task = tokio::spawn(async move { authenticate(&mut server, Some(("user", "pass"))).await });
    client.write_all(&[5, 2, 0, 2]).await.unwrap();
    let mut selected = [0u8; 2];
    client.read_exact(&mut selected).await.unwrap();
    assert_eq!(selected, [5, 2]);
    client
        .write_all(&[1, 4, b'u', b's', b'e', b'r', 4, b'p', b'a', b's', b's'])
        .await
        .unwrap();
    let mut status = [0u8; 2];
    client.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [1, 0]);
    task.await.unwrap().unwrap();
}

#[test]
fn udp_round_trips_address_types_and_reuses_bounded_storage() {
    let domain = [
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61),
    ]
    .join(".");
    for target in [
        Target::ip("127.0.0.1:53".parse().unwrap()).unwrap(),
        Target::ip("[::1]:53".parse().unwrap()).unwrap(),
        Target::domain(domain, 53).unwrap(),
    ] {
        let mut packet = Vec::new();
        let max_payload = UDP_PACKET_MAX - target.encoded_len().unwrap();
        for size in [0, 32768, max_payload, 1, max_payload] {
            let body = addressed_datagram(&target, &vec![0x5a; size]);
            wrap_socks_datagram(&mut packet, &body);
            assert_eq!(&packet[..3], &[0, 0, 0]);
            assert_eq!(unwrap_socks_datagram(&packet), Some(body.as_slice()));
            assert!(packet.capacity() <= 3 + UDP_PACKET_MAX);
        }
        let allocation = packet.as_ptr();
        let body = addressed_datagram(&target, b"next");
        wrap_socks_datagram(&mut packet, &body);
        assert_eq!(packet.as_ptr(), allocation);
    }
}

#[test]
fn udp_rejects_fragment_reserved_truncation_and_oversize() {
    let body = addressed_datagram(&Target::domain("example.com", 53).unwrap(), b"");
    let mut packet = Vec::new();
    wrap_socks_datagram(&mut packet, &body);
    for index in 0..3 {
        packet[index] = 1;
        assert!(unwrap_socks_datagram(&packet).is_none());
        packet[index] = 0;
    }
    for size in 0..packet.len() {
        assert!(unwrap_socks_datagram(&packet[..size]).is_none());
    }
    packet.resize(3 + UDP_PACKET_MAX + 1, 0);
    assert!(unwrap_socks_datagram(&packet).is_none());
}

#[tokio::test]
async fn replies_preserve_address_bytes_ports_and_status() {
    for (address, reply, expected) in [
        (
            SocksAddress::unspecified(),
            REPLY_GENERAL_FAILURE,
            &[5, 1, 0, 1, 0, 0, 0, 0, 0, 0][..],
        ),
        (
            SocksAddress::Ip("127.0.0.1:12345".parse().unwrap()),
            REPLY_SUCCEEDED,
            &[5, 0, 0, 1, 127, 0, 0, 1, 0x30, 0x39],
        ),
        (
            SocksAddress::Ip("[::1]:0".parse().unwrap()),
            REPLY_SUCCEEDED,
            &[
                5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0,
            ],
        ),
        (
            SocksAddress::Ip("[2001:db8::1]:54321".parse().unwrap()),
            REPLY_SUCCEEDED,
            &[
                5, 0, 0, 4, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xd4, 0x31,
            ],
        ),
        (
            SocksAddress::Domain("Example.test".into(), 53),
            REPLY_SUCCEEDED,
            b"\x05\0\0\x03\x0cExample.test\0\x35",
        ),
    ] {
        let (mut sender, mut receiver) = tokio::io::duplex(256);
        write_reply(&mut sender, reply, &address).await.unwrap();
        sender.shutdown().await.unwrap();
        let mut actual = Vec::new();
        receiver.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
    }
}
