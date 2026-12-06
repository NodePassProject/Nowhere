// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! SOCKS outbound udp regression tests.

use crate::common::UdpSendState;

use super::*;

#[tokio::test]
async fn udp_associate_wraps_payload_and_keeps_control_alive() {
    let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = control_listener.local_addr().unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut control, _) = control_listener.accept().await.unwrap();
        let mut methods = [0u8; 3];
        control.read_exact(&mut methods).await.unwrap();
        assert_eq!(methods, [SOCKS_VERSION, 1, AUTH_NONE]);
        control
            .write_all(&[SOCKS_VERSION, AUTH_NONE])
            .await
            .unwrap();
        let request = read_test_command(&mut control).await;
        assert_eq!(request.0, COMMAND_UDP_ASSOCIATE);
        write_test_reply(
            &mut control,
            SocketAddr::from(([0, 0, 0, 0], relay_addr.port())),
        )
        .await;

        let mut packet = [0u8; 512];
        for expected in [b"hello".as_slice(), b"bye".as_slice()] {
            let (size, peer) = relay.recv_from(&mut packet).await.unwrap();
            let (address, payload) = decode_udp_packet(&packet[..size]).unwrap();
            let (host, port) = if expected == b"hello" {
                ("dns.test", 53)
            } else {
                ("other.io", 54)
            };
            assert_eq!(address, SocksAddress::Domain(host.into(), port));
            assert_eq!(payload, expected);
            if expected == b"hello" {
                let mut fragmented = packet[..size].to_vec();
                fragmented[2] = 1;
                relay.send_to(&fragmented, peer).await.unwrap();
            }
            relay.send_to(&packet[..size], peer).await.unwrap();
        }

        let mut eof = [0u8; 1];
        assert_eq!(control.read(&mut eof).await.unwrap(), 0);
    });

    let config = parse(&format!("portal://secret@127.0.0.1:2000?out={endpoint}")).unwrap();
    let dialer = OutboundDialer::new("127.0.0.1".into(), config);
    let socket = dialer.open_udp(Duration::from_secs(2)).await.unwrap();
    let mut state = UdpSendState::default();
    let hello = addressed_datagram(&Target::domain("dns.test", 53).unwrap(), b"hello");
    assert!(socket.send(&hello, &mut state).await);
    let mut payload = Vec::new();
    socket.recv_into(&mut payload).await.unwrap();
    assert_eq!(payload, hello);
    let bye = addressed_datagram(&Target::domain("other.io", 54).unwrap(), b"bye");
    assert!(socket.send(&bye, &mut state).await);
    socket.recv_into(&mut payload).await.unwrap();
    assert_eq!(payload, bye);
    drop(socket);
    server.await.unwrap();
}

#[tokio::test]
async fn udp_association_ends_when_control_connection_closes() {
    let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = control_listener.local_addr().unwrap();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut control, _) = control_listener.accept().await.unwrap();
        let mut methods = [0u8; 3];
        control.read_exact(&mut methods).await.unwrap();
        control
            .write_all(&[SOCKS_VERSION, AUTH_NONE])
            .await
            .unwrap();
        let _ = read_test_command(&mut control).await;
        write_test_reply(&mut control, relay_addr).await;
    });

    let config = parse(&format!("portal://secret@127.0.0.1:2000?out={endpoint}")).unwrap();
    let dialer = OutboundDialer::new("auto".into(), config);
    let socket = dialer.open_udp(Duration::from_secs(2)).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), socket.recv_into(&mut Vec::new()))
            .await
            .unwrap()
            .is_err()
    );
    server.await.unwrap();
}

#[tokio::test]
async fn each_udp_flow_uses_a_distinct_association() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut controls = Vec::new();
        let mut relays = Vec::new();
        for _ in 0..2 {
            let (mut control, _) = listener.accept().await.unwrap();
            let mut methods = [0u8; 3];
            control.read_exact(&mut methods).await.unwrap();
            control
                .write_all(&[SOCKS_VERSION, AUTH_NONE])
                .await
                .unwrap();
            let request = read_test_command(&mut control).await;
            assert_eq!(request.0, COMMAND_UDP_ASSOCIATE);
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            write_test_reply(&mut control, relay.local_addr().unwrap()).await;
            controls.push(control);
            relays.push(relay);
        }

        let [first, second] = controls.as_mut_slice() else {
            unreachable!();
        };
        let mut first_eof = [0u8; 1];
        let mut second_eof = [0u8; 1];
        let (first_read, second_read) =
            tokio::join!(first.read(&mut first_eof), second.read(&mut second_eof));
        assert_eq!(first_read.unwrap(), 0);
        assert_eq!(second_read.unwrap(), 0);
        drop(relays);
    });

    let config = parse(&format!("portal://secret@127.0.0.1:2000?out={endpoint}")).unwrap();
    let dialer = OutboundDialer::new("auto".into(), config);
    let first = dialer.open_udp(Duration::from_secs(2)).await.unwrap();
    let second = dialer.open_udp(Duration::from_secs(2)).await.unwrap();
    drop((first, second));
    server.await.unwrap();
}
