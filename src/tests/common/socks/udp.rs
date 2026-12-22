// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Unconnected sockets, addressed packet delivery, and SOCKS UDP validation.

use anyhow::{Result, anyhow};
use tokio::net::TcpListener;

use crate::common::SocksAddress;
use crate::protocol::decode_target;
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
        assert_eq!(state.endpoints.capacity(), 0);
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
async fn direct_domain_endpoints_stay_fixed_across_alternating_targets() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_addr = first.local_addr().unwrap();
    let alternate = UdpSocket::bind((Ipv6Addr::LOCALHOST, first_addr.port()))
        .await
        .unwrap();
    let alternate_addr = alternate.local_addr().unwrap();
    let socket = DirectUdpSocket::bind(&DialPolicy::default(), Duration::from_secs(1)).unwrap();
    let mut endpoints = VecDeque::new();
    let mut resolutions = 0;
    let mut source = None;
    for (index, (host, peer)) in [
        ("first.test", &first),
        ("second.test", &second),
        ("FIRST.TEST", &first),
        ("first.test", &second),
        ("second.test", &second),
    ]
    .into_iter()
    .enumerate()
    {
        let address = peer.local_addr().unwrap();
        let target = TargetRef::Domain {
            host,
            port: address.port(),
        };
        let payload = [index as u8];
        assert!(
            socket
                .send(target, &payload, &mut endpoints, async |name, port| {
                    resolutions += 1;
                    assert_eq!((name, port), (host, address.port()));
                    if name == "FIRST.TEST" {
                        Ok(vec![alternate_addr, address])
                    } else {
                        Ok(vec![address])
                    }
                })
                .await
        );
        let mut received = [0];
        let (size, from) =
            tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut received))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(size, 1);
        assert_eq!(received, payload);
        assert_eq!(*source.get_or_insert(from), from);
    }
    assert_eq!(resolutions, 3);

    let fresh = DirectUdpSocket::bind(&DialPolicy::default(), Duration::from_secs(1)).unwrap();
    let target = TargetRef::Domain {
        host: "first.test",
        port: first_addr.port(),
    };
    assert!(
        fresh
            .send(target, b"new", &mut VecDeque::new(), async |_, _| {
                resolutions += 1;
                Ok(vec![alternate_addr])
            })
            .await
    );
    assert_eq!(resolutions, 4);
    let mut received = [0; 3];
    let (size, _) =
        tokio::time::timeout(Duration::from_secs(1), alternate.recv_from(&mut received))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(&received[..size], b"new");
}

#[tokio::test]
async fn direct_endpoint_cache_evicts_only_the_least_recently_used_on_success() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let socket = DirectUdpSocket::bind(&"127.0.0.1".into(), Duration::from_secs(1)).unwrap();
    let mut endpoints = VecDeque::new();
    let mut resolutions = 0;
    for index in 0..DIRECT_UDP_ENDPOINT_CAPACITY {
        let host = format!("host{index}.test");
        let target = TargetRef::Domain {
            host: &host,
            port: address.port(),
        };
        assert!(
            socket
                .send(target, b"", &mut endpoints, async |_, _| {
                    resolutions += 1;
                    Ok(vec![address])
                })
                .await
        );
    }
    assert_eq!(resolutions, 64);
    let failed = TargetRef::Domain {
        host: "failed.test",
        port: address.port(),
    };
    assert!(
        !socket
            .send(failed, b"", &mut endpoints, async |_, _| {
                Err(ErrorKind::NotFound.into())
            })
            .await
    );
    let broadcast = SocketAddr::new(Ipv4Addr::BROADCAST.into(), address.port());
    assert!(
        !socket
            .send(failed, b"miss", &mut endpoints, async |_, _| {
                Ok(vec![broadcast])
            })
            .await
    );
    assert_eq!(endpoints.len(), 64);
    assert_eq!(endpoints.back().unwrap().host, "host0.test");

    for (host, expected_resolutions) in [
        ("host0.test", 64),
        ("new.test", 65),
        ("host0.test", 65),
        ("host1.test", 66),
    ] {
        let target = TargetRef::Domain {
            host,
            port: address.port(),
        };
        assert!(
            socket
                .send(target, b"", &mut endpoints, async |_, _| {
                    resolutions += 1;
                    Ok(vec![address])
                })
                .await
        );
        assert_eq!(resolutions, expected_resolutions);
        assert_eq!(endpoints.len(), 64);
    }
    assert!(
        socket
            .send(failed, b"retry", &mut endpoints, async |_, _| {
                Ok(vec![broadcast, address])
            })
            .await
    );
    assert_eq!(endpoints.front().unwrap().address, address);
    assert_eq!(endpoints.len(), 64);
}

#[tokio::test]
async fn direct_endpoints_retry_only_after_a_miss_or_permanent_family_failure() {
    let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let v4_addr = v4.local_addr().unwrap();
    let v6 = UdpSocket::bind((Ipv6Addr::LOCALHOST, v4_addr.port()))
        .await
        .unwrap();
    let v6_addr = v6.local_addr().unwrap();
    let target = TargetRef::Domain {
        host: "dual.test",
        port: v4_addr.port(),
    };
    let socket = DirectUdpSocket::bind(&DialPolicy::default(), Duration::from_secs(1)).unwrap();
    let mut endpoints = VecDeque::new();
    assert!(
        socket
            .send(target, b"first", &mut endpoints, async |_, _| {
                Ok(vec![v4_addr, v6_addr])
            })
            .await
    );
    assert!(
        !socket
            .send(target, &vec![0; 65_508], &mut endpoints, async |_, _| {
                panic!("ordinary send failure must not resolve again")
            })
            .await
    );
    assert!(
        socket
            .send(target, b"still pinned", &mut endpoints, async |_, _| {
                panic!("ordinary send failure must retain the endpoint")
            })
            .await
    );
    let mut received = [0; 16];
    for expected in [b"first".as_slice(), b"still pinned"] {
        let (size, _) = tokio::time::timeout(Duration::from_secs(1), v4.recv_from(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received[..size], expected);
    }

    socket
        .v4
        .as_ref()
        .unwrap()
        .failed
        .store(true, Ordering::Relaxed);
    assert!(
        socket
            .send(target, b"reselected", &mut endpoints, async |_, _| {
                Ok(vec![v4_addr, v6_addr])
            })
            .await
    );
    assert_eq!(endpoints.len(), 1);
    assert_eq!(endpoints[0].address, v6_addr);
    let (size, _) = tokio::time::timeout(Duration::from_secs(1), v6.recv_from(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&received[..size], b"reselected");
}

#[tokio::test]
async fn direct_domain_miss_is_retryable_after_timeout_or_unavailable_family() {
    let socket = DirectUdpSocket::bind(&"127.0.0.1".into(), Duration::from_millis(20)).unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let v4 = peer.local_addr().unwrap();
    let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), v4.port());
    let target = TargetRef::Domain {
        host: "retry.test",
        port: v4.port(),
    };
    let mut endpoints = VecDeque::new();
    assert!(
        !socket
            .send(target, b"", &mut endpoints, async |_, _| { Ok(vec![v6]) })
            .await
    );
    let stalled = socket.send(target, b"", &mut endpoints, async |_, _| {
        std::future::pending().await
    });
    assert!(
        !tokio::time::timeout(Duration::from_secs(2), stalled)
            .await
            .expect("Direct send exceeded its resolution deadline")
    );
    assert_eq!(endpoints.capacity(), 0);
    assert!(
        socket
            .send(target, b"domain", &mut endpoints, async |_, _| {
                Ok(vec![v6, v4])
            })
            .await
    );
    assert_eq!(endpoints[0].address, v4);
    assert!(
        socket
            .send(TargetRef::Ip(v4), b"ip", &mut endpoints, async |_, _| {
                panic!("IP targets must not resolve")
            })
            .await
    );
    assert_eq!(endpoints.len(), 1);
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
        let mut state = UdpSendState::default();
        let target = Target::domain("receiver.test", 53).unwrap();
        let mut receive = [0; 64];
        let mut capacity = None;
        for payload in [b"first".as_slice(), b"next"] {
            let datagram = addressed_datagram(&target, payload);
            assert!(socket.send(&datagram, &mut state).await);
            let size = relay.recv(&mut receive).await.unwrap();
            assert_eq!(unwrap_socks_datagram(&receive[..size]).unwrap(), datagram);
            assert_eq!(
                *capacity.get_or_insert(state.socks_packet.capacity()),
                state.socks_packet.capacity()
            );
        }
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

#[tokio::test]
async fn direct_domain_cache_owns_only_the_successful_endpoint_and_reuses_it() {
    let socket = DirectUdpSocket::bind(&"127.0.0.1".into(), Duration::from_secs(1)).unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = peer.local_addr().unwrap();
    let mut datagram =
        addressed_datagram(&Target::domain("Cache.test", address.port()).unwrap(), b"");
    let (target, offset) = decode_target_ref(&datagram).unwrap();
    let domain_pointer = datagram[2..].as_ptr();
    let mut endpoints = VecDeque::new();
    assert!(
        socket
            .send(
                target,
                &datagram[offset..],
                &mut endpoints,
                async |host, _| {
                    assert_eq!(host.as_ptr(), domain_pointer);
                    Ok(vec![address])
                }
            )
            .await
    );
    let cached_pointer = endpoints[0].host.as_ptr();
    assert_ne!(cached_pointer, domain_pointer);
    datagram[2..2 + "Cache.test".len()].make_ascii_uppercase();
    let (target, offset) = decode_target_ref(&datagram).unwrap();
    assert!(
        socket
            .send(target, &datagram[offset..], &mut endpoints, async |_, _| {
                panic!("case-insensitive cache hit must not resolve")
            })
            .await
    );
    assert_eq!(endpoints[0].host, "Cache.test");
    assert_eq!(endpoints[0].host.as_ptr(), cached_pointer);
    assert_eq!(endpoints.len(), 1);
}
