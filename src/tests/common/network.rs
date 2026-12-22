// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Network helper tests.

use super::*;

#[test]
fn bind_udp_addrs_handles_wildcard_and_ip_literals() {
    assert_eq!(
        bind_udp_addrs("", 8080).unwrap(),
        vec![
            SocketAddr::from(([0, 0, 0, 0], 8080)),
            SocketAddr::from(([0u16; 8], 8080)),
        ]
    );
    assert_eq!(
        bind_udp_addrs("0.0.0.0", 8080).unwrap(),
        vec![SocketAddr::from(([0, 0, 0, 0], 8080))]
    );
    assert_eq!(
        bind_udp_addrs("::", 8080).unwrap(),
        vec![SocketAddr::from(([0u16; 8], 8080))]
    );
    assert_eq!(
        bind_udp_addrs("[::]", 8080).unwrap(),
        vec![SocketAddr::from(([0u16; 8], 8080))]
    );
    assert_eq!(
        bind_udp_addrs("127.0.0.1", 8080).unwrap(),
        vec![SocketAddr::from(([127, 0, 0, 1], 8080))]
    );
    assert_eq!(
        bind_udp_addrs("::1", 8080).unwrap(),
        vec![SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 8080))]
    );
    assert_eq!(
        bind_udp_addrs("[::1]", 8080).unwrap(),
        vec![SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 8080))]
    );
}

#[test]
fn filter_addrs_matches_local_ip_family() {
    let addrs = [
        SocketAddr::from(([127, 0, 0, 1], 443)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 443)),
    ];

    assert_eq!(
        filter_addrs_for_family(
            addrs.into_iter(),
            &DialPolicy::default(),
            AddressFamily::Any
        ),
        addrs
    );
    assert_eq!(
        filter_addrs_for_family(addrs.into_iter(), &"127.0.0.1".into(), AddressFamily::Any),
        [addrs[0]]
    );
    assert_eq!(
        filter_addrs_for_family(addrs.into_iter(), &"::1".into(), AddressFamily::Any),
        [addrs[1]]
    );
}

#[test]
fn carrier_bind_resolution_expands_wildcards_and_filters_dns() {
    let v4 = CarrierEndpoint {
        port: 8080,
        family: AddressFamily::V4,
    };
    let v6 = CarrierEndpoint {
        port: 9090,
        family: AddressFamily::V6,
    };
    assert_eq!(
        resolve_bind_addrs("*", v4).unwrap(),
        [SocketAddr::from(([0, 0, 0, 0], 8080))]
    );
    assert_eq!(
        resolve_bind_addrs("*", v6).unwrap(),
        [SocketAddr::from(([0u16; 8], 9090))]
    );
    assert!(resolve_bind_addrs("127.0.0.1", v6).is_err());

    let localhost = resolve_bind_addrs("localhost", v4).unwrap();
    assert!(!localhost.is_empty());
    assert!(localhost.iter().all(SocketAddr::is_ipv4));
    assert!(localhost.windows(2).all(|pair| pair[0] != pair[1]));
}

#[test]
fn carrier_and_local_bind_family_filters_are_both_enforced() {
    let addrs = [
        SocketAddr::from(([127, 0, 0, 1], 443)),
        SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 443)),
    ];
    assert_eq!(
        filter_addrs_for_family(addrs.into_iter(), &DialPolicy::default(), AddressFamily::V6),
        [addrs[1]]
    );
    assert!(
        filter_addrs_for_family(addrs.into_iter(), &"127.0.0.1".into(), AddressFamily::V6,)
            .is_empty()
    );
}

#[tokio::test]
async fn dual_stack_binds_tcp_sources_for_domain_and_ip_targets() {
    let policy = DialPolicy::DualStack {
        v4: Some("127.0.0.1".parse().unwrap()),
        v6: Some("::1".parse().unwrap()),
    };
    let listener4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listener6 = match tokio::net::TcpListener::bind("[::1]:0").await {
        Ok(listener) => Some(listener),
        Err(error) => {
            eprintln!("SKIP IPv6 source binding: IPv6 loopback unavailable: {error}");
            None
        }
    };
    for listener in std::iter::once(&listener4).chain(listener6.as_ref()) {
        let target = listener.local_addr().unwrap();
        for host in [target.to_string(), format!("localhost:{}", target.port())] {
            let stream = dial_tcp_with_policy(
                &policy,
                &host,
                Duration::from_secs(2),
                if target.is_ipv4() {
                    AddressFamily::V4
                } else {
                    AddressFamily::V6
                },
            )
            .await
            .unwrap();
            let (_, peer) = listener.accept().await.unwrap();
            assert_eq!(stream.local_addr().unwrap().ip(), target.ip());
            assert_eq!(peer.ip(), target.ip());
        }
    }
}

#[tokio::test]
async fn failed_explicit_source_tries_the_other_family_without_auto_fallback() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let policy = DialPolicy::DualStack {
        v4: Some("127.0.0.1".parse().unwrap()),
        v6: Some("2001:db8::dead".parse().unwrap()),
    };
    let failed = SocketAddr::new("::1".parse().unwrap(), target.port());
    let stream = connect_tcp_candidates(&policy, vec![failed, target])
        .await
        .unwrap();
    assert_eq!(stream.peer_addr().unwrap(), target);
    let policy = DialPolicy::DualStack {
        v4: Some("192.0.2.254".parse().unwrap()),
        v6: None,
    };
    assert!(connect_tcp_candidates(&policy, vec![target]).await.is_err());
}

#[tokio::test]
async fn direct_domain_dial_accepts_host_port_and_filters_candidates() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let dialer = crate::common::OutboundDialer::new("127.0.0.1".into(), None);
    let target = crate::protocol::Target::domain("localhost", address.port()).unwrap();
    let stream = dialer
        .dial_tcp_target(&target, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(stream.peer_addr().unwrap(), address);
    assert_eq!(stream.local_addr().unwrap().ip(), address.ip());
    let (_, peer) = listener.accept().await.unwrap();
    assert_eq!(peer.ip(), address.ip());
}
