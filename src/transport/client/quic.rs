// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared QUIC client connection establishment.

use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use tokio::time::timeout;

use super::{ClientTls, PortalClientConfig, require_quic_nw3};

pub(crate) async fn connect_quic(
    config: &PortalClientConfig,
    tls: &ClientTls,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let remote = config.udp_endpoint().context("QUIC endpoint missing")?;
    let resolved = timeout(
        config.handshake_timeout,
        tokio::net::lookup_host((config.host(), remote.port)),
    )
    .await
    .context("Portal DNS timeout")??;
    let addresses =
        crate::common::filter_addrs_for_family(resolved, &config.dial_policy, remote.family);
    let morph_enabled = config.morph_keys.is_some();
    let mut last = anyhow!("Portal DNS returned no address");
    for address in addresses {
        let result = async {
            let bind = std::net::SocketAddr::new(
                if address.is_ipv4() {
                    std::net::Ipv4Addr::UNSPECIFIED.into()
                } else {
                    std::net::Ipv6Addr::UNSPECIFIED.into()
                },
                0,
            );
            let socket = std::net::UdpSocket::bind(bind)?;
            socket.set_nonblocking(true)?;
            let runtime = quinn::default_runtime().context("QUIC runtime missing")?;
            let socket = crate::transport::wrap_morph_client_udp_socket(
                socket,
                config.morph_keys.clone(),
                runtime.as_ref(),
            )?;
            let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
                crate::transport::morph_endpoint_config(morph_enabled)?,
                None,
                crate::transport::wrap_turbo_udp_socket(socket, config.turbo),
                runtime,
            )?;
            let mut client = tls.quic_client_config()?;
            let mut transport = quinn::TransportConfig::default();
            let limits = crate::transport::transport_flow_control()?;
            transport
                .stream_receive_window(limits.stream_receive_window.into())
                .receive_window((64 * 1024u32).into())
                .send_window(limits.send_window)
                .max_concurrent_bidi_streams(1u32.into())
                .max_concurrent_uni_streams(0u32.into())
                .datagram_receive_buffer_size(Some(4 * 1024 * 1024))
                .datagram_send_buffer_size(4 * 1024 * 1024)
                .keep_alive_interval(Some(std::time::Duration::from_secs(15)))
                .max_idle_timeout(Some(crate::common::udp_idle_timeout().try_into()?))
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
            crate::transport::configure_morph_mtu(&mut transport, morph_enabled);
            client.transport_config(Arc::new(transport));
            endpoint.set_default_client_config(client);
            let connection = timeout(
                config.handshake_timeout,
                endpoint.connect(address, &tls.quic_server_name())?,
            )
            .await
            .context("QUIC handshake timeout")??;
            require_quic_nw3(&connection)?;
            Ok::<_, anyhow::Error>((endpoint, connection))
        }
        .await;
        match result {
            Ok(pair) => return Ok(pair),
            Err(error) => last = error,
        }
    }
    Err(last)
}
