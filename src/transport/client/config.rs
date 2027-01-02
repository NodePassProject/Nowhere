// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared client carrier configuration and endpoint validation.

use std::collections::HashMap;
use std::time::Duration;

use anyhow::{Result, bail};
use url::Url;

use crate::common::{CarrierEndpoint, DialPolicy, ServiceEndpoint, query_first};
use crate::protocol::Credentials;
use crate::transport::{MorphKeys, parse_morph, parse_turbo};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CarrierMode {
    Tcp,
    Udp,
}

impl CarrierMode {
    pub(crate) const fn carrier(self) -> crate::protocol::Carrier {
        match self {
            Self::Tcp => crate::protocol::Carrier::TlsTcp,
            Self::Udp => crate::protocol::Carrier::Quic,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PortalClientConfig {
    pub(crate) handshake_timeout: Duration,
    pub(crate) remote: ServiceEndpoint,
    pub(crate) net: CarrierMode,
    pub(crate) morph_keys: Option<MorphKeys>,
    pub(crate) turbo: bool,
    pub(crate) sni: Option<String>,
    pub(crate) pin: Option<String>,
    pub(crate) dial_policy: DialPolicy,
}

impl PortalClientConfig {
    pub(crate) fn parse(url: &Url, query: &HashMap<String, String>) -> Result<Self> {
        let context = match url.scheme() {
            "vector" => "vector endpoint",
            "egress" => "egress endpoint",
            "nowhere" => "share link endpoint",
            _ => bail!("unsupported client URL scheme"),
        };
        if url.password().is_some() || url.fragment().is_some() {
            bail!("invalid URL password or fragment");
        }
        let remote = ServiceEndpoint::parse(url, false, context)?;
        let net = match url.scheme() {
            "vector" => {
                if !url.path().is_empty() && remote.has_tcp() && remote.has_udp() {
                    bail!("{context}: path must declare exactly one carrier");
                }
                if remote.has_tcp() {
                    CarrierMode::Tcp
                } else {
                    CarrierMode::Udp
                }
            }
            "egress" => {
                if url.path().is_empty() {
                    CarrierMode::Udp
                } else if remote.has_tcp() != remote.has_udp() {
                    if remote.has_tcp() {
                        CarrierMode::Tcp
                    } else {
                        CarrierMode::Udp
                    }
                } else {
                    bail!("{context}: path must declare exactly one carrier");
                }
            }
            "nowhere" => match query.get("net").map(String::as_str) {
                None | Some("tcp" | "udp") => CarrierMode::Tcp,
                Some(_) => bail!("share link net must be tcp or udp"),
            },
            _ => bail!("unsupported client URL scheme"),
        };
        let morph = parse_morph(query).map_err(|error| anyhow::anyhow!("{context}: {error}"))?;
        let turbo = parse_turbo(query).map_err(|error| anyhow::anyhow!("{context}: {error}"))?
            && net == CarrierMode::Udp;
        if morph.is_some() {
            match net {
                CarrierMode::Tcp => crate::transport::validate_tcp_prelude_env()?,
                CarrierMode::Udp => crate::transport::validate_udp_prelude_env()?,
            }
        }
        let morph_keys = morph
            .map(|(grade, cipher)| MorphKeys::from_url(url, cipher, grade))
            .transpose()?;
        let sni = query
            .get("sni")
            .filter(|value| !value.is_empty() && value.as_str() != "none")
            .map(|value| {
                if !value.is_ascii()
                    || value.len() > 253
                    || value.contains([':', '[', ']'])
                    || value.parse::<std::net::IpAddr>().is_ok()
                {
                    bail!("{context}: sni must be an ASCII DNS name");
                }
                Ok(value.to_owned())
            })
            .transpose()?;
        let pin = query
            .get("pin")
            .filter(|value| !value.is_empty() && value.as_str() != "none")
            .cloned();
        if pin.as_ref().is_some_and(|pin| {
            pin.len() != 64
                || !pin
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        }) {
            bail!("pin must be 64 lowercase hex characters");
        }
        Ok(Self {
            handshake_timeout: crate::common::read_handshake_timeout(
                &mut crate::common::env_value,
                url,
            )?,
            remote,
            net,
            morph_keys,
            turbo,
            sni,
            pin,
            dial_policy: DialPolicy::default(),
        })
    }

    pub(crate) fn from_fingerprint_url(url: &Url) -> Result<Self> {
        if url.scheme() != "nowhere" {
            bail!("fingerprint requires a nowhere:// share link");
        }
        Credentials::validated_shared_key(url, "Fingerprint configuration")?;
        if !url.path().is_empty() {
            bail!("share links require HOST:PORT without carrier paths");
        }
        let mut clean = url.clone();
        clean.set_fragment(None);
        let query = query_first(&clean, &["net", "morph", "grade", "cipher", "sni"])?;
        Self::parse(&clean, &query)
    }

    pub(crate) fn endpoint(&self) -> String {
        self.remote.canonical()
    }

    pub(crate) fn host(&self) -> &str {
        &self.remote.host
    }

    pub(crate) fn tcp_endpoint(&self) -> Option<CarrierEndpoint> {
        self.remote.tcp
    }

    pub(crate) fn udp_endpoint(&self) -> Option<CarrierEndpoint> {
        self.remote.udp
    }
}

#[cfg(test)]
#[path = "../../tests/transport/client/config.rs"]
mod tests;
