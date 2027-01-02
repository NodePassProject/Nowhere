// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Validated `vector://` URL parsing with first-value query semantics.

use anyhow::{Context, Result, bail};
use url::Url;

use crate::common::{
    SocksCredentials, decode_query_component, format_host_port, parse_host_port, parse_rate,
    parse_socks_value, query_first_with_unlisted,
};
use crate::protocol::Credentials;
use crate::transport::{CarrierMode, MorphKeys, PortalClientConfig, turbo_query};

const VECTOR_CLIENT_QUERY_KEYS: &[&str] = &[
    "sni", "pin", "rate", "etar", "morph", "grade", "cipher", "turbo",
];

fn parse_vector_url(
    url: &Url,
) -> Result<(
    PortalClientConfig,
    Credentials,
    [i32; 2],
    Option<SocksListenConfig>,
)> {
    if url.scheme() != "vector" {
        bail!("probe requires vector://");
    }
    let mut socks = None;
    let query = query_first_with_unlisted(url, VECTOR_CLIENT_QUERY_KEYS, |key, raw| {
        if key == "in" && socks.is_none() {
            let ingress = SocksListenConfig::parse(raw);
            if ingress.is_err() {
                decode_query_component(raw, "query value")?;
            }
            socks = Some(ingress);
        }
        Ok(())
    })?;
    let rates = [parse_rate(&query, "rate")?, parse_rate(&query, "etar")?];
    let socks = socks.transpose()?;
    let credentials = Credentials::new(url)?;
    let portal = PortalClientConfig::parse(url, &query)?;
    Ok((portal, credentials, rates, socks))
}

pub(crate) fn parse_probe_url(url: &Url) -> Result<(PortalClientConfig, Credentials)> {
    let (portal, credentials, _, _) = parse_vector_url(url)?;
    Ok((portal, credentials))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SocksListenConfig {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) credentials: Option<SocksCredentials>,
}

impl SocksListenConfig {
    fn parse(raw: &str) -> Result<Self> {
        let (endpoint, credentials) = parse_socks_value(raw)?;
        let (host, port) = parse_host_port(&endpoint, "SOCKS ingress", true)?;
        Ok(Self {
            host,
            port,
            credentials,
        })
    }

    pub(super) fn endpoint(&self) -> String {
        format_host_port(&self.host, self.port)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct VectorConfig {
    pub(crate) portal: PortalClientConfig,
    pub(super) rate_mbps: i32,
    pub(super) etar_mbps: i32,
    pub(super) socks: SocksListenConfig,
}

impl std::ops::Deref for VectorConfig {
    type Target = PortalClientConfig;
    fn deref(&self) -> &Self::Target {
        &self.portal
    }
}

impl VectorConfig {
    pub(super) fn from_url(url: &Url) -> Result<(Self, Credentials)> {
        let (portal, credentials, [rate_mbps, etar_mbps], socks) = parse_vector_url(url)?;
        let socks = socks.context("Vector configuration: in parameter is required")?;
        Ok((
            Self {
                portal,
                rate_mbps,
                etar_mbps,
                socks,
            },
            credentials,
        ))
    }

    pub(crate) fn portal_client_config(&self) -> PortalClientConfig {
        self.portal.clone()
    }

    pub(super) fn effective_url(&self) -> String {
        format!(
            "vector://{}?in={}&sni={}&pin={}&{}{}&rate={}&etar={}",
            self.endpoint(),
            self.socks.endpoint(),
            self.sni.as_deref().unwrap_or(self.host()),
            self.pin.as_deref().unwrap_or("none"),
            MorphKeys::effective_query(self.morph_keys.as_ref()),
            turbo_query(self.net == CarrierMode::Udp, self.turbo),
            self.rate_mbps,
            self.etar_mbps,
        )
    }
}

#[cfg(test)]
#[path = "../tests/vector/config.rs"]
mod tests;
