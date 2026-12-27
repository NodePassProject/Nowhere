// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! One-shot authenticated target setup probes with bounded completion and diagnostics.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::common::shutdown_timeout;
use crate::protocol::{Carrier, Credentials, SetupResult, Target};
use crate::telemetry::Stats;
use crate::transport::PortalClientConfig;
use crate::vector::PortalClient;

use super::diagnostic::{cleanup_failure_reason, probe_failure_reason};
use super::format::{format_duration, panel};

pub(crate) struct ProbeClient {
    config: PortalClientConfig,
    credentials: Credentials,
    udp_queue_bytes: usize,
}

pub(crate) struct ProbeReport {
    pub(crate) endpoint: String,
    pub(crate) target: String,
    pub(crate) carrier: &'static str,
    pub(crate) elapsed: Duration,
    pub(crate) result: Result<SetupResult>,
    pub(crate) cleanup: Result<()>,
}

impl ProbeClient {
    pub(crate) fn parse(url: &Url) -> Result<Self> {
        let (config, credentials) = crate::vector::config::parse_probe_url(url)?;
        Ok(Self {
            config,
            credentials,
            udp_queue_bytes: crate::common::read_quic_udp_queue_bytes(
                &mut crate::common::env_value,
            )?,
        })
    }

    pub(crate) async fn probe(&self, target: Target) -> Result<ProbeReport> {
        let shutdown = CancellationToken::new();
        let client = PortalClient::new(
            self.config.clone(),
            &self.credentials,
            self.udp_queue_bytes,
            Arc::new(Stats::default()),
            false,
            shutdown,
        )?;
        let started = Instant::now();
        let opened = client.open_tcp(&target).await;
        let elapsed = started.elapsed();
        let mut cleanup = Ok(());
        let (carrier, result) = match opened {
            Ok(tunnel) => {
                let carrier = tunnel.carrier();
                cleanup = tokio::time::timeout(shutdown_timeout(), tunnel.close())
                    .await
                    .context("Flow close timeout")
                    .and_then(|result| result.map_err(Into::into));
                (carrier_name(carrier), Ok(SetupResult::Ready))
            }
            Err(error) => {
                let result = error
                    .setup_result()
                    .map_or_else(|| Err(anyhow::Error::new(error)), Ok);
                ("—", result)
            }
        };
        if tokio::time::timeout(
            shutdown_timeout(),
            client.close(tokio::time::Instant::now() + shutdown_timeout()),
        )
        .await
        .is_err()
        {
            cleanup = Err(anyhow::anyhow!("client close timeout"));
        }
        Ok(ProbeReport {
            endpoint: self.config.endpoint(),
            target: target.to_string(),
            carrier,
            elapsed,
            result,
            cleanup,
        })
    }
}

fn carrier_name(carrier: Carrier) -> &'static str {
    match carrier {
        Carrier::TlsTcp => "TLS",
        Carrier::Quic => "QUIC",
    }
}

pub async fn probe(url: Url, raw_target: &str) -> Result<bool> {
    let target = raw_target
        .parse::<Target>()
        .context("invalid TCP target; expected host:port or [IPv6]:port")?;
    let client = parse_client(&url)?;
    let report = client.probe(target).await.map_err(|error| {
        anyhow::anyhow!(
            "failed to initialize Flow client: {}",
            probe_failure_reason(&error)
        )
    })?;
    let (output, success) = format_report(report);
    println!("{output}");
    Ok(success)
}

fn format_report(report: ProbeReport) -> (String, bool) {
    let ready = matches!(report.result, Ok(SetupResult::Ready));
    let (result, reason) = match (&report.result, &report.cleanup) {
        (Ok(SetupResult::Ready), Ok(())) => ("OK".to_owned(), None),
        (Ok(SetupResult::Ready), Err(error)) => (
            "CLEANUP_FAILED".to_owned(),
            Some(cleanup_failure_reason(error)),
        ),
        (Ok(result), _) => (setup_name(*result), None),
        (Err(error), _) => (
            "TRANSPORT_FAILED".to_owned(),
            Some(probe_failure_reason(error)),
        ),
    };
    let success = result == "OK";
    let mut rows = vec![
        ("Result", result),
        ("Portal", report.endpoint),
        ("Target", report.target),
        (
            "Carrier",
            if ready {
                report.carrier.to_owned()
            } else {
                "—".to_owned()
            },
        ),
        ("Setup", format_duration(report.elapsed)),
    ];
    if let Some(reason) = reason {
        rows.push(("Reason", reason));
    }
    (panel("NOWHERE PROBE", &rows), success)
}

fn setup_name(result: SetupResult) -> String {
    result.as_str().replace(' ', "_").to_ascii_uppercase()
}

fn parse_client(url: &Url) -> Result<ProbeClient> {
    ProbeClient::parse(url).context("invalid Vector configuration")
}

#[cfg(test)]
#[path = "../tests/toolbox/probe.rs"]
mod tests;
