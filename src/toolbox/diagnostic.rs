// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Redacted connection and configuration diagnostics for command-line tools.

use std::io::{self, ErrorKind};

use quinn::ConnectionError;
use rustls::AlertDescription;

pub(super) fn connection_failure_reason(error: &anyhow::Error) -> String {
    let messages: Vec<_> = error.chain().map(ToString::to_string).collect();
    let stage = connection_stage(&messages, false).unwrap_or("connection or local IPC failed");
    with_detail(stage, connection_detail(error, false))
}

pub(super) fn probe_failure_reason(error: &anyhow::Error) -> String {
    let messages: Vec<_> = error
        .chain()
        .filter(|cause| !cause.is::<io::Error>() && !cause.is::<ConnectionError>())
        .map(ToString::to_string)
        .collect();
    let stage = messages
        .iter()
        .find_map(|message| match message.as_str() {
            "Portal DNS timeout" => Some("Portal DNS resolution timed out"),
            "Portal DNS returned no address" => Some("No usable Portal address"),
            "QUIC handshake timeout" => Some("QUIC handshake timed out"),
            "vector::tls: invalid QUIC negotiated protocol" => {
                Some("Portal did not negotiate nw3 ALPN")
            }
            "vector::tls: QUIC handshake data unavailable"
            | "vector::tls: unexpected QUIC handshake data" => Some("Invalid QUIC handshake data"),
            "protocol::result::read_setup_result: failed to read result" => {
                Some("Failed to read setup result")
            }
            value if value.starts_with("protocol::result: invalid setup result:") => {
                Some("Invalid setup result")
            }
            _ => None,
        })
        .or_else(|| connection_stage(&messages, true));
    let detail = connection_detail(error, true);
    if let Some(stage) = stage {
        return with_detail(stage, detail);
    }
    if let Some(detail) = detail {
        return detail.to_owned();
    }
    if error
        .chain()
        .any(|cause| cause.is::<tokio::time::error::Elapsed>())
    {
        return "Flow setup timed out".to_owned();
    }
    match messages.first().map(String::as_str) {
        Some("operation cancelled") => "Flow setup cancelled",
        Some("flow protocol failed") => "Flow protocol failed",
        Some("flow transport failed") => "Flow setup failed",
        _ => "Connection failed",
    }
    .to_owned()
}

pub(super) fn cleanup_failure_reason(error: &anyhow::Error) -> String {
    if error.is::<io::Error>() {
        return with_detail("Flow close failed", connection_detail(error, true));
    }
    match error.to_string().as_str() {
        "Flow close timeout" => "Flow close timed out".to_owned(),
        "client close timeout" => "Client close timed out".to_owned(),
        _ => "Cleanup failed".to_owned(),
    }
}

fn with_detail(stage: &str, detail: Option<&str>) -> String {
    detail.map_or_else(|| stage.to_owned(), |detail| format!("{stage}: {detail}"))
}

fn connection_stage(messages: &[String], probe: bool) -> Option<&'static str> {
    let specific = [
        (
            "common::util::dial_tcp_from_local_ip: failed to resolve target:",
            "DNS resolution failed",
        ),
        (
            "common::util::dial_tcp_from_local_ip: dial timeout",
            if probe {
                "Portal dial timed out"
            } else {
                "TCP connection timed out"
            },
        ),
        (
            "vector::tls::connect_tcp: TLS handshake timeout",
            "TLS/Morph handshake timed out",
        ),
        (
            "vector::tls::connect_tcp: invalid negotiated protocol",
            "Portal did not negotiate nw3 ALPN",
        ),
        (
            "vector::tls::ClientTls::new: system root loading failed:",
            "system CA loading failed",
        ),
        (
            "vector::tls::ClientTls::new: invalid system root",
            "invalid system CA certificate",
        ),
        (
            "vector::tls::ClientTls::new: no system trust roots available",
            "no system CA trust roots available",
        ),
        (
            "vector::tls::ClientTls::new: invalid TLS server name",
            "invalid TLS server name",
        ),
        (
            "Portal did not provide a TLS certificate",
            "Portal did not provide a TLS certificate",
        ),
    ];
    let ipc = [
        ("telemetry snapshot timed out", "IPC status read timed out"),
        ("telemetry: hello timed out", "IPC hello timed out"),
        (
            "telemetry: discovered registry disappeared",
            "IPC registry unavailable",
        ),
        (
            "telemetry: invalid discovered registry",
            "invalid IPC registry",
        ),
        (
            "telemetry: discovered registry identity mismatch",
            "IPC registry identity mismatch",
        ),
        (
            "telemetry: hello identity does not match discovered registry",
            "IPC service identity mismatch",
        ),
        (
            "telemetry: connection closed while reading frame",
            "IPC connection closed",
        ),
        (
            "telemetry: service did not begin with hello",
            "invalid IPC hello",
        ),
        (
            "telemetry: failed to decode JSON frame",
            "invalid IPC message",
        ),
        (
            "telemetry: service did not send initial snapshot",
            "invalid IPC initial snapshot",
        ),
        ("telemetry: failed to read frame", "IPC message read failed"),
        (
            "telemetry: failed to write frame",
            "IPC subscription write failed",
        ),
        (
            "telemetry: timed out writing frame",
            "IPC subscription write timed out",
        ),
        ("partial frame timeout", "IPC message read timed out"),
    ];
    let general = [
        (
            "vector::tls::connect_tcp: TLS handshake failed",
            "TLS/Morph handshake failed",
        ),
        (
            "vector::tls::connect_tcp: TLS exporter failed",
            "TLS exporter failed",
        ),
        (
            "vector::tls::connect_tcp: failed to dial",
            "TCP connection failed",
        ),
        (
            "vector::PortalClient::new: failed to build client TLS policy",
            "client TLS policy initialization failed",
        ),
    ];
    specific
        .into_iter()
        .chain(ipc.into_iter().filter(|_| !probe))
        .chain(general)
        .find_map(|(prefix, reason)| {
            messages
                .iter()
                .any(|message| message.starts_with(prefix))
                .then_some(reason)
        })
}

fn connection_detail(error: &anyhow::Error, probe: bool) -> Option<&'static str> {
    error.chain().find_map(|cause| {
        let io = cause.downcast_ref::<io::Error>();
        let inner = io
            .and_then(io::Error::get_ref)
            .map_or(cause, |error| error as _);
        if probe && let Some(reason) = quic_reason(inner) {
            return Some(reason);
        }
        if let Some(error) = inner.downcast_ref::<rustls::Error>() {
            return Some(match error {
                rustls::Error::General(message)
                    if probe && message == "server certificate pin mismatch" =>
                {
                    "server certificate fingerprint mismatch"
                }
                rustls::Error::AlertReceived(AlertDescription::NoApplicationProtocol) if probe => {
                    "Portal did not negotiate nw3 ALPN"
                }
                rustls::Error::InvalidCertificate(_) => "certificate validation failed",
                rustls::Error::NoCertificatesPresented => "peer provided no certificate",
                rustls::Error::AlertReceived(_) => "peer sent a TLS alert",
                _ => "TLS protocol error",
            });
        }
        io.and_then(|error| match error.kind() {
            ErrorKind::ConnectionRefused => Some("connection refused"),
            ErrorKind::ConnectionReset => Some("connection reset"),
            ErrorKind::TimedOut => Some("operation timed out"),
            ErrorKind::PermissionDenied => Some("permission denied"),
            ErrorKind::NotFound if probe => Some("endpoint not found"),
            ErrorKind::NotFound => Some("endpoint or registry not found"),
            ErrorKind::UnexpectedEof if probe => Some("unexpected end of stream"),
            ErrorKind::UnexpectedEof => Some("peer closed the connection"),
            ErrorKind::BrokenPipe => Some("connection closed"),
            _ => None,
        })
    })
}

fn quic_reason(cause: &(dyn std::error::Error + 'static)) -> Option<&'static str> {
    if cause.is::<quinn::ConnectError>() {
        return Some("QUIC connection failed");
    }
    let connection = if let Some(error) = cause.downcast_ref::<quinn::ReadError>() {
        match error {
            quinn::ReadError::ConnectionLost(error) => error,
            _ => return Some("QUIC stream read failed"),
        }
    } else if let Some(error) = cause.downcast_ref::<quinn::WriteError>() {
        match error {
            quinn::WriteError::ConnectionLost(error) => error,
            _ => return Some("QUIC stream write failed"),
        }
    } else {
        cause.downcast_ref::<ConnectionError>()?
    };
    let alert =
        |description: AlertDescription| quinn::TransportErrorCode::crypto(description.into());
    Some(match connection {
        ConnectionError::TimedOut => "QUIC connection timed out",
        ConnectionError::Reset => "QUIC connection reset",
        ConnectionError::TransportError(error) => match error.reason.as_str() {
            "unexpected error: server certificate pin mismatch"
                if error.code == alert(AlertDescription::HandshakeFailure) =>
            {
                "server certificate fingerprint mismatch"
            }
            reason if reason.starts_with("invalid peer certificate: ") => {
                "certificate validation failed"
            }
            _ => "QUIC transport error",
        },
        ConnectionError::ConnectionClosed(close)
            if close.error_code == alert(AlertDescription::NoApplicationProtocol) =>
        {
            "Portal did not negotiate nw3 ALPN"
        }
        ConnectionError::ConnectionClosed(_)
        | ConnectionError::ApplicationClosed(_)
        | ConnectionError::LocallyClosed => "QUIC connection closed",
        _ => "QUIC connection failed",
    })
}

#[cfg(test)]
#[path = "../tests/toolbox/diagnostic.rs"]
mod tests;
