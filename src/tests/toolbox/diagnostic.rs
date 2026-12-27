// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Connection-stage diagnostics and redaction of endpoints, credentials, and paths.

use crate::flow::OpenFlowError;

use super::*;

#[test]
fn connection_diagnostics_keep_stages_and_causes_without_echoing_values() {
    let refused = anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::ConnectionRefused,
        "secret remote detail",
    ))
    .context("vector::tls::connect_tcp: failed to dial secret:2000");
    assert_eq!(
        connection_failure_reason(&refused),
        "TCP connection failed: connection refused"
    );
    let tls = anyhow::Error::new(rustls::Error::InvalidCertificate(
        rustls::CertificateError::UnknownIssuer,
    ))
    .context("vector::tls::connect_tcp: TLS handshake failed");
    assert_eq!(
        connection_failure_reason(&tls),
        "TLS/Morph handshake failed: certificate validation failed"
    );
    let wrapped_tls = anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
    ))
    .context("vector::tls::connect_tcp: TLS handshake failed");
    assert_eq!(
        connection_failure_reason(&wrapped_tls),
        "TLS/Morph handshake failed: certificate validation failed"
    );
    for (raw, expected) in [
        (
            "common::util::dial_tcp_from_local_ip: failed to resolve target: secret",
            "DNS resolution failed",
        ),
        (
            "vector::tls::connect_tcp: TLS handshake timeout",
            "TLS/Morph handshake timed out",
        ),
        (
            "vector::tls::connect_tcp: invalid negotiated protocol: secret",
            "Portal did not negotiate nw3 ALPN",
        ),
        (
            "vector::tls::ClientTls::new: system root loading failed: secret",
            "system CA loading failed",
        ),
        (
            "vector::tls::ClientTls::new: no system trust roots available",
            "no system CA trust roots available",
        ),
        ("telemetry snapshot timed out", "IPC status read timed out"),
        (
            "telemetry: connection closed while reading frame payload",
            "IPC connection closed",
        ),
        ("unknown secret error", "connection or local IPC failed"),
    ] {
        assert_eq!(connection_failure_reason(&anyhow::anyhow!(raw)), expected);
    }
}

#[test]
fn probe_uses_distinct_dial_timeout_and_unexpected_eof_messages() {
    let timeout = anyhow::anyhow!("common::util::dial_tcp_from_local_ip: dial timeout")
        .context("vector::tls::connect_tcp: failed to dial secret:2000");
    assert_eq!(probe_failure_reason(&timeout), "Portal dial timed out");
    assert_eq!(
        connection_failure_reason(&timeout),
        "TCP connection timed out"
    );

    let eof = anyhow::Error::new(io::Error::new(ErrorKind::UnexpectedEof, "secret"));
    assert_eq!(
        cleanup_failure_reason(&eof),
        "Flow close failed: unexpected end of stream"
    );
    let read = eof.context("protocol::result::read_setup_result: failed to read result");
    assert_eq!(
        probe_failure_reason(&read),
        "Failed to read setup result: unexpected end of stream"
    );
    assert_eq!(
        connection_failure_reason(&read),
        "connection or local IPC failed: peer closed the connection"
    );
}

#[test]
fn probe_reasons_use_known_stages_and_exclude_local_status_diagnostics() {
    for (message, expected) in [
        ("Portal DNS timeout", "Portal DNS resolution timed out"),
        ("Portal DNS returned no address", "No usable Portal address"),
        ("QUIC handshake timeout", "QUIC handshake timed out"),
        (
            "vector::tls: invalid QUIC negotiated protocol",
            "Portal did not negotiate nw3 ALPN",
        ),
        (
            "protocol::result: invalid setup result: 255",
            "Invalid setup result",
        ),
        (
            "vector::tls::connect_tcp: TLS handshake timeout",
            "TLS/Morph handshake timed out",
        ),
        ("telemetry snapshot timed out", "Flow setup failed"),
        ("partial frame timeout", "Flow setup failed"),
        ("authentication failed: secret", "Flow setup failed"),
        (
            "unexpected error: server certificate pin mismatch",
            "Flow setup failed",
        ),
    ] {
        let error = anyhow::Error::new(OpenFlowError::Transport(anyhow::anyhow!(message)));
        assert_eq!(probe_failure_reason(&error), expected);
    }
    assert_eq!(
        probe_failure_reason(&OpenFlowError::Cancelled.into()),
        "Flow setup cancelled"
    );
    let protocol = OpenFlowError::Protocol(anyhow::anyhow!("secret"));
    assert_eq!(
        probe_failure_reason(&protocol.into()),
        "Flow protocol failed"
    );
    assert_eq!(
        probe_failure_reason(&anyhow::anyhow!("secret")),
        "Connection failed"
    );
    let missing = anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "/private/secret",
    ));
    assert_eq!(probe_failure_reason(&missing), "endpoint not found");
    assert_eq!(
        connection_failure_reason(&missing),
        "connection or local IPC failed: endpoint or registry not found"
    );
}

#[test]
fn only_the_local_certificate_verifier_identifies_a_pin_mismatch() {
    let error = anyhow::Error::new(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::General("server certificate pin mismatch".to_owned()),
    ))
    .context("vector::tls::connect_tcp: TLS handshake failed");
    assert_eq!(
        probe_failure_reason(&error),
        "TLS/Morph handshake failed: server certificate fingerprint mismatch"
    );
    assert_eq!(
        connection_failure_reason(&error),
        "TLS/Morph handshake failed: TLS protocol error"
    );
    let invalid = anyhow::Error::new(rustls::Error::InvalidCertificate(
        rustls::CertificateError::UnknownIssuer,
    ));
    assert_eq!(
        probe_failure_reason(&invalid),
        "certificate validation failed"
    );
}

#[test]
fn probe_quic_errors_preserve_typed_causes_and_discard_remote_reasons() {
    let closed = ConnectionError::ApplicationClosed(quinn::ApplicationClose {
        error_code: 42u32.into(),
        reason: b"unexpected error: server certificate pin mismatch"
            .as_slice()
            .into(),
    });
    let read = std::io::Error::from(quinn::ReadError::ConnectionLost(closed));
    let error = anyhow::Error::new(OpenFlowError::Protocol(
        anyhow::Error::new(read)
            .context("protocol::result::read_setup_result: failed to read result"),
    ));
    assert_eq!(
        probe_failure_reason(&error),
        "Failed to read setup result: QUIC connection closed"
    );
    let write = std::io::Error::from(quinn::WriteError::ConnectionLost(ConnectionError::Reset));
    assert_eq!(
        cleanup_failure_reason(&write.into()),
        "Flow close failed: QUIC connection reset"
    );
    let close = ConnectionError::ConnectionClosed(quinn::ConnectionClose {
        error_code: quinn::TransportErrorCode::crypto(
            rustls::AlertDescription::NoApplicationProtocol.into(),
        ),
        frame_type: None,
        reason: b"secret\nReason  forged".as_slice().into(),
    });
    assert_eq!(
        probe_failure_reason(&close.into()),
        "Portal did not negotiate nw3 ALPN"
    );
    assert_eq!(
        probe_failure_reason(&ConnectionError::TimedOut.into()),
        "QUIC connection timed out"
    );
    assert_eq!(
        probe_failure_reason(&quinn::WriteError::Stopped(123u32.into()).into()),
        "QUIC stream write failed"
    );
}
