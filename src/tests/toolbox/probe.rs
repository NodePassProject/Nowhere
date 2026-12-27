// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Probe configuration, target setup, transport failures, and diagnostic redaction tests.

use tokio::io::AsyncReadExt;

use crate::flow::OpenFlowError;

use super::*;

#[test]
fn toolbox_configuration_errors_explain_the_failure_without_echoing_values() {
    for (raw, expected) in [
        (
            "vector://0123456789abcdef0123456789abcdef@localhost:2000?rate=secret",
            "rate must be a non-negative integer",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost/tcp:secret",
            "carrier port must contain decimal digits only",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost/secret:2000",
            "unknown carrier",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost:2000?morph=secret",
            "morph must be 0 or 1",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost:2000?morph=0&grade=secret",
            "grade must be full or core",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost:2000?sni=secret:443",
            "sni must be an ASCII DNS name",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost:2000?in=user:secret@localhost:secret",
            "port must be in 1..=65535",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost:2000?rate=-1&in=user:secret%ZZ@localhost:1080&in=localhost:1080",
            "invalid percent encoding in query value",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost:2000?in=user:secret@localhost:0&rate=-1",
            "rate must be a non-negative integer",
        ),
        (
            "vector://0123456789abcdef0123456789abcdef@localhost:2000?rate=%FFsecret",
            "invalid UTF-8 in query value",
        ),
    ] {
        let error = parse_client(&Url::parse(raw).unwrap()).err().unwrap();
        let message = format!("{error:#}");
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("secret"), "{message}");
        assert!(!message.contains("user:"), "{message}");
    }
}

#[tokio::test]
async fn failed_probe_keeps_the_underlying_io_error() {
    let unavailable = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = unavailable.local_addr().unwrap();
    drop(unavailable);
    let client = ProbeClient::parse(
        &Url::parse(&format!(
            "vector://0123456789abcdef0123456789abcdef@{endpoint}"
        ))
        .unwrap(),
    )
    .unwrap();
    let report = client
        .probe(Target::ip("127.0.0.1:80".parse().unwrap()).unwrap())
        .await
        .unwrap();
    let error = report.result.as_ref().unwrap_err();
    assert!(error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused)
    }));
    let (output, success) = format_report(report);
    assert!(!success);
    assert_eq!(
        output.lines().last(),
        Some(" Reason  TCP connection failed: connection refused")
    );
}

#[test]
fn probe_deadline_uses_the_real_flow_setup_budget() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "toolbox::probe::tests::probe_deadline_child",
            "--nocapture",
        ])
        .env("NOW_TEST_PROBE_DEADLINE", "1")
        .env("NOW_FLOW_SETUP_TIMEOUT", "250ms")
        .output()
        .unwrap();
    assert!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout)
                .contains("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[tokio::test]
async fn probe_deadline_child() {
    if std::env::var_os("NOW_TEST_PROBE_DEADLINE").is_none() {
        return;
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = ProbeClient::parse(
        &Url::parse(&format!(
            "vector://0123456789abcdef0123456789abcdef@{}?morph=0&pin={}",
            listener.local_addr().unwrap(),
            "00".repeat(32),
        ))
        .unwrap(),
    )
    .unwrap();
    let peer = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buffer = Vec::new();
        stream.read_to_end(&mut buffer).await.unwrap();
    });
    let report = tokio::time::timeout(
        Duration::from_secs(1),
        client.probe(Target::ip("127.0.0.1:80".parse().unwrap()).unwrap()),
    )
    .await
    .expect("Probe used a separate stage-count budget")
    .unwrap();
    let error = report.result.as_ref().unwrap_err();
    assert!(error.chain().any(|cause| {
        cause
            .downcast_ref::<tokio::time::error::Elapsed>()
            .is_some()
    }));
    assert!(report.elapsed >= Duration::from_millis(250));
    assert!(report.cleanup.is_ok());
    let (output, success) = format_report(report);
    assert!(!success);
    assert_eq!(output.lines().last(), Some(" Reason  Flow setup timed out"));
    tokio::time::timeout(Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
}

fn check_report(
    result: Result<SetupResult>,
    cleanup: Result<()>,
    name: &str,
    carrier: &str,
    reason: Option<&str>,
) {
    let report = ProbeReport {
        endpoint: "portal.example:2000".to_owned(),
        target: "example.com:443".to_owned(),
        carrier: "QUIC",
        elapsed: Duration::from_millis(12),
        result,
        cleanup,
    };
    let (output, success) = format_report(report);
    let mut expected = format!(
        "NOWHERE PROBE
─────────────
 Result  {name}
 Portal  portal.example:2000
 Target  example.com:443
Carrier  {carrier}
  Setup  12 ms"
    );
    if let Some(reason) = reason {
        expected.push_str(&format!("\n Reason  {reason}"));
    }
    assert_eq!(output, expected);
    assert_eq!(success, name == "OK");
}

#[test]
fn probe_output_preserves_success_and_setup_rejections() {
    check_report(Ok(SetupResult::Ready), Ok(()), "OK", "QUIC", None);
    for (result, name) in [
        (SetupResult::InvalidRequest, "INVALID_REQUEST"),
        (SetupResult::FlowLimit, "FLOW_LIMIT"),
        (SetupResult::DialFailed, "DIAL_FAILED"),
        (SetupResult::InternalError, "INTERNAL_ERROR"),
    ] {
        for cleanup in [Ok(()), Err(anyhow::anyhow!("client close timeout"))] {
            check_report(Ok(result), cleanup, name, "—", None);
        }
    }
}

#[test]
fn probe_output_selects_one_redacted_reason_for_the_reported_failure() {
    let failure = anyhow::anyhow!("vector://user:secret@private:1234?pin=secret\nReason  forged");
    check_report(
        Err(OpenFlowError::Transport(failure).into()),
        Err(anyhow::anyhow!("client close timeout")),
        "TRANSPORT_FAILED",
        "—",
        Some("Flow setup failed"),
    );
    for (error, reason) in [
        (
            anyhow::anyhow!("Flow close timeout"),
            "Flow close timed out",
        ),
        (
            anyhow::anyhow!("client close timeout"),
            "Client close timed out",
        ),
        (
            anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "client close timeout",
            )),
            "Flow close failed: connection closed",
        ),
        (anyhow::anyhow!("secret"), "Cleanup failed"),
    ] {
        check_report(
            Ok(SetupResult::Ready),
            Err(error),
            "CLEANUP_FAILED",
            "QUIC",
            Some(reason),
        );
    }
}

#[tokio::test]
async fn quic_probe_reports_a_verified_pin_mismatch() {
    let url = Url::parse("portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000").unwrap();
    let (_, _, server) = crate::common::new_server_configs_with_reload_interval(
        &url,
        Duration::from_secs(3600),
        crate::common::Logger,
    )
    .unwrap();
    let endpoint = quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap();
    let client = ProbeClient::parse(
        &Url::parse(&format!(
            "vector://0123456789abcdef0123456789abcdef@127.0.0.1/udp:{}?morph=0&pin={}",
            endpoint.local_addr().unwrap().port(),
            "00".repeat(32)
        ))
        .unwrap(),
    )
    .unwrap();
    let target = Target::ip("127.0.0.1:80".parse().unwrap()).unwrap();
    let peer = tokio::spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        let _ = incoming.await;
    });
    let report = client.probe(target).await.unwrap();
    peer.abort();
    let (output, success) = format_report(report);
    assert!(!success);
    assert_eq!(
        output.lines().last(),
        Some(" Reason  server certificate fingerprint mismatch")
    );
}
