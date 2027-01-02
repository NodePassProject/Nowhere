// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! CLI configuration validation and secret redaction.

use super::super::start;

#[tokio::test]
async fn fingerprint_rejects_invalid_raw_share_links_before_network_access() {
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    for (raw, expected) in [
        (
            format!("nowhere://{KEY}@localhost:2000?morph=2&grade=core"),
            "morph must be 0 or 1",
        ),
        (
            format!("nowhere://{KEY}@localhost/tcp:2006/%2e%2e/udp:2017#Name"),
            "must not contain '.' or '..' segments",
        ),
    ] {
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            start(vec!["nowhere".to_owned(), "fingerprint".to_owned(), raw]),
        )
        .await
        .expect("invalid share link attempted network access")
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("invalid nowhere share link"), "{message}");
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains(KEY), "{message}");
    }
}

#[tokio::test]
async fn invalid_configuration_urls_fail_before_service_startup_with_safe_errors() {
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    for (raw, expected) in [
        (format!("portal://{KEY}@:2000"), "empty host"),
        (
            format!("ftp://{KEY}@localhost:2000"),
            "scheme must be portal, vector or egress",
        ),
        (
            format!("portal://{KEY}@*:2000?out=egress&dial=auto"),
            "out=egress conflicts with explicit dial",
        ),
        (
            format!("portal://{KEY}@*:2000?out=invalid"),
            "expected HOST:PORT",
        ),
        (
            format!("portal://{KEY}@*/tcp:2000/../udp:2001"),
            "must not contain '.' or '..' segments",
        ),
        (
            format!("portal://{KEY}@127.0.0.1:2000?rate="),
            "rate must be a non-negative integer",
        ),
        (
            format!("vector://{KEY}@localhost:2000?in=127.0.0.1:1080&etar=-1"),
            "etar must be a non-negative integer",
        ),
        (
            format!("egress://{KEY}@localhost:2000?etar=2147483648"),
            "etar must be a non-negative integer",
        ),
        (
            format!("portal://{KEY}@127.0.0.1/tcp:2000?turbo="),
            "turbo must be 0 or 1",
        ),
        (
            format!("vector://{KEY}@localhost:2000?in=127.0.0.1:1080&turbo=2&turbo=1"),
            "turbo must be 0 or 1",
        ),
        (
            format!("egress://{KEY}@localhost:2000?turbo=true"),
            "turbo must be 0 or 1",
        ),
        (
            format!("portal://{KEY}@127.0.0.1:2000?morph=2&grade=core"),
            "morph must be 0 or 1",
        ),
        (
            format!("egress://{KEY}@localhost:2000?morph=0&grade=bad"),
            "grade must be full or core",
        ),
    ] {
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            start(vec!["nowhere".into(), raw]),
        )
        .await
        .expect("invalid config started service")
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains(KEY));
    }
}

#[tokio::test]
async fn service_key_rejections_identify_the_role_without_starting_a_service() {
    const INVALID: &str = "do-not-print-this-secret";
    for (role, context, ingress) in [
        ("portal", "Portal listener", ""),
        ("vector", "Vector configuration", "in=127.0.0.1:1080"),
        ("egress", "Egress configuration", ""),
    ] {
        let raw = format!("{role}://{INVALID}@unresolvable.invalid:2000?{ingress}");
        let error = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            start(vec!["nowhere".into(), raw]),
        )
        .await
        .expect("invalid key attempted service startup")
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains(context));
        assert!(message.contains("exactly 32 lowercase hexadecimal characters"));
        assert!(message.contains("nowhere generate-key"));
        assert!(!message.contains(INVALID));
    }
}

#[tokio::test]
async fn toolbox_commands_reject_invalid_keys_before_connecting_without_leaking_them() {
    const KEY: &str = "do-not-print-this-secret";
    for (command, scheme) in [("probe", "vector"), ("fingerprint", "nowhere")] {
        let mut arguments = vec![
            "nowhere".to_owned(),
            command.to_owned(),
            format!("{scheme}://{KEY}@127.0.0.1:9?morph=0"),
        ];
        if command == "probe" {
            arguments.push("127.0.0.1:80".to_owned());
        }
        let error = tokio::time::timeout(std::time::Duration::from_secs(1), start(arguments))
            .await
            .expect("invalid key attempted network access")
            .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("shared key must be exactly 32 lowercase hexadecimal characters"),
            "{message}"
        );
        assert!(message.contains("use nowhere generate-key"), "{message}");
        assert!(!message.contains(KEY), "{message}");
        assert!(!message.contains("127.0.0.1"), "{message}");
    }
}
