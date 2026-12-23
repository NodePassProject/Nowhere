// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Normal closure classification and error chains.

use anyhow::anyhow;

use super::*;

#[test]
fn normal_close_preserves_typed_causes_and_rejects_other_errors() {
    let cancelled = anyhow::Error::new(OpenFlowError::Cancelled).context("flow");
    assert!(is_normal_close(&cancelled));
    let closed = quinn::ConnectionError::LocallyClosed;
    assert!(is_normal_close(&anyhow::Error::new(closed.clone())));
    assert!(is_normal_close(&anyhow::Error::new(std::io::Error::other(
        quinn::ReadError::ConnectionLost(closed.clone()),
    ))));
    assert!(is_normal_close(&anyhow::Error::new(
        quinn::WriteError::ConnectionLost(closed)
    )));
    assert!(!is_normal_close(&anyhow::Error::new(OpenFlowError::Setup(
        SetupResult::DialFailed
    ))));
    assert!(!is_normal_close(&anyhow!("operation cancelled")));
    assert!(!is_normal_close(&anyhow::Error::new(
        quinn::ConnectionError::TimedOut
    )));
}
