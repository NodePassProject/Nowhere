// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! CLI runtime shutdown with an active blocking task.

use std::{sync::mpsc, time::Duration};

use super::super::run_cli;

#[test]
fn cli_returns_while_blocking_work_is_still_pending() {
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (finished_tx, finished_rx) = mpsc::channel();

    run_cli(async {
        tokio::task::spawn_blocking(move || {
            started_tx.send(()).unwrap();
            let released = release_rx.recv_timeout(Duration::from_secs(5));
            let _ = finished_tx.send(released);
        });
        tokio::time::timeout(Duration::from_secs(2), started_rx).await??;
        Ok(())
    })
    .unwrap();

    release_tx.send(()).expect("CLI waited for blocking work");
    finished_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("blocking task did not finish")
        .expect("blocking task timed out before CLI returned");
}
