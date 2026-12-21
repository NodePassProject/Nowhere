// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Demand-driven Vector TLS standby connections and single-use ownership.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::task::{Id, JoinSet};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

use super::{PortalClient, TlsFlow, connect_tls, tls_setup_until};

const TARGET: usize = 8;
const CREDIT_TAU: Duration = Duration::from_secs(1);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const BACKOFF_MIN: Duration = Duration::from_secs(3);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

type Transfer = oneshot::Sender<TlsFlow>;

#[derive(Default)]
pub(super) struct Ember {
    tasks: Mutex<JoinSet<()>>,
    state: Arc<Mutex<State>>,
}

struct Ready {
    id: Id,
    publication: u64,
    expires_at: Instant,
    claim: oneshot::Sender<Transfer>,
}

#[derive(Default)]
struct State {
    credit: f64,
    last_demand: Option<Instant>,
    cooldown_until: Option<Instant>,
    backoff: Duration,
    generation: u64,
    connecting: usize,
    last_publication: u64,
    ready: VecDeque<Ready>,
}

impl State {
    fn demand(&mut self, now: Instant) -> usize {
        if let Some(last) = self.last_demand {
            self.credit *=
                (-now.duration_since(last).as_secs_f64() / CREDIT_TAU.as_secs_f64()).exp();
        }
        self.last_demand = Some(now);
        self.credit = (self.credit + 1.0).min(TARGET as f64);
        self.credit.floor() as usize
    }

    fn failed(&mut self, generation: u64, now: Instant) {
        if generation != self.generation || self.cooldown_until.is_some_and(|until| now < until) {
            return;
        }
        self.backoff = (self.backoff * 2).clamp(BACKOFF_MIN, BACKOFF_MAX);
        self.cooldown_until = Some(now + self.backoff);
        self.generation = self.generation.wrapping_add(1);
    }

    fn succeeded(&mut self) {
        if self.cooldown_until.take().is_some() {
            self.generation = self.generation.wrapping_add(1);
        }
        self.backoff = Duration::ZERO;
    }
}

struct Reservation {
    state: Arc<Mutex<State>>,
    id: Option<Id>,
}

impl Reservation {
    fn publish(
        &mut self,
        expires_at: Instant,
        shutdown: &CancellationToken,
    ) -> Option<oneshot::Receiver<Transfer>> {
        let mut state = self.state.lock().unwrap();
        if shutdown.is_cancelled() || Instant::now() >= expires_at {
            return None;
        }
        let (claim, claimed) = oneshot::channel();
        let id = tokio::task::id();
        state.connecting -= 1;
        self.id = Some(id);
        state.succeeded();
        state.last_publication += 1;
        let publication = state.last_publication;
        state.ready.push_back(Ready {
            id,
            publication,
            expires_at,
            claim,
        });
        Some(claimed)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap();
        match self.id {
            Some(id) => state.ready.retain(|entry| entry.id != id),
            None => state.connecting -= 1,
        }
    }
}

impl Ember {
    pub(super) async fn claim(&self) -> Option<(TlsFlow, u64)> {
        loop {
            let (claimed, publication) = {
                let mut state = self.state.lock().unwrap();
                let entry = state.ready.pop_front()?;
                if Instant::now() >= entry.expires_at {
                    continue;
                }
                let (transfer, claimed) = oneshot::channel();
                if entry.claim.send(transfer).is_err() {
                    continue;
                }
                (claimed, state.last_publication)
            };
            if let Ok(stream) = claimed.await {
                return Some((stream, publication));
            }
        }
    }

    pub(super) fn refill(&self, client: &PortalClient) {
        let mut tasks = self.tasks.lock().unwrap();
        if client.shutdown.is_cancelled() {
            return;
        }
        while tasks.try_join_next().is_some() {}
        let ttl = standby_ttl(client.config.handshake_timeout);
        let (count, generation, deadline) = {
            let mut state = self.state.lock().unwrap();
            let now = Instant::now();
            let target = state.demand(now);
            if ttl.is_zero() || state.cooldown_until.is_some_and(|until| now < until) {
                return;
            }
            state
                .ready
                .retain(|entry| now < entry.expires_at && !entry.claim.is_closed());
            let count = target
                .saturating_sub(state.connecting + state.ready.len())
                .min(TARGET.saturating_sub(tasks.len()));
            state.connecting += count;
            (count, state.generation, now + client.flow_setup_timeout)
        };
        for _ in 0..count {
            let reservation = Reservation {
                state: self.state.clone(),
                id: None,
            };
            let config = client.config.clone();
            let tls = client.tls.clone();
            let key = client.credentials.vector_key;
            let shutdown = client.shutdown.clone();
            tasks.spawn(async move {
                let established = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return,
                    result = tls_setup_until(deadline, async {
                        let mut stream = connect_tls(&config, &tls, key).await?;
                        stream.1.flush().await?;
                        Ok::<_, anyhow::Error>(stream)
                    }) => result,
                };
                let Ok(Ok(stream)) = established else {
                    if !shutdown.is_cancelled() {
                        reservation
                            .state
                            .lock()
                            .unwrap()
                            .failed(generation, Instant::now());
                    }
                    return;
                };
                standby(stream, reservation, Instant::now() + ttl, &shutdown).await;
            });
        }
    }

    pub(super) fn invalidate(&self, publication: u64) {
        self.state
            .lock()
            .unwrap()
            .ready
            .retain(|entry| entry.publication > publication);
    }

    pub(super) async fn close(&self, deadline: Instant) {
        self.state.lock().unwrap().ready.clear();
        let drain = || async {
            while poll_fn(|cx| self.tasks.lock().unwrap().poll_join_next(cx))
                .await
                .is_some()
            {}
        };
        if timeout_at(deadline, drain()).await.is_err() {
            self.tasks.lock().unwrap().abort_all();
            drain().await;
        }
    }
}

async fn standby(
    mut stream: TlsFlow,
    mut reservation: Reservation,
    expires_at: Instant,
    shutdown: &CancellationToken,
) {
    if let Some(claimed) = reservation.publish(expires_at, shutdown) {
        let mut byte = [0];
        let transfer = tokio::select! {
            biased;
            _ = shutdown.cancelled() => None,
            _ = stream.0.read(&mut byte) => None,
            _ = sleep_until(expires_at) => None,
            result = claimed => result.ok(),
        };
        if let Some(transfer) = transfer
            && Instant::now() < expires_at
            && !shutdown.is_cancelled()
        {
            match transfer.send(stream) {
                Ok(()) => return,
                Err(returned) => stream = returned,
            }
        }
    }
    drop(reservation);
    let _ = timeout(CLOSE_TIMEOUT, stream.1.shutdown()).await;
}

fn standby_ttl(hs: Duration) -> Duration {
    let margin = Duration::from_millis(500).max(hs / 10);
    if hs > margin {
        (hs - margin).min(Duration::from_secs(27))
    } else {
        hs / 2
    }
}

#[cfg(test)]
#[path = "../../tests/vector/client/ember/mod.rs"]
mod tests;
