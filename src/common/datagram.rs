// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared datagram ownership and byte budgets.

use std::sync::Arc;

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) struct BudgetedDatagram {
    pub(crate) payload: Bytes,
    _permit: OwnedSemaphorePermit,
}

impl BudgetedDatagram {
    pub(crate) fn new(payload: Bytes, permit: OwnedSemaphorePermit) -> Self {
        Self {
            payload,
            _permit: permit,
        }
    }
}

pub(crate) fn reserve_udp_budget(
    budget: Arc<Semaphore>,
    payload_len: usize,
) -> Option<OwnedSemaphorePermit> {
    let units = u32::try_from(payload_len).ok()?.max(1);
    budget.try_acquire_many_owned(units).ok()
}
