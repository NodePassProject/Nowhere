// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared client connection configuration, TLS, and QUIC.

mod config;
mod quic;
mod tls;

pub(crate) use config::{CarrierMode, PortalClientConfig};
pub(crate) use quic::connect_quic;
pub(crate) use tls::{ClientTls, fetch_certificate_fingerprint, require_quic_nw3};
