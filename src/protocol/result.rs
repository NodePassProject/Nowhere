// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Single-byte flow setup result shared by stream transports.

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const SETUP_RESULT_LEN: usize = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SetupResult {
    Ready = 0,
    InvalidRequest = 1,
    FlowLimit = 2,
    DialFailed = 3,
    InternalError = 4,
}

impl SetupResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::InvalidRequest => "invalid request",
            Self::FlowLimit => "flow limit",
            Self::DialFailed => "dial failed",
            Self::InternalError => "internal error",
        }
    }
}

impl TryFrom<u8> for SetupResult {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            0 => Ok(Self::Ready),
            1 => Ok(Self::InvalidRequest),
            2 => Ok(Self::FlowLimit),
            3 => Ok(Self::DialFailed),
            4 => Ok(Self::InternalError),
            value => bail!("protocol::result: invalid setup result: {value}"),
        }
    }
}

pub const fn encode_setup_result(result: SetupResult) -> [u8; SETUP_RESULT_LEN] {
    [result as u8]
}

pub fn decode_setup_result(bytes: &[u8]) -> Result<SetupResult> {
    if bytes.len() != SETUP_RESULT_LEN {
        bail!(
            "protocol::result::decode_setup_result: invalid result length: {}",
            bytes.len()
        );
    }
    bytes[0].try_into()
}

pub async fn write_setup_result<W: AsyncWrite + Unpin>(
    writer: &mut W,
    result: SetupResult,
) -> Result<()> {
    writer
        .write_all(&encode_setup_result(result))
        .await
        .context("protocol::result::write_setup_result: failed to write result")
}

pub async fn read_setup_result<R: AsyncRead + Unpin>(reader: &mut R) -> Result<SetupResult> {
    let mut byte = [0; SETUP_RESULT_LEN];
    reader
        .read_exact(&mut byte)
        .await
        .context("protocol::result::read_setup_result: failed to read result")?;
    decode_setup_result(&byte)
}

#[cfg(test)]
#[path = "../tests/protocol/result.rs"]
mod tests;
