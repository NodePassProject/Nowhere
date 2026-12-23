// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared TLS flow requests and READY results.

use anyhow::Result;
use tokio::io::AsyncWriteExt;

use crate::protocol::{FlowRequest, SetupResult, encode_flow_request_into};

use super::{BoxReader, BoxWriter, OpenFlowError};

pub(crate) async fn write_start(writer: &mut BoxWriter, flow: FlowRequest<'_>) -> Result<()> {
    let mut request = [0; crate::protocol::TARGET_MAX_ENCODED_LEN + 1];
    let length = encode_flow_request_into(flow, &mut request)?;
    writer.write_all(&request[..length]).await?;
    writer.flush().await?;
    Ok(())
}

pub(crate) async fn read_ready(reader: &mut BoxReader) -> std::result::Result<(), OpenFlowError> {
    let result = crate::protocol::read_setup_result(reader)
        .await
        .map_err(OpenFlowError::Protocol)?;
    match result {
        SetupResult::Ready => Ok(()),
        result => Err(OpenFlowError::Setup(result)),
    }
}
