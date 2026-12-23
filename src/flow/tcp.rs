// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! TCP tunnel I/O and carrier ownership.

use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::protocol::Carrier;

use super::{BoxReader, BoxWriter, FlowGuard};

pub(crate) struct TcpTunnel {
    reader: BoxReader,
    writer: BoxWriter,
    _guard: TcpTunnelGuard,
    carrier: Carrier,
    connection: Option<quinn::Connection>,
}

pub(crate) struct TcpTunnelGuard {
    pub(crate) _flow: Option<FlowGuard>,
}

impl TcpTunnel {
    pub(crate) fn new(
        reader: BoxReader,
        writer: BoxWriter,
        carrier: Carrier,
        guard: TcpTunnelGuard,
        connection: Option<quinn::Connection>,
    ) -> Self {
        Self {
            reader,
            writer,
            _guard: guard,
            carrier,
            connection,
        }
    }

    pub(crate) fn connection(&self) -> &Option<quinn::Connection> {
        &self.connection
    }

    pub(crate) fn parts_mut(
        &mut self,
    ) -> (&mut BoxReader, &mut BoxWriter, &Option<quinn::Connection>) {
        (&mut self.reader, &mut self.writer, &self.connection)
    }

    pub(crate) fn carrier(&self) -> Carrier {
        self.carrier
    }

    pub(crate) fn into_parts(
        self,
    ) -> (
        BoxReader,
        BoxWriter,
        TcpTunnelGuard,
        Option<quinn::Connection>,
    ) {
        (self.reader, self.writer, self._guard, self.connection)
    }

    pub(crate) async fn close(mut self) -> std::io::Result<()> {
        self.writer.shutdown().await
    }
}

pub(crate) async fn wait_connection_closed(connection: &Option<quinn::Connection>) {
    match connection {
        Some(connection) => {
            connection.closed().await;
        }
        None => std::future::pending().await,
    }
}

impl AsyncRead for TcpTunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.reader.as_mut().poll_read(cx, buffer)
    }
}

impl AsyncWrite for TcpTunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.writer.as_mut().poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        self.writer.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.writer.as_mut().poll_shutdown(cx)
    }
}
