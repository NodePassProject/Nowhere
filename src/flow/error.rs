// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Flow setup errors and normal closure classification.

use crate::protocol::SetupResult;

#[derive(Debug)]
pub(crate) enum OpenFlowError {
    Cancelled,
    Setup(SetupResult),
    Transport(anyhow::Error),
    Protocol(anyhow::Error),
}

impl OpenFlowError {
    pub(crate) fn setup_result(&self) -> Option<SetupResult> {
        match self {
            Self::Setup(result) => Some(*result),
            Self::Cancelled | Self::Transport(_) | Self::Protocol(_) => None,
        }
    }
}

impl std::fmt::Display for OpenFlowError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("operation cancelled"),
            Self::Setup(result) => write!(formatter, "flow setup rejected: {}", result.as_str()),
            Self::Transport(_) => formatter.write_str("flow transport failed"),
            Self::Protocol(_) => formatter.write_str("flow protocol failed"),
        }
    }
}

impl std::error::Error for OpenFlowError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) | Self::Protocol(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

pub(crate) fn is_normal_close(error: &anyhow::Error) -> bool {
    fn closed(error: &(dyn std::error::Error + 'static)) -> bool {
        if let Some(error) = error.downcast_ref::<quinn::ConnectionError>() {
            return matches!(error, quinn::ConnectionError::LocallyClosed)
                || matches!(error, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == 0u32.into());
        }
        if let Some(error) = error.downcast_ref::<std::io::Error>() {
            return error.get_ref().is_some_and(|error| closed(error));
        }
        if let Some(error) = error.downcast_ref::<quinn::ReadError>() {
            return matches!(error, quinn::ReadError::ConnectionLost(error) if closed(error));
        }
        if let Some(error) = error.downcast_ref::<quinn::WriteError>() {
            return matches!(error, quinn::WriteError::ConnectionLost(error) if closed(error));
        }
        error.is::<OpenFlowError>()
            && matches!(
                error.downcast_ref::<OpenFlowError>(),
                Some(OpenFlowError::Cancelled)
            )
    }
    error.chain().any(closed)
}

#[cfg(test)]
#[path = "../tests/flow/error.rs"]
mod tests;
