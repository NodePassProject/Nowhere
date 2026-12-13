// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Portal TCP accept error classification.

use std::io::{Error, ErrorKind};

use super::*;

#[test]
fn accept_preserves_retry_resource_and_permanent_classes() {
    for kind in [
        ErrorKind::ConnectionAborted,
        ErrorKind::ConnectionReset,
        ErrorKind::Interrupted,
    ] {
        let error = Error::from(kind);
        assert!(accept_retryable(&error));
        assert!(!accept_resource_exhausted(&error));
    }
    let error = Error::from(ErrorKind::OutOfMemory);
    assert!(accept_resource_exhausted(&error));
    assert!(!accept_retryable(&error));
    for kind in [
        ErrorKind::InvalidInput,
        ErrorKind::PermissionDenied,
        ErrorKind::WouldBlock,
    ] {
        let error = Error::from(kind);
        assert!(!accept_retryable(&error));
        assert!(!accept_resource_exhausted(&error));
    }
    #[cfg(unix)]
    {
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            let error = Error::from_raw_os_error(code);
            assert!(accept_resource_exhausted(&error));
            assert!(!accept_retryable(&error));
        }
        for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK, libc::EPERM] {
            let error = Error::from_raw_os_error(code);
            assert!(!accept_retryable(&error));
            assert!(!accept_resource_exhausted(&error));
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_accept_retries_the_documented_pending_tcp_errors() {
    for code in [
        libc::ENETDOWN,
        libc::EPROTO,
        libc::ENOPROTOOPT,
        libc::EHOSTDOWN,
        libc::ENONET,
        libc::EHOSTUNREACH,
        libc::EOPNOTSUPP,
        libc::ENETUNREACH,
    ] {
        let error = Error::from_raw_os_error(code);
        assert!(accept_retryable(&error), "errno {code}");
        assert!(!accept_resource_exhausted(&error), "errno {code}");
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
#[test]
fn non_linux_accept_does_not_gain_linux_network_errors() {
    for code in [
        libc::ENETDOWN,
        libc::EHOSTUNREACH,
        libc::EOPNOTSUPP,
        libc::ENETUNREACH,
    ] {
        let error = Error::from_raw_os_error(code);
        assert!(!accept_retryable(&error), "errno {code}");
    }
}
