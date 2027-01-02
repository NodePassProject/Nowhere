// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! QUIC socket delegation, batch duplication, and send failure semantics.

use std::sync::Mutex;
use std::task::Waker;

use quinn::udp::EcnCodepoint;

use super::*;

#[derive(Debug, Default)]
struct Socket {
    calls: Mutex<usize>,
    fail: Option<(usize, io::ErrorKind)>,
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        unreachable!()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        assert_eq!(transmit.destination, "127.0.0.1:443".parse().unwrap());
        assert_eq!(transmit.src_ip, Some("127.0.0.1".parse().unwrap()));
        assert_eq!(transmit.ecn, Some(EcnCodepoint::Ect0));
        assert_eq!(transmit.contents, b"AAAABBBBCCCCDD");
        assert_eq!(transmit.segment_size, Some(4));
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        if let Some((index, kind)) = self.fail
            && index == *calls
        {
            return Err(io::Error::new(kind, "original error"));
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        _: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        bufs[0][..4].copy_from_slice(b"data");
        meta[0].len = 4;
        meta[0].stride = 2;
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok("127.0.0.1:1000".parse().unwrap())
    }

    fn max_transmit_segments(&self) -> usize {
        8
    }

    fn max_receive_segments(&self) -> usize {
        4
    }

    fn may_fragment(&self) -> bool {
        false
    }
}

#[test]
fn only_primary_success_triggers_a_best_effort_copy_of_the_entire_batch() {
    let transmit = Transmit {
        destination: "127.0.0.1:443".parse().unwrap(),
        ecn: Some(EcnCodepoint::Ect0),
        contents: b"AAAABBBBCCCCDD",
        segment_size: Some(4),
        src_ip: Some("127.0.0.1".parse().unwrap()),
    };
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::PermissionDenied] {
        for index in [1, 2, 3] {
            let raw = Arc::new(Socket {
                fail: Some((index, kind)),
                ..Socket::default()
            });
            let socket = wrap_turbo_udp_socket(raw.clone(), true);
            let result = socket.try_send(&transmit);
            if index == 1 {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), kind);
                assert_eq!(error.to_string(), "original error");
                assert_eq!(*raw.calls.lock().unwrap(), 1);
                socket.try_send(&transmit).unwrap();
                assert_eq!(*raw.calls.lock().unwrap(), 3);
            } else {
                result.unwrap();
                assert_eq!(*raw.calls.lock().unwrap(), 2);
            }
        }
    }
}

#[test]
fn disabled_socket_is_identical_and_enabled_socket_preserves_io_capabilities() {
    let raw: Arc<dyn AsyncUdpSocket> = Arc::new(Socket::default());
    assert!(Arc::ptr_eq(
        &raw,
        &wrap_turbo_udp_socket(raw.clone(), false)
    ));
    let socket = wrap_turbo_udp_socket(raw.clone(), true);
    assert_eq!(socket.local_addr().unwrap(), raw.local_addr().unwrap());
    assert_eq!(socket.max_transmit_segments(), 8);
    assert_eq!(socket.max_receive_segments(), 4);
    assert!(!socket.may_fragment());
    let mut data = [0; 4];
    let mut meta = [RecvMeta::default()];
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        socket.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut data)], &mut meta),
        Poll::Ready(Ok(1))
    ));
    assert_eq!(&data, b"data");
    assert_eq!((meta[0].len, meta[0].stride), (4, 2));
}
