// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! QUIC UDP packet identifiers, frame ownership, and MTU retry tests.

use std::task::{Context, Waker};

use super::*;

#[test]
fn packet_id_wrap_skips_zero() {
    let mut zero = 0;
    assert_eq!(take_packet_id(&mut zero), 1);
    assert_eq!(zero, 2);

    let mut next = u32::MAX;
    assert_eq!(take_packet_id(&mut next), u32::MAX);
    assert_eq!(next, 1);
    assert_eq!(take_packet_id(&mut next), 1);
    assert_eq!(next, 2);
}

#[tokio::test]
async fn prepared_data_retries_without_copying_or_consuming_packet_id() {
    let body = [7; 64];
    let mut frame = BytesMut::with_capacity(UDP_HEADER_LEN + body.len());
    frame.extend_from_slice(&encode_udp_data_header(1).unwrap());
    frame.extend_from_slice(&body);
    let frame = frame.freeze();
    let mut packet_id = 4;
    let mut calls = 0;
    let result = send_quic_udp_packet_with(
        1,
        &mut packet_id,
        &frame[UDP_HEADER_LEN..],
        Some(&frame),
        || Some(frame.len()),
        |sent| {
            assert_eq!(sent.as_ptr(), frame.as_ptr());
            assert_eq!(sent, frame);
            calls += 1;
            std::future::ready(if calls == 1 {
                Err(quinn::SendDatagramError::TooLarge)
            } else {
                Ok(())
            })
        },
    )
    .await
    .unwrap();
    assert_eq!(result, UdpDatagramSend::Sent);
    assert_eq!(calls, 2);
    assert_eq!(packet_id, 4);
}

#[tokio::test]
async fn prepared_data_releases_shared_frame_on_cancellation_and_retry_limit() {
    let frame = Bytes::from(vec![0, 0, 0, 1, 7]);
    let mut packet_id = 4;
    {
        let send = send_quic_udp_packet_with(
            1,
            &mut packet_id,
            &frame[UDP_HEADER_LEN..],
            Some(&frame),
            || Some(frame.len()),
            |sent| async move {
                std::future::pending::<()>().await;
                drop(sent);
                Ok(())
            },
        );
        let mut send = std::pin::pin!(send);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert!(!frame.is_unique());
    }
    assert!(frame.is_unique());
    let mut attempts = 0;
    let result = send_quic_udp_packet_with(
        1,
        &mut packet_id,
        &frame[UDP_HEADER_LEN..],
        Some(&frame),
        || Some(frame.len()),
        |_| {
            attempts += 1;
            std::future::ready(Err(quinn::SendDatagramError::TooLarge))
        },
    )
    .await
    .unwrap();
    assert_eq!(result, UdpDatagramSend::DroppedTooLarge);
    assert_eq!(attempts, 2);
    assert_eq!(packet_id, 4);
    assert!(frame.is_unique());
}

#[tokio::test]
async fn prepared_data_fragments_after_mtu_shrink() {
    let body = [5; 64];
    let mut frame = BytesMut::with_capacity(UDP_HEADER_LEN + body.len());
    frame.extend_from_slice(&encode_udp_data_header(1).unwrap());
    frame.extend_from_slice(&body);
    let frame = frame.freeze();
    let mut packet_id = 9;
    let mut limits = [frame.len(), 32].into_iter();
    let mut sent = Vec::new();
    let result = send_quic_udp_packet_with(
        1,
        &mut packet_id,
        &frame[UDP_HEADER_LEN..],
        Some(&frame),
        || limits.next(),
        |bytes| {
            sent.push(bytes);
            std::future::ready(if sent.len() == 1 {
                Err(quinn::SendDatagramError::TooLarge)
            } else {
                Ok(())
            })
        },
    )
    .await
    .unwrap();
    assert_eq!(result, UdpDatagramSend::Sent);
    assert_eq!(packet_id, 10);
    assert_eq!(sent[0].as_ptr(), frame.as_ptr());
    let expected: Vec<_> = encode_udp_fragments(1, 9, &body, 32)
        .unwrap()
        .map(Bytes::from)
        .collect();
    assert_eq!(sent[1..], expected);
}

#[tokio::test]
async fn fragment_retry_uses_new_packet_id_and_new_mtu() {
    let body = [5; 64];
    let mut id = u32::MAX;
    let mut limits = [32, 40].into_iter();
    let mut sent = Vec::new();
    let result = send_quic_udp_packet_with(
        1,
        &mut id,
        &body,
        None,
        || limits.next(),
        |frame| {
            sent.push(frame);
            std::future::ready(if sent.len() == 2 {
                Err(quinn::SendDatagramError::TooLarge)
            } else {
                Ok(())
            })
        },
    )
    .await
    .unwrap();
    assert_eq!(result, UdpDatagramSend::Sent);
    assert_eq!(id, 2);
    let expected: Vec<_> = encode_udp_fragments(1, 1, &body, 40)
        .unwrap()
        .map(Bytes::from)
        .collect();
    assert_eq!(sent[2..], expected);
}
