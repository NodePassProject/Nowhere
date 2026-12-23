// Copyright (C) 2026 NodePassProject <https://github.com/NodePassProject>
// SPDX-License-Identifier: GPL-3.0-only

//! Shared Ember test fixtures and inspection helpers.

mod inventory;
mod setup;

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};

use tokio::io::{AsyncWrite, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::common::Logger;
use crate::protocol::{
    AuthTransport, ConnectionRole, FlowKind, FlowRequest, SetupResult, Target, read_auth_frame,
    read_flow_start, read_request, write_setup_result,
};
use crate::telemetry::Stats;
use crate::transport::MorphTcpStream;
use crate::vector::{BoxReader, BoxWriter, OpenFlowError, PortalClientConfig, TcpTunnelGuard};

use super::*;

const LIMIT: Duration = Duration::from_secs(3);

impl PortalClient {
    pub(crate) fn ember_ready_count(&self) -> usize {
        self.ember
            .as_ref()
            .unwrap()
            .state
            .lock()
            .unwrap()
            .ready
            .len()
    }
}

struct Fixture {
    client: Arc<PortalClient>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
}

impl Fixture {
    async fn new(setup_timeout: Duration, service: bool) -> Self {
        let url =
            url::Url::parse("portal://0123456789abcdef0123456789abcdef@127.0.0.1:2000").unwrap();
        let (_, tls, _) = crate::common::new_server_configs_with_reload_interval(
            &url,
            Duration::from_secs(3600),
            Logger,
        )
        .unwrap();
        let pin = crate::tls_test_support::server_certificate_pin(&tls);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = url::Url::parse(&format!(
            "vector://0123456789abcdef0123456789abcdef@{}/tcp:{}?morph=0&pin={pin}",
            listener.local_addr().unwrap().ip(),
            listener.local_addr().unwrap().port(),
        ))
        .unwrap();
        let (config, credentials) = PortalClientConfig::from_probe_url(&url).unwrap();
        let stats = Arc::new(Stats::default());
        let shutdown = CancellationToken::new();
        let mut client = if service {
            PortalClient::for_service(config, &credentials, 4096, stats, shutdown)
        } else {
            PortalClient::new(config, &credentials, 4096, stats, false, shutdown)
        }
        .unwrap();
        Arc::get_mut(&mut client).unwrap().flow_setup_timeout = setup_timeout;
        Self {
            client,
            listener,
            acceptor: TlsAcceptor::from(tls),
        }
    }

    fn ember(&self) -> &Ember {
        self.client.ember.as_ref().unwrap()
    }

    async fn accept(&self) -> TlsStream<MorphTcpStream<TcpStream>> {
        let (socket, _) = self.listener.accept().await.unwrap();
        self.authenticate(socket).await
    }

    async fn authenticate(&self, socket: TcpStream) -> TlsStream<MorphTcpStream<TcpStream>> {
        let (socket, _) = MorphTcpStream::accept_bootstrap(socket, None)
            .await
            .unwrap();
        let mut stream = self.acceptor.accept(socket).await.unwrap();
        let mut exporter = [0; 32];
        stream
            .get_ref()
            .1
            .export_keying_material(
                &mut exporter,
                crate::protocol::AUTH_EXPORTER_LABEL,
                Some(&[]),
            )
            .unwrap();
        assert_eq!(
            read_auth_frame(
                &mut stream,
                &self.client.credentials,
                AuthTransport::TlsTcp,
                &exporter
            )
            .await
            .unwrap(),
            ConnectionRole::Vector
        );
        stream
    }

    async fn close(&self) {
        self.client.close(Instant::now() + LIMIT).await;
        if let Some(ember) = &self.client.ember {
            let state = ember.state.lock().unwrap();
            assert_eq!(state.connecting, 0);
            assert!(state.ready.is_empty());
            drop(state);
            assert!(ember.tasks.lock().unwrap().is_empty());
        }
    }

    async fn no_accept(&self) {
        assert!(
            timeout(Duration::from_millis(30), self.listener.accept())
                .await
                .is_err()
        );
    }
}

async fn wait_for(mut predicate: impl FnMut() -> bool) {
    timeout(LIMIT, async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

fn reservation(ember: &Ember) -> Reservation {
    ember.state.lock().unwrap().connecting += 1;
    Reservation {
        state: ember.state.clone(),
        id: None,
    }
}

async fn insert(fixture: &Fixture, reader: BoxReader, writer: BoxWriter, ttl: Duration) {
    let ember = fixture.ember();
    let before = fixture.client.ember_ready_count();
    {
        let reservation = reservation(ember);
        let shutdown = fixture.client.shutdown.clone();
        ember.tasks.lock().unwrap().spawn(async move {
            standby(
                (reader, writer, TcpTunnelGuard { _flow: None }),
                reservation,
                Instant::now() + ttl,
                &shutdown,
            )
            .await;
        });
    }
    wait_for(|| fixture.client.ember_ready_count() == before + 1).await;
}

async fn inject(fixture: &Fixture) -> DuplexStream {
    let (stream, peer) = tokio::io::duplex(64);
    let (reader, writer) = tokio::io::split(stream);
    insert(fixture, Box::pin(reader), Box::pin(writer), LIMIT).await;
    peer
}

fn suppress_refill(fixture: &Fixture) {
    let mut state = fixture.ember().state.lock().unwrap();
    state.cooldown_until = Some(Instant::now() + LIMIT);
}

async fn request(stream: &mut (impl tokio::io::AsyncRead + Unpin), kind: FlowKind) {
    assert_eq!(read_flow_start(stream).await.unwrap(), Some(kind));
    if kind == FlowKind::Tcp {
        assert_eq!(
            read_request(stream).await.unwrap(),
            Target::domain("example.com", 443).unwrap()
        );
    }
}

async fn reply(stream: &mut (impl AsyncWrite + Unpin), result: SetupResult) {
    write_setup_result(stream, result).await.unwrap();
    stream.flush().await.unwrap();
}
