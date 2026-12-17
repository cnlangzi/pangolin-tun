//! How many requests a single tunnel carries at the same time.

mod common;

use std::time::{Duration, Instant};

use common::{AuthReply, DEADLINE, Gateway, QuicMode, UpgradeReply, client, echo_backend};
use pangolin_tun::{
    SessionOutcome, TransportKind, TransportSelector, encode_connect, read_crlf_line,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The tunnel carries far more than a hundred concurrent streams.
///
/// The limit that used to bind was the QUIC transport parameter
/// `max_concurrent_bidi_streams`, which the library defaults to 100.
/// The hundred-and-first stream waited for another one to be closed,
/// and the request that waited saw a 502 once the connect timeout was
/// over.
#[tokio::test]
async fn quic_tunnel_supports_more_than_100_concurrent_streams() {
    let gateway = Gateway::bind(QuicMode::Serve, AuthReply::Accept, UpgradeReply::Accept).await;
    let (backend_port, _backend) = echo_backend().await;
    let dir = tempfile::tempdir().unwrap();
    let client = client(dir.path(), &gateway, TransportSelector::Quic);

    let task = tokio::spawn(async move { client.connect_once().await });
    let session = tokio::time::timeout(DEADLINE, gateway.accept_quic())
        .await
        .expect("the gateway must not hang")
        .into_session();

    // The streams stay open: a stream that was closed right away
    // would hand its slot to the next one, and the limit would never
    // be reached.
    let mut held = Vec::new();
    tokio::time::timeout(DEADLINE, async {
        for _ in 0..500 {
            held.push(session.open_stream().await.expect("the stream must open"));
        }
    })
    .await
    .expect("the streams must open");

    // The 501st stream opens at once — and carries bytes.
    let started = Instant::now();
    let mut extra = session.open_stream().await.expect("the stream must open");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the 501st stream must open at once, not after {:?}",
        started.elapsed()
    );

    extra
        .write_all(&encode_connect("127.0.0.1", backend_port))
        .await
        .unwrap();
    extra.flush().await.unwrap();
    let reply = read_crlf_line(&mut extra).await.unwrap();
    assert_eq!(reply, "OK", "the tun must accept the target");

    extra.write_all(b"ping").await.unwrap();
    extra.flush().await.unwrap();
    let mut echoed = [0u8; 4];
    extra.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping", "the stream must carry the bytes");

    // One of the 500 held streams still works: the streams that were
    // open are not only open, they carry bytes.
    let first = held.first_mut().expect("the streams must be held");
    first
        .write_all(&encode_connect("127.0.0.1", backend_port))
        .await
        .unwrap();
    first.flush().await.unwrap();
    let reply = read_crlf_line(first).await.unwrap();
    assert_eq!(reply, "OK", "the tun must accept the target");
    first.write_all(b"ping").await.unwrap();
    first.flush().await.unwrap();
    let mut echoed = [0u8; 4];
    first.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping", "the held stream must carry the bytes");

    session.close();
    let outcome = tokio::time::timeout(DEADLINE, task)
        .await
        .expect("the session must not hang")
        .expect("the client must not panic");
    match outcome {
        SessionOutcome::Ended { transport } | SessionOutcome::Errored { transport, .. } => {
            assert_eq!(transport, TransportKind::Quic)
        }
        other => panic!("the session must have run over QUIC: {other:?}"),
    }
}
