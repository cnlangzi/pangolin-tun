//! The harness every integration test shares.
//!
//! Everything here is built from the crate's **public** API, so the
//! suite exercises the crate the way a consumer of the published crate
//! does: a gateway that speaks both transports, on one port number.
//!
//! The gateway counts what it saw — the QUIC connections, the TCP
//! connections and the UDP datagrams — so that "the tun did not fall
//! back" is an assertion and not an inference.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pangolin_tun::{
    AuthLine, QuicCert, QuicServerTransport, Result, SessionOutcome, TUNNEL_PROTOCOL_VERSION,
    TransportKind, TransportSelector, TunSettings, TunnelClient, TunnelRole, TunnelStream,
    TunnelTransport, WsUpgradeRequest, YamuxTunnel, bind_endpoint, decode_auth, encode_auth_reply,
    encode_connect, install_crypto_provider, read_crlf_line, read_ws_upgrade_request,
    transport_config, tunnel_over_websocket, write_http_error, write_ws_accept_response,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

/// The longest a test waits for something that should happen at once.
pub const DEADLINE: Duration = Duration::from_secs(15);

/// The longest a test waits for something that waits out a timeout the
/// crate defines — the AUTH reply timeout is 10 seconds.
pub const LONG_DEADLINE: Duration = Duration::from_secs(30);

/// The longest a test waits for a transfer of tens of megabytes.
///
/// A transfer of this size is not instant, and a slow machine must
/// not turn it into a failure.
pub const TRANSFER_DEADLINE: Duration = Duration::from_secs(60);

/// How many bytes a full-duplex transfer carries in each direction.
pub const FULL_DUPLEX_SIZE: usize = 64 * 1024 * 1024;

/// The token the tun is configured with — it proves possession of it
/// instead of sending it.
pub const TOKEN: &str = "secret-token";

/// The name the tun registers under.
pub const NAME: &str = "office";

/// How the QUIC half of the gateway behaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicMode {
    /// A real QUIC endpoint with a self-signed certificate.
    Serve,
    /// A QUIC endpoint that speaks another ALPN: a host that answers
    /// QUIC but is not a tunnel gateway.
    Foreign,
    /// A UDP socket that swallows every datagram: a network that
    /// blocks UDP.
    Blackhole,
}

/// How the gateway answers the tun's AUTH line.
#[derive(Debug, Clone)]
pub enum AuthReply {
    /// `OK <TUNNEL_PROTOCOL_VERSION>`.
    Accept,
    /// `OK <version>` with a different protocol version.
    Version(u32),
    /// `ERR <reason>`.
    Refuse(String),
    /// Nothing at all: the gateway accepts the connection and stays
    /// silent.
    Silent,
}

/// How the gateway answers the WebSocket upgrade request.
#[derive(Debug, Clone)]
pub enum UpgradeReply {
    /// `101 Switching Protocols`, then the yamux tunnel.
    Accept,
    /// `101 Switching Protocols` with a wrong `Sec-WebSocket-Accept`.
    BadAccept,
    /// An HTTP error, e.g. `401 Unauthorized`.
    Refuse { status: u16, reason: String },
    /// Nothing at all: the gateway accepts the connection and stays
    /// silent.
    Silent,
}

/// A QUIC session the gateway accepted.
pub struct QuicSession {
    /// The tun's AUTH line: proof, name, protocol version, the `(ts,
    /// nonce)` pair the proof covers and the diagnostics the tun
    /// reported.
    pub auth: AuthLine,
    /// The transport the session runs on.
    pub transport: Arc<dyn TunnelTransport>,
    /// The QUIC connection, so a test can close the session the way a
    /// gateway that goes away does.
    pub connection: quinn::Connection,
    /// The control stream the tun authenticated on. It stays open for
    /// the whole session: a gateway that dropped it would end the
    /// tun's control stream before the AUTH line was answered.
    pub control: TunnelStream,
}

/// A WebSocket/TCP session the gateway accepted.
pub struct TcpSession {
    /// The tun's upgrade request.
    pub upgrade: WsUpgradeRequest,
    /// The yamux tunnel the session runs on. A refused upgrade has no
    /// tunnel.
    pub tunnel: Option<YamuxTunnel>,
    /// The connection, when the gateway answered nothing. The session
    /// holds it open: dropping it would close the connection and the
    /// tun would see the end of the file instead of the timeout.
    pub stream: Option<TcpStream>,
}

/// A gateway session, on either transport.
pub enum Session {
    /// A session over QUIC.
    Quic(QuicSession),
    /// A session over the WebSocket/TCP transport.
    Tcp(TcpSession),
}

impl QuicSession {
    /// The session as a transport-agnostic session.
    pub fn into_session(self) -> Session {
        Session::Quic(self)
    }

    /// End the session, the way a gateway that goes away does.
    pub fn close(&self) {
        self.connection.close(0u32.into(), b"done");
    }
}

impl TcpSession {
    /// The session as a transport-agnostic session.
    pub fn into_session(self) -> Session {
        Session::Tcp(self)
    }

    /// End the session, the way a gateway that goes away does.
    pub fn close(&self) {
        if let Some(tunnel) = &self.tunnel {
            tunnel.bridge_abort.abort();
        }
    }
}

/// The transport a session outcome names, if it names one.
pub fn outcome_transport(outcome: &SessionOutcome) -> Option<TransportKind> {
    match outcome {
        SessionOutcome::Ended { transport } => Some(*transport),
        SessionOutcome::Errored { transport, .. } => Some(*transport),
        SessionOutcome::NotConnected { transport, .. } => *transport,
        _ => None,
    }
}

/// The current time as a Unix timestamp in seconds.
pub fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl Session {
    /// Open a new stream towards the tun.
    pub async fn open_stream(&self) -> Result<TunnelStream> {
        match self {
            Session::Quic(session) => session.transport.open_stream().await,
            Session::Tcp(session) => {
                let tunnel = session
                    .tunnel
                    .as_ref()
                    .expect("a refused upgrade has no tunnel");
                // The inherent method hands out a yamux stream; the
                // trait method hands out the boxed byte stream the
                // tunnel speaks in.
                TunnelTransport::open_stream(tunnel).await
            }
        }
    }

    /// End the session, the way a gateway that goes away does.
    pub fn close(&self) {
        match self {
            Session::Quic(session) => session.close(),
            Session::Tcp(session) => session.close(),
        }
    }
}

/// A client that has connected to a gateway, and the session the
/// gateway accepted.
pub struct Wired {
    /// The transport the session runs on.
    pub kind: TransportKind,
    /// The gateway the client dialed.
    pub gateway: Gateway,
    /// The session the gateway accepted.
    pub session: Session,
    /// The client's connect-and-serve cycle.
    pub client: tokio::task::JoinHandle<SessionOutcome>,
}

impl Wired {
    /// End the session and wait for the client's outcome.
    ///
    /// The session's receipt comes with it: the gateway's counters say
    /// which transport the session ran on, so a session that quietly
    /// fell back cannot pass.
    pub async fn outcome(self) -> SessionOutcome {
        self.session.close();
        let Self {
            kind,
            gateway,
            client,
            ..
        } = self;
        let outcome = tokio::time::timeout(DEADLINE, client)
            .await
            .expect("the session must not hang")
            .expect("the client must not panic");
        match kind {
            TransportKind::Quic => {
                assert_eq!(
                    gateway.quic_connections(),
                    1,
                    "the tun must have opened exactly one QUIC connection"
                );
                assert_eq!(
                    gateway.tcp_connections(),
                    0,
                    "the tun must not have opened a TCP connection"
                );
            }
            TransportKind::Tcp => {
                assert_eq!(
                    gateway.tcp_connections(),
                    1,
                    "the tun must have opened exactly one TCP connection"
                );
                assert_eq!(
                    gateway.quic_connections(),
                    0,
                    "the tun must not have contacted the QUIC endpoint"
                );
            }
        }
        outcome
    }
}

/// The gateway's shared state.
struct Inner {
    quic_connections: AtomicUsize,
    tcp_connections: AtomicUsize,
    udp_datagrams: Arc<AtomicUsize>,
    quic_sessions: tokio::sync::Mutex<mpsc::UnboundedReceiver<QuicSession>>,
    tcp_sessions: tokio::sync::Mutex<mpsc::UnboundedReceiver<TcpSession>>,
}

/// A test gateway: one address serving both transports.
///
/// The QUIC endpoint and the TCP listener share one port number, the
/// way the production gateway does — so a client that falls back
/// opens a TCP connection to the very address its QUIC attempt went
/// to, and the counters see it.
pub struct Gateway {
    /// The address the tun dials.
    pub addr: String,
    /// The fingerprint of the QUIC certificate; empty when the UDP
    /// port is blackholed.
    pub fingerprint: String,
    inner: Arc<Inner>,
    /// The QUIC endpoint has to outlive the connections it carries:
    /// dropping it tears them down.
    endpoint: Option<quinn::Endpoint>,
    /// The tasks that serve the gateway, so a test can stop it.
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Gateway {
    /// Bind a gateway that serves both transports on one port number.
    ///
    /// The TCP listener takes a port the kernel picks, and the UDP
    /// half is bound on the same number. The two live in separate port
    /// spaces, so the pair almost always fits; when it does not, the
    /// bind is retried with a fresh TCP port.
    pub async fn bind(quic: QuicMode, auth: AuthReply, upgrade: UpgradeReply) -> Gateway {
        Self::bind_inner(None, None, quic, auth, upgrade).await
    }

    /// Bind a gateway on a chosen address.
    ///
    /// The TCP listener takes the address and the UDP half is bound on
    /// the same port number — so a client that falls back opens a TCP
    /// connection to the very address its QUIC attempt went to.
    pub async fn bind_at(
        addr: SocketAddr,
        quic: QuicMode,
        auth: AuthReply,
        upgrade: UpgradeReply,
    ) -> Gateway {
        Self::bind_inner(Some(addr), None, quic, auth, upgrade).await
    }

    /// Bind a gateway that serves a given certificate.
    ///
    /// A gateway that restarts comes back with the certificate it had
    /// before, and a tun that pinned that fingerprint trusts it again.
    pub async fn bind_with_cert(
        cert: QuicCert,
        quic: QuicMode,
        auth: AuthReply,
        upgrade: UpgradeReply,
    ) -> Gateway {
        Self::bind_inner(None, Some(cert), quic, auth, upgrade).await
    }

    /// Bind a gateway on a chosen address that serves a given
    /// certificate — a gateway that restarts where it was.
    pub async fn bind_at_with_cert(
        addr: SocketAddr,
        cert: QuicCert,
        quic: QuicMode,
        auth: AuthReply,
        upgrade: UpgradeReply,
    ) -> Gateway {
        Self::bind_inner(Some(addr), Some(cert), quic, auth, upgrade).await
    }

    /// The common part of the constructors: the gateway's certificate,
    /// its address and the two halves it serves.
    async fn bind_inner(
        wanted: Option<SocketAddr>,
        cert: Option<QuicCert>,
        quic: QuicMode,
        auth: AuthReply,
        upgrade: UpgradeReply,
    ) -> Gateway {
        let cert = cert.unwrap_or_else(|| QuicCert::generate().unwrap());
        let udp_datagrams = Arc::new(AtomicUsize::new(0));
        let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
        let mut last_failure = String::new();
        for _ in 0..16 {
            let mut failure: Option<String> = None;
            let listener = match wanted {
                Some(addr) => match TcpListener::bind(addr).await {
                    Ok(listener) => listener,
                    Err(e) => {
                        last_failure = e.to_string();
                        // The address may still be held by the
                        // listener that is closing: a gateway that
                        // restarts takes its address back a moment
                        // later.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
                None => TcpListener::bind("127.0.0.1:0").await.unwrap(),
            };
            let port = listener.local_addr().unwrap().port();
            let addr = wanted.unwrap_or(SocketAddr::from(([127, 0, 0, 1], port)));

            let endpoint = match quic {
                QuicMode::Serve => match bind_endpoint(addr, &cert) {
                    Ok(endpoint) => Some(endpoint),
                    Err(e) => {
                        failure = Some(e.to_string());
                        None
                    }
                },
                QuicMode::Foreign => match bind_foreign_endpoint(addr, &cert) {
                    Ok(endpoint) => Some(endpoint),
                    Err(e) => {
                        failure = Some(e.to_string());
                        None
                    }
                },
                QuicMode::Blackhole => match UdpSocket::bind(addr).await {
                    Ok(socket) => {
                        let counted = udp_datagrams.clone();
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 2048];
                            loop {
                                if socket.recv_from(&mut buf).await.is_err() {
                                    break;
                                }
                                counted.fetch_add(1, Ordering::SeqCst);
                            }
                        });
                        None
                    }
                    Err(e) => {
                        failure = Some(e.to_string());
                        None
                    }
                },
            };
            if let Some(reason) = failure {
                last_failure = reason;
                if wanted.is_some() {
                    // The address may still be held by the socket
                    // that is closing: a gateway that restarts takes
                    // its address back a moment later.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                continue;
            }

            let (quic_tx, quic_rx) = mpsc::unbounded_channel();
            let (tcp_tx, tcp_rx) = mpsc::unbounded_channel();
            let inner = Arc::new(Inner {
                quic_connections: AtomicUsize::new(0),
                tcp_connections: AtomicUsize::new(0),
                udp_datagrams: udp_datagrams.clone(),
                quic_sessions: tokio::sync::Mutex::new(quic_rx),
                tcp_sessions: tokio::sync::Mutex::new(tcp_rx),
            });

            if let Some(endpoint) = endpoint.clone() {
                let counted = Arc::clone(&inner);
                tasks.push(tokio::spawn(async move {
                    loop {
                        let Some(incoming) = endpoint.accept().await else {
                            break;
                        };
                        // The attempt is counted before the handshake
                        // completes: a tun that reached the gateway and
                        // was refused on trust did open a QUIC
                        // connection.
                        counted.quic_connections.fetch_add(1, Ordering::SeqCst);
                        let Ok(connection) = incoming.await else {
                            continue;
                        };
                        let auth = auth.clone();
                        let tx = quic_tx.clone();
                        tokio::spawn(async move {
                            serve_quic(connection, auth, tx).await;
                        });
                    }
                }));
            }

            let counted = Arc::clone(&inner);
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    counted.tcp_connections.fetch_add(1, Ordering::SeqCst);
                    let upgrade = upgrade.clone();
                    let tx = tcp_tx.clone();
                    tokio::spawn(async move {
                        serve_tcp(stream, upgrade, tx).await;
                    });
                }
            }));

            return Gateway {
                addr: addr.to_string(),
                fingerprint: match quic {
                    QuicMode::Serve | QuicMode::Foreign => cert.fingerprint.clone(),
                    QuicMode::Blackhole => String::new(),
                },
                inner,
                endpoint,
                tasks,
            };
        }
        panic!("the gateway could not be bound: {last_failure}");
    }

    /// The number of QUIC connections the gateway accepted.
    pub fn quic_connections(&self) -> usize {
        self.inner.quic_connections.load(Ordering::SeqCst)
    }

    /// The number of TCP connections the gateway accepted.
    pub fn tcp_connections(&self) -> usize {
        self.inner.tcp_connections.load(Ordering::SeqCst)
    }

    /// The number of UDP datagrams the blackhole received.
    pub fn udp_datagrams(&self) -> usize {
        self.inner.udp_datagrams.load(Ordering::SeqCst)
    }

    /// Accept the tun's QUIC connection, read the AUTH line on the
    /// control stream and answer it the way `auth` says.
    ///
    /// The parsed handshake comes back even when the gateway refuses,
    /// so a test can assert on what the tun sent.
    pub async fn accept_quic(&self) -> QuicSession {
        let mut rx = self.inner.quic_sessions.lock().await;
        rx.recv()
            .await
            .expect("the gateway accepted no QUIC session")
    }

    /// Accept the tun's WebSocket/TCP connection, read the upgrade
    /// request and answer it the way `upgrade` says.
    pub async fn accept_tcp(&self) -> TcpSession {
        let mut rx = self.inner.tcp_sessions.lock().await;
        rx.recv()
            .await
            .expect("the gateway accepted no WebSocket session")
    }

    /// Accept the tun's session on the given transport.
    pub async fn accept(&self, kind: TransportKind) -> Session {
        match kind {
            TransportKind::Quic => Session::Quic(self.accept_quic().await),
            TransportKind::Tcp => Session::Tcp(self.accept_tcp().await),
        }
    }

    /// Accept the tun's session on whichever transport it chose.
    ///
    /// A session that fell back is indistinguishable from a QUIC one
    /// for a test that does not care — and the client's transport
    /// choice is not always the test's to make.
    pub async fn accept_any(&self) -> Session {
        let mut quic = self.inner.quic_sessions.lock().await;
        let mut tcp = self.inner.tcp_sessions.lock().await;
        tokio::select! {
            session = quic.recv() => {
                Session::Quic(session.expect("the gateway accepted no QUIC session"))
            }
            session = tcp.recv() => {
                Session::Tcp(session.expect("the gateway accepted no WebSocket session"))
            }
        }
    }

    /// Stop the gateway and wait for its tasks to end.
    ///
    /// The gateway's address is free for a gateway that takes its
    /// place — the way a restarted gateway comes back on the same
    /// port: the tasks are aborted, the connections are closed and
    /// the endpoint — with it the socket that held the address — is
    /// dropped.
    ///
    /// A session the test still holds keeps the socket alive, so drop
    /// it before stopping the gateway.
    pub async fn stop(mut self) {
        if let Some(endpoint) = &self.endpoint {
            endpoint.close(0u32.into(), b"stopped");
        }
        for task in self.tasks.drain(..) {
            task.abort();
            // Awaiting the aborted task waits for its future to be
            // dropped — and with it the listener that held the
            // address.
            let _ = task.await;
        }
        self.endpoint = None;
    }
}

/// Bind a QUIC endpoint that speaks another ALPN.
///
/// The crate's `bind_endpoint` hardcodes the tunnel's ALPN, so the
/// harness builds its own: a host that answers QUIC but is not a
/// tunnel gateway.
fn bind_foreign_endpoint(addr: SocketAddr, cert: &QuicCert) -> Result<quinn::Endpoint> {
    install_crypto_provider();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert_der.clone());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_der.clone()),
    );
    let provider = rustls::crypto::CryptoProvider::get_default()
        .expect("the crypto provider is installed")
        .clone();
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| pangolin_tun::Error::Invalid(format!("tls protocol versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| {
            pangolin_tun::Error::Invalid(format!("the tunnel certificate is not usable: {e}"))
        })?;
    server_config.alpn_protocols = vec![b"not-a-tunnel/1".to_vec()];
    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(server_config)
        .map_err(|e| pangolin_tun::Error::Invalid(format!("quic server config: {e}")))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));
    config.transport_config(Arc::new(transport_config()));
    quinn::Endpoint::server(config, addr).map_err(|e| {
        pangolin_tun::Error::Io(std::io::Error::other(format!(
            "bind the quic endpoint: {e}"
        )))
    })
}

/// Serve one QUIC session: read the AUTH line on the control stream
/// and answer it.
async fn serve_quic(
    connection: quinn::Connection,
    auth: AuthReply,
    tx: mpsc::UnboundedSender<QuicSession>,
) {
    let transport = Arc::new(QuicServerTransport::new(connection.clone()));
    let Some(Ok(mut control)) = transport.accept_stream().await else {
        return;
    };
    let Ok(line) = read_crlf_line(&mut control).await else {
        return;
    };
    let parsed = decode_auth(line.as_bytes())
        .unwrap_or_else(|e| panic!("the tun's AUTH line must parse: {e}: {line:?}"));
    match auth {
        AuthReply::Accept => {
            let _ = control
                .write_all(&encode_auth_reply(Ok(TUNNEL_PROTOCOL_VERSION)))
                .await;
            let _ = control.flush().await;
        }
        AuthReply::Version(version) => {
            let _ = control.write_all(&encode_auth_reply(Ok(version))).await;
            let _ = control.flush().await;
        }
        AuthReply::Refuse(reason) => {
            let _ = control.write_all(&encode_auth_reply(Err(&reason))).await;
            let _ = control.flush().await;
            // The connection is left to the tun's teardown: closing it
            // here would drop the ERR line before the tun read it.
        }
        AuthReply::Silent => {}
    }
    let _ = tx.send(QuicSession {
        auth: parsed,
        transport,
        connection,
        control,
    });
}

/// Serve one WebSocket/TCP session: read the upgrade request and
/// answer it.
async fn serve_tcp(
    mut stream: TcpStream,
    upgrade: UpgradeReply,
    tx: mpsc::UnboundedSender<TcpSession>,
) {
    let Ok(request) = read_ws_upgrade_request(&mut stream).await else {
        return;
    };
    match upgrade {
        UpgradeReply::Accept => {
            let Some(key) = request.sec_websocket_key.clone() else {
                return;
            };
            if write_ws_accept_response(&mut stream, &key).await.is_err() {
                return;
            }
            let tunnel = tunnel_over_websocket(stream, TunnelRole::Server);
            let _ = tx.send(TcpSession {
                upgrade: request,
                tunnel: Some(tunnel),
                stream: None,
            });
        }
        UpgradeReply::BadAccept => {
            // A `101` with an accept value the client cannot have
            // derived: the tun must refuse the upgrade.
            let resp = "HTTP/1.1 101 Switching Protocols\r\n\
                        Upgrade: websocket\r\n\
                        Connection: Upgrade\r\n\
                        Sec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\
                        \r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            let _ = tx.send(TcpSession {
                upgrade: request,
                tunnel: None,
                stream: None,
            });
        }
        UpgradeReply::Refuse { status, reason } => {
            let _ = write_http_error(&mut stream, status, &reason).await;
            let _ = stream.shutdown().await;
            let _ = tx.send(TcpSession {
                upgrade: request,
                tunnel: None,
                stream: None,
            });
        }
        UpgradeReply::Silent => {
            // Nothing is written and the connection stays open: the
            // tun has to give up on it on its own.
            let _ = tx.send(TcpSession {
                upgrade: request,
                tunnel: None,
                stream: Some(stream),
            });
        }
    }
}

/// A backend that hands every accepted connection to `handle`.
///
/// The closure writes the scenario's behaviour: echo every byte,
/// answer only after the request side closed, emit an endless
/// response, answer with a fixed HTTP status.
///
/// The returned handle is the accept loop: it runs until the test's
/// runtime ends, so a test asserts on the bytes it received rather
/// than on the handle.
pub async fn backend<F, Fut>(handle: F) -> (u16, tokio::task::JoinHandle<()>)
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    backend_at("127.0.0.1:0", handle)
        .await
        .expect("bind the backend")
}

/// A backend bound on a given address.
///
/// The address may be an IPv6 literal (`[::1]:0`) — the returned port
/// is the one the kernel picked.
pub async fn backend_at<F, Fut>(addr: &str, handle: F) -> Result<(u16, tokio::task::JoinHandle<()>)>
where
    F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    let port = listener.local_addr()?.port();
    let handle = Arc::new(handle);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let handle = Arc::clone(&handle);
            tokio::spawn(async move { handle(stream).await });
        }
    });
    Ok((port, task))
}

/// A backend that echoes every byte it receives.
pub async fn echo_backend() -> (u16, tokio::task::JoinHandle<()>) {
    backend(|mut stream| async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n]).await.unwrap();
            stream.flush().await.unwrap();
        }
    })
    .await
}

/// A backend that echoes every byte it receives, **reading and
/// writing at the same time**.
///
/// The two directions are independent: the reader takes what arrives
/// and hands it to the writer, and neither waits for the other. A
/// backend that answers only after it has read everything — or that
/// waits for its answer to be taken before it reads again — stops
/// reading as soon as its peer stops reading, and the two wait for
/// each other.
pub async fn full_duplex_echo_backend() -> (u16, tokio::task::JoinHandle<()>) {
    backend(|stream| async move {
        let (mut reader, mut writer) = tokio::io::split(stream);
        // The channel is unbounded on purpose: the reader must never
        // wait for the writer, or the backend stops reading and the
        // peer stops writing.
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writing = tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                if writer.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = writer.flush().await;
            }
        });
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            let n = match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
        drop(tx);
        let _ = writing.await;
    })
    .await
}

/// A tun client for `address`, with its state files in `dir`.
pub fn client_at(dir: &Path, address: &str, transport: TransportSelector) -> TunnelClient {
    let settings = TunSettings {
        server: address.to_string(),
        token: TOKEN.to_string(),
        name: NAME.to_string(),
        transport,
        pin_path: dir.join("tun.pins"),
        quic_failure_path: dir.join("tun.quic-fail"),
    };
    TunnelClient::new(settings)
}

/// A tun client for `gateway`, with its state files in `dir`.
pub fn client(dir: &Path, gateway: &Gateway, transport: TransportSelector) -> TunnelClient {
    client_at(dir, &gateway.addr, transport)
}

/// The transport selector that pins a client to `kind`.
pub fn selector_for(kind: TransportKind) -> TransportSelector {
    match kind {
        TransportKind::Quic => TransportSelector::Quic,
        TransportKind::Tcp => TransportSelector::Tcp,
    }
}

/// Wait for the backend to report what it received, within the
/// deadline.
pub async fn received<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> T {
    tokio::time::timeout(DEADLINE, rx.recv())
        .await
        .expect("the backend must not hang")
        .expect("the backend reported nothing")
}

/// Write `bytes` into the tunnel and read the same number of bytes
/// back, within the deadline.
pub async fn round_trip(stream: &mut TunnelStream, bytes: &[u8]) -> Vec<u8> {
    tokio::time::timeout(DEADLINE, stream.write_all(bytes))
        .await
        .expect("the request must not hang")
        .expect("write the request");
    tokio::time::timeout(DEADLINE, stream.flush())
        .await
        .expect("the request must not hang")
        .expect("flush the request");
    let mut echoed = vec![0u8; bytes.len()];
    tokio::time::timeout(DEADLINE, stream.read_exact(&mut echoed))
        .await
        .expect("the answer must not hang")
        .expect("read the answer");
    echoed
}

/// Run a scenario once per transport.
///
/// The gateway serves the transport, the client dials it with the
/// transport pinned, and the body drives the session the gateway
/// accepted.
pub async fn each_transport<B, Fut>(body: B)
where
    B: Fn(Wired) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    each_transport_within(DEADLINE, body).await;
}

/// Run a scenario once per transport, with a deadline of the
/// scenario's own.
///
/// A scenario that moves tens of megabytes needs more time than one
/// that exchanges a ping.
pub async fn each_transport_within<B, Fut>(deadline: Duration, body: B)
where
    B: Fn(Wired) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    for kind in [TransportKind::Quic, TransportKind::Tcp] {
        let gateway = Gateway::bind(QuicMode::Serve, AuthReply::Accept, UpgradeReply::Accept).await;
        let dir = tempfile::tempdir().unwrap();
        let client = client(dir.path(), &gateway, selector_for(kind));
        let task = tokio::spawn(async move { client.connect_once().await });
        let session = tokio::time::timeout(DEADLINE, gateway.accept(kind))
            .await
            .expect("the gateway must not hang");
        tokio::time::timeout(
            deadline,
            body(Wired {
                kind,
                gateway,
                session,
                client: task,
            }),
        )
        .await
        .expect("the scenario must not hang");
    }
}

/// Write [`FULL_DUPLEX_SIZE`] bytes into the tunnel and read the same
/// number of bytes back — at the same time.
///
/// The two directions run at once: a splice that reads one direction
/// and writes the other, one after the other, fills both socket
/// buffers and waits for a peer that waits for it.
pub async fn full_duplex_transfer(stream: TunnelStream) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sending = tokio::spawn(async move {
        let chunk = vec![0x5au8; 64 * 1024];
        let mut sent = 0;
        while sent < FULL_DUPLEX_SIZE {
            let n = chunk.len().min(FULL_DUPLEX_SIZE - sent);
            writer
                .write_all(&chunk[..n])
                .await
                .expect("write the request");
            sent += n;
        }
        writer.flush().await.expect("flush the request");
    });

    let mut received = 0;
    let mut buf = vec![0u8; 64 * 1024];
    while received < FULL_DUPLEX_SIZE {
        let n = reader.read(&mut buf).await.expect("read the answer");
        assert!(n > 0, "the tunnel ended before the answer was complete");
        assert!(
            buf[..n].iter().all(|byte| *byte == 0x5a),
            "the answer must be the bytes that were sent"
        );
        received += n;
    }

    sending.await.expect("the writer must not panic");
}

/// Open a stream to the tun and write the CONNECT instruction.
pub async fn open_stream(session: &Session, host: &str, port: u16) -> TunnelStream {
    open_raw_stream(session, &encode_connect(host, port)).await
}

/// Open a stream to the tun and write the given bytes verbatim.
///
/// A test uses it to send an instruction the codec would never
/// produce — a malformed one, or one that is longer than the line
/// bound.
pub async fn open_raw_stream(session: &Session, bytes: &[u8]) -> TunnelStream {
    let mut stream = tokio::time::timeout(DEADLINE, session.open_stream())
        .await
        .expect("the stream must not hang")
        .expect("open the stream");
    tokio::time::timeout(DEADLINE, stream.write_all(bytes))
        .await
        .expect("the instruction must not hang")
        .expect("write the instruction");
    tokio::time::timeout(DEADLINE, stream.flush())
        .await
        .expect("the instruction must not hang")
        .expect("flush the instruction");
    stream
}

/// Open a stream to the tun and check that it accepted the target.
pub async fn connect_to(session: &Session, host: &str, port: u16) -> TunnelStream {
    let mut stream = open_stream(session, host, port).await;
    let reply = tokio::time::timeout(DEADLINE, read_crlf_line(&mut stream))
        .await
        .expect("the CONNECT reply must not hang")
        .expect("read the CONNECT reply");
    assert_eq!(reply, "OK", "the tun must accept the target");
    stream
}
