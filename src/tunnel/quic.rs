//! The QUIC transport — the tunnel's primary transport.
//!
//! QUIC carries one connection per tun and one bidirectional stream per
//! request. It removes the nested-TCP penalty of the WebSocket
//! fallback and encrypts the tunnel by default — the tun's handshake
//! and the operator's traffic do not cross the network in cleartext.
//!
//! # Trust model
//!
//! The tunnel has no public hostname of its own, so the gateway
//! generates a **self-signed** certificate for its QUIC endpoint and
//! persists it (so a restart does not change it). The tun has no
//! certificate to install, so it trusts the gateway **on first use**:
//! the first connection's certificate fingerprint is pinned in a local
//! file, and every later connection must present a fingerprint from
//! that list. See [`crate::tunnel::pin`] for the store and the re-pin
//! instructions.
//!
//! # Authentication
//!
//! QUIC has no upgrade request to carry the tun's proof in, so the tun
//! opens a **control stream** right after the handshake and writes
//! `AUTH <proof> <name> <protocol-version> ts=<ts> nonce=<nonce>`,
//! followed by the optional `pid=` and `hostname=` diagnostics. The
//! gateway verifies the proof against the `tun` table before it opens
//! any request stream on that connection.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use log::info;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::{Error as TunnelError, Result};
use crate::tunnel::{TransportKind, TunnelStream, TunnelTransport};

use super::pin::{PinState, PinStore, PinVerdict, PinningVerifier};

/// The ALPN of the tunnel's QUIC service.
///
/// The ALPN identifies the tunnel protocol, so a tun cannot be talked
/// into a different QUIC service on the same host — and a gateway
/// that is not a tunnel gateway refuses the handshake instead of
/// misreading the bytes.
pub const TUNNEL_ALPN: &[u8] = b"pangolin-tunnel/1";

/// The name of the gateway's self-signed certificate file.
pub const QUIC_CERT_FILE: &str = "quic-cert.pem";

/// The name of the gateway's certificate key file.
pub const QUIC_KEY_FILE: &str = "quic-key.pem";

/// How many bidirectional streams the peer may have open at the same
/// time.
///
/// A session carries one stream per request, and a request may be a
/// long-lived one — an event subscription or a WebSocket. The limit
/// is what bounds the number of those a single tun can serve, so it
/// has to sit well above the number of concurrent clients a service
/// behind the tunnel has.
///
/// The library default is 100. A hundred long-lived requests exhaust
/// it: the next stream waits for another one to be closed, and the
/// request that waited sees a 502 once the connect timeout is over.
pub const MAX_CONCURRENT_BIDI_STREAMS: u32 = 4096;

/// The connection-level send window, in bytes.
///
/// The window is the bandwidth-delay product: it holds the bytes that
/// are in flight over one round trip. At the 100 ms round trip a tun
/// sees across the internet, 32 MiB carries about 320 MB/s — well
/// above what a single tunnel needs, and three times the 10 MB the
/// library defaults to.
pub const SEND_WINDOW: u64 = 32 * 1024 * 1024;

/// The connection-level receive window, in bytes.
///
/// The window bounds what the peer may have in flight towards the
/// tun, and with it the memory a session can hold. It matches
/// [`SEND_WINDOW`], so neither direction is the one that throttles the
/// tunnel.
pub const RECEIVE_WINDOW: u32 = 32 * 1024 * 1024;

/// The per-stream receive window, in bytes.
///
/// The window bounds what the peer may have in flight on one stream.
/// It is a quarter of [`RECEIVE_WINDOW`] on purpose: a window a single
/// stream could fill would let one request take the whole connection,
/// and the other requests would wait for it. At the same 100 ms round
/// trip, 8 MiB carries about 80 MB/s — enough for a bulk transfer, and
/// well above the 1.25 MB the library defaults to.
pub const STREAM_RECEIVE_WINDOW: u32 = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Certificate
// ---------------------------------------------------------------------------

/// The gateway's self-signed certificate for its QUIC endpoint.
#[derive(Debug, Clone)]
pub struct QuicCert {
    /// The DER-encoded leaf certificate.
    pub cert_der: Vec<u8>,
    /// The DER-encoded PKCS#8 private key.
    pub key_der: Vec<u8>,
    /// The SHA-256 fingerprint of `cert_der`, lower-case hex.
    pub fingerprint: String,
}

impl QuicCert {
    /// Generate a fresh self-signed certificate.
    pub fn generate() -> Result<Self> {
        let generated = rcgen::generate_simple_self_signed(vec!["pangolin-tunnel".to_string()])
            .map_err(|e| TunnelError::Invalid(format!("generate the tunnel certificate: {e}")))?;
        let cert_der = generated.cert.der().to_vec();
        let key_der = generated.signing_key.serialize_der();
        let fingerprint = fingerprint(&cert_der);
        Ok(Self {
            cert_der,
            key_der,
            fingerprint,
        })
    }

    /// Load the certificate from `dir`, generating it when it is not
    /// there yet.
    ///
    /// The certificate is **persisted** so a restart does not change
    /// it: the tun pins its fingerprint, and a certificate that
    /// changed on every restart would make every tun refuse the next
    /// connection.
    pub fn load_or_generate(dir: &Path) -> Result<Self> {
        let cert_path = dir.join(QUIC_CERT_FILE);
        let key_path = dir.join(QUIC_KEY_FILE);
        let cert_exists = cert_path.exists();
        let key_exists = key_path.exists();
        if cert_exists != key_exists {
            // Only one of the two is there. Generating a new pair
            // would change the fingerprint, and every client that
            // pinned the old one would refuse the gateway — so say
            // what is missing instead of rotating the certificate.
            let missing = if cert_exists {
                QUIC_KEY_FILE
            } else {
                QUIC_CERT_FILE
            };
            return Err(TunnelError::Invalid(format!(
                "{} is missing next to the tunnel certificate — refusing to generate a new \
                 certificate, because that would change the fingerprint every client pinned",
                dir.join(missing).display()
            )));
        }
        if cert_exists && key_exists {
            let cert_pem = std::fs::read(&cert_path).map_err(|e| {
                TunnelError::Io(std::io::Error::other(format!(
                    "read {}: {e}",
                    cert_path.display()
                )))
            })?;
            let key_pem = std::fs::read(&key_path).map_err(|e| {
                TunnelError::Io(std::io::Error::other(format!(
                    "read {}: {e}",
                    key_path.display()
                )))
            })?;
            let cert_der = parse_pem_cert(&cert_pem)?;
            let key_der = parse_pem_key(&key_pem)?;
            let fingerprint = fingerprint(&cert_der);
            return Ok(Self {
                cert_der,
                key_der,
                fingerprint,
            });
        }

        let cert = Self::generate()?;
        std::fs::create_dir_all(dir).map_err(|e| {
            TunnelError::Io(std::io::Error::other(format!(
                "create {}: {e}",
                dir.display()
            )))
        })?;
        write_private(&cert_path, cert.cert_pem().as_bytes())?;
        write_private(&key_path, cert.key_pem().as_bytes())?;
        info!(
            "tunnel QUIC certificate generated at {} (fingerprint {})",
            dir.display(),
            cert.fingerprint
        );
        Ok(cert)
    }

    /// The certificate in PEM form.
    pub fn cert_pem(&self) -> String {
        pem_wrap("CERTIFICATE", &base64_encode(&self.cert_der))
    }

    /// The private key in PEM form (PKCS#8).
    pub fn key_pem(&self) -> String {
        pem_wrap("PRIVATE KEY", &base64_encode(&self.key_der))
    }
}

/// Wrap base64 `body` in a PEM block, 64 characters per line.
fn pem_wrap(label: &str, body: &str) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in body.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Write a file that only the owner can read.
///
/// The certificate is public, but the key next to it is not — and the
/// operator may run the gateway as a different user than the one
/// that reads the files.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    std::fs::write(path, bytes).map_err(|e| {
        TunnelError::Io(std::io::Error::other(format!(
            "write {}: {e}",
            path.display()
        )))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// The SHA-256 fingerprint of a DER certificate, lower-case hex.
///
/// This is the value both sides log and the value the tun pins. It
/// identifies the certificate, not the key: re-issuing a certificate
/// with the same key produces a different fingerprint, which is what
/// we want — the operator has to re-pin deliberately.
pub fn fingerprint(cert_der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Parse the first PEM block of `label` out of a PEM file.
fn parse_pem_block(pem: &[u8], label: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let text = String::from_utf8_lossy(pem);
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin)? + begin.len();
    let stop = text[start..].find(&end)? + start;
    let body: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

fn parse_pem_cert(pem: &[u8]) -> Result<Vec<u8>> {
    parse_pem_block(pem, "CERTIFICATE").ok_or_else(|| {
        TunnelError::Invalid("the tunnel certificate file has no CERTIFICATE block".into())
    })
}

fn parse_pem_key(pem: &[u8]) -> Result<Vec<u8>> {
    parse_pem_block(pem, "PRIVATE KEY")
        .ok_or_else(|| TunnelError::Invalid("the tunnel key file has no PRIVATE KEY block".into()))
}

// ---------------------------------------------------------------------------
// The bidirectional stream
// ---------------------------------------------------------------------------

/// A QUIC bidirectional stream presented as a byte stream.
///
/// `quinn` splits a bidirectional stream into a `SendStream` and a
/// `RecvStream`; the tunnel needs one object that is both readable
/// and writable.
pub struct QuicBiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl QuicBiStream {
    /// Combine a `SendStream` and a `RecvStream` into one byte
    /// stream.
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }
}

impl std::fmt::Debug for QuicBiStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicBiStream").finish()
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        // Call the trait method explicitly: quinn's inherent
        // `poll_read` returns its own error type, not `std::io::Error`.
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    /// Half-close the send side. The peer sees the end of our bytes
    /// and may keep sending — which is what the relay's half-close
    /// handling needs.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

// ---------------------------------------------------------------------------
// The client (the tun)
// ---------------------------------------------------------------------------

/// Why a QUIC attempt failed.
///
/// The distinction matters to the tun: a gateway that cannot be
/// **reached** lets it fall back to the WebSocket/TCP transport, a
/// gateway that cannot be **trusted** does not — the fallback is
/// unencrypted, so falling back would hand the relayed traffic and a
/// session credential to whoever is presenting the wrong certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicConnectError {
    /// The gateway could not be reached: UDP blocked, the address is
    /// wrong, the handshake timed out. The tun MAY fall back to the
    /// WebSocket/TCP transport.
    Unreachable(String),
    /// The gateway's certificate is not the one this tun pinned. The
    /// tun MUST NOT fall back: the fallback is unencrypted, so it
    /// would hand the relayed traffic and a session credential to
    /// whoever is presenting the wrong certificate.
    Untrusted(String),
    /// The gateway refused the session — a proof that did not verify,
    /// a protocol version mismatch, a peer that answered QUIC but
    /// refused our protocol — or the session did not come up after
    /// the handshake. The tun MUST NOT fall back either: the gateway
    /// was reached, and the fallback would carry the relayed traffic
    /// and a session credential in cleartext for no gain.
    Refused(String),
    /// The certificate was accepted but the pin could not be
    /// recorded, so the trust could not be established for the next
    /// connection. The tun MUST NOT fall back.
    PinStore(String),
}

impl std::fmt::Display for QuicConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QuicConnectError::Unreachable(msg)
            | QuicConnectError::Untrusted(msg)
            | QuicConnectError::Refused(msg)
            | QuicConnectError::PinStore(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for QuicConnectError {}

impl From<QuicConnectError> for TunnelError {
    fn from(e: QuicConnectError) -> Self {
        match e {
            QuicConnectError::Unreachable(msg) => TunnelError::Unreachable(msg),
            QuicConnectError::Untrusted(msg) => TunnelError::Untrusted(msg),
            QuicConnectError::Refused(msg) => TunnelError::Refused(msg),
            QuicConnectError::PinStore(msg) => TunnelError::Io(std::io::Error::other(msg)),
        }
    }
}

/// What the QUIC handshake established.
#[derive(Debug, Clone)]
pub struct QuicHandshake {
    /// The SHA-256 fingerprint of the certificate the gateway
    /// presented, lower-case hex.
    pub fingerprint: String,
    /// Whether this connection added the fingerprint to the pin
    /// store.
    pub newly_pinned: bool,
}

/// The tun's QUIC transport.
#[derive(Debug, Clone)]
pub struct QuicClientTransport {
    /// The endpoint is kept alive for the lifetime of the transport:
    /// dropping it tears the connection down.
    _endpoint: quinn::Endpoint,
    connection: quinn::Connection,
}

/// Whether a QUIC error code is a TLS alert.
///
/// A crypto error carries the alert in its low byte (`0x100 | alert`).
/// It means the TLS handshake ran and failed: the peer **answered**,
/// and the two ends could not agree on our protocol.
fn is_crypto_error_code(code: impl Into<u64>) -> bool {
    (0x100..0x200).contains(&code.into())
}

/// Classify a failed QUIC handshake.
///
/// The question is not whether the peer answered at all, but whether
/// it answered **our protocol**. A peer that refused our protocol is
/// refused in turn: the WebSocket/TCP fallback is unencrypted, so
/// falling back would hand the relayed traffic and a session
/// credential to a host that just proved it is not a tunnel gateway.
///
/// Everything else stays `Unreachable` — a wrong address, a blocked
/// UDP path and a handshake that timed out are the documented reasons
/// to fall back.
fn classify_handshake_failure(e: quinn::ConnectionError) -> QuicConnectError {
    match &e {
        quinn::ConnectionError::VersionMismatch => {
            QuicConnectError::Refused(format!("the gateway speaks another QUIC version: {e}"))
        }
        quinn::ConnectionError::ConnectionClosed(close)
            if is_crypto_error_code(close.error_code) =>
        {
            QuicConnectError::Refused(format!(
                "the QUIC handshake failed — the peer is not a tunnel gateway: {e}"
            ))
        }
        quinn::ConnectionError::TransportError(t) if is_crypto_error_code(t.code) => {
            QuicConnectError::Refused(format!(
                "the QUIC handshake failed — the peer is not a tunnel gateway: {e}"
            ))
        }
        _ => QuicConnectError::Unreachable(format!("quic handshake: {e}")),
    }
}

impl QuicClientTransport {
    /// Connect to a gateway's QUIC endpoint and check its certificate
    /// against the pin store.
    ///
    /// On the very first connection the pin store is empty: the
    /// presented fingerprint is **pinned** and the pin is persisted.
    /// Afterwards only a fingerprint from the list is accepted; a
    /// mismatch is refused with a message naming both fingerprints
    /// and explaining how to re-pin.
    ///
    /// The returned [`QuicHandshake`] carries the fingerprint the
    /// gateway presented, so a caller can compare it against one it
    /// received out of band.
    pub async fn connect(
        addr: SocketAddr,
        server_name: &str,
        pins: &PinStore,
    ) -> std::result::Result<(Self, QuicHandshake), QuicConnectError> {
        crate::install_crypto_provider();
        let state = Arc::new(PinState::default());
        let verifier = PinningVerifier::new(pins.pins(), state.clone(), pins.path().to_path_buf());
        // The certificate is self-signed by design and the tunnel has
        // no public hostname, so the verifier replaces rustls' chain
        // and hostname checks with the fingerprint pin.
        let provider = Arc::new(crate::crypto_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| QuicConnectError::Untrusted(format!("tls protocol versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        tls.alpn_protocols = vec![TUNNEL_ALPN.to_vec()];
        let quic_config = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| QuicConnectError::Untrusted(format!("quic client config: {e}")))?;
        let mut config = quinn::ClientConfig::new(Arc::new(quic_config));
        // The tunnel session is long-lived: the idle timeout is
        // paired with a keep-alive so a quiet connection stays open.
        config.transport_config(Arc::new(transport_config()));

        let mut endpoint = quinn::Endpoint::client(bind_address(addr))
            .map_err(|e| QuicConnectError::Unreachable(format!("quic endpoint: {e}")))?;
        endpoint.set_default_client_config(config);

        let connecting = endpoint
            .connect(addr, server_name)
            .map_err(|e| QuicConnectError::Unreachable(format!("quic connect: {e}")))?;
        let connection = match connecting.await {
            Ok(connection) => connection,
            Err(e) => {
                // The verifier refused the certificate: that is a
                // **trust** failure, not an unreachable gateway.
                if let Some(reason) = state.refusal() {
                    return Err(QuicConnectError::Untrusted(reason));
                }
                return Err(classify_handshake_failure(e));
            }
        };

        // The handshake is over. Now decide whether we trust the
        // certificate that was presented.
        let presented = state.presented();
        let newly_pinned = match pins.verdict(presented.as_deref()) {
            PinVerdict::Accepted => false,
            PinVerdict::Pin => {
                let Some(fingerprint) = presented.as_deref() else {
                    return Err(QuicConnectError::Untrusted(
                        "the gateway presented no certificate, so there is nothing to pin".into(),
                    ));
                };
                pins.add(fingerprint).map_err(|e| {
                    QuicConnectError::PinStore(format!(
                        "the gateway's certificate could not be pinned in {}: {e}",
                        pins.path().display()
                    ))
                })?;
                info!("tunnel: pinned the gateway's QUIC certificate (fingerprint {fingerprint})");
                true
            }
            PinVerdict::Refused(msg) => {
                connection.close(0u32.into(), msg.as_bytes());
                return Err(QuicConnectError::Untrusted(msg));
            }
        };

        let fingerprint = presented.unwrap_or_default();
        Ok((
            Self {
                _endpoint: endpoint,
                connection,
            },
            QuicHandshake {
                fingerprint,
                newly_pinned,
            },
        ))
    }

    /// The underlying QUIC connection.
    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }
}

#[async_trait::async_trait]
impl TunnelTransport for QuicClientTransport {
    async fn open_stream(&self) -> Result<TunnelStream> {
        let (send, recv) = self.connection.open_bi().await.map_err(|e| {
            TunnelError::Io(std::io::Error::other(format!("quic open stream: {e}")))
        })?;
        Ok(Box::new(QuicBiStream { send, recv }))
    }

    async fn accept_stream(&self) -> Option<Result<TunnelStream>> {
        // quinn's `accept_bi` yields a `Result`, not an `Option`: a
        // closed connection is an error, not an end-of-stream. The
        // caller treats an error as the end of the session.
        match self.connection.accept_bi().await {
            Ok((send, recv)) => Some(Ok(Box::new(QuicBiStream { send, recv }))),
            Err(e) => Some(Err(TunnelError::Io(std::io::Error::other(format!(
                "quic accept stream: {e}"
            ))))),
        }
    }

    fn kind(&self) -> TransportKind {
        TransportKind::Quic
    }
}

// ---------------------------------------------------------------------------
// The server (the gateway)
// ---------------------------------------------------------------------------

/// The gateway's QUIC transport for one tun.
#[derive(Debug, Clone)]
pub struct QuicServerTransport {
    connection: quinn::Connection,
}

impl QuicServerTransport {
    /// Wrap an accepted QUIC connection.
    pub fn new(connection: quinn::Connection) -> Self {
        Self { connection }
    }

    /// The underlying QUIC connection.
    pub fn connection(&self) -> &quinn::Connection {
        &self.connection
    }
}

#[async_trait::async_trait]
impl TunnelTransport for QuicServerTransport {
    async fn open_stream(&self) -> Result<TunnelStream> {
        let (send, recv) = self.connection.open_bi().await.map_err(|e| {
            TunnelError::Io(std::io::Error::other(format!("quic open stream: {e}")))
        })?;
        Ok(Box::new(QuicBiStream { send, recv }))
    }

    async fn accept_stream(&self) -> Option<Result<TunnelStream>> {
        match self.connection.accept_bi().await {
            Ok((send, recv)) => Some(Ok(Box::new(QuicBiStream { send, recv }))),
            Err(e) => Some(Err(TunnelError::Io(std::io::Error::other(format!(
                "quic accept stream: {e}"
            ))))),
        }
    }

    fn kind(&self) -> TransportKind {
        TransportKind::Quic
    }
}

// ---------------------------------------------------------------------------
// The gateway's endpoint
// ---------------------------------------------------------------------------

/// The gateway's QUIC server configuration.
///
/// Both ways of binding the endpoint build it here, so a caller that
/// hands the crate its own socket gets an endpoint that behaves like
/// the one the crate binds itself.
fn server_config(cert: &QuicCert) -> Result<quinn::ServerConfig> {
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert_der.clone());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_der.clone()),
    );
    let provider = Arc::new(crate::crypto_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TunnelError::Invalid(format!("tls protocol versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| TunnelError::Invalid(format!("the tunnel certificate is not usable: {e}")))?;
    tls.alpn_protocols = vec![TUNNEL_ALPN.to_vec()];
    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| TunnelError::Invalid(format!("quic server config: {e}")))?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));
    // The tunnel session is long-lived: the idle timeout is paired
    // with a keep-alive so a quiet connection stays open.
    config.transport_config(Arc::new(transport_config()));
    Ok(config)
}

/// Bind the gateway's QUIC endpoint on `addr`.
///
/// The endpoint speaks the tunnel's ALPN only, so it cannot be
/// confused with another QUIC service on the same port.
///
/// The call needs a tokio runtime; without one it fails with
/// [`crate::Error::Io`] — the error it has always returned, which
/// [`bind_endpoint_with_socket`] deliberately does not share.
pub fn bind_endpoint(addr: SocketAddr, cert: &QuicCert) -> Result<quinn::Endpoint> {
    crate::install_crypto_provider();
    let config = server_config(cert)?;
    quinn::Endpoint::server(config, addr).map_err(|e| {
        TunnelError::Io(std::io::Error::other(format!(
            "bind the quic endpoint: {e}"
        )))
    })
}

/// Bind the gateway's QUIC endpoint on a socket the caller owns.
///
/// The caller binds the socket itself and hands it over unchanged, so
/// it can set the socket options the crate knows nothing about —
/// `SO_REUSEPORT` above all, which has to be set **before** the
/// bind. The socket is where the endpoint listens; `addr` is a
/// cross-check on it and not the address the endpoint is bound to, so
/// it has to be the socket's own address.
///
/// The socket has to be **bound**, and bound to `addr`: an unbound
/// socket would yield an endpoint that is alive but never receives a
/// datagram, and a socket bound to another address would put the
/// endpoint somewhere the caller does not expect — the failure that
/// silently degrades the tunnel to its WebSocket/TCP fallback.
///
/// The call needs a tokio runtime; without one it is refused with
/// [`crate::Error::Invalid`] rather than panicking. [`bind_endpoint`]
/// reports the same fault as [`crate::Error::Io`]: it keeps the error
/// it has always returned, so a caller that upgrades sees no change.
///
/// # A handover costs the sessions that were up
///
/// A gateway that hands over between two generations binds the same
/// address twice: the outgoing generation still holds the port while
/// the incoming one takes its place. The kernel spreads the
/// connections over the two sockets by the hash of each connection's
/// 4-tuple — and it re-spreads the connections that were already up
/// when the group grew. Measured on Linux, **about half of the
/// sessions that were up lose their packets to the socket that
/// joined**: they are torn down, the tun reconnects (the crate's own
/// client is back in about a second), and the gateway's requests on
/// those sessions fail.
pub fn bind_endpoint_with_socket(
    addr: SocketAddr,
    socket: std::net::UdpSocket,
    cert: &QuicCert,
) -> Result<quinn::Endpoint> {
    crate::install_crypto_provider();
    let local = socket
        .local_addr()
        .map_err(|e| TunnelError::Invalid(format!("the quic socket is not bound: {e}")))?;
    if local.port() == 0 {
        return Err(TunnelError::Invalid(
            "the quic socket is not bound: it has no local port".into(),
        ));
    }
    if local != addr {
        return Err(TunnelError::Invalid(format!(
            "the quic socket is bound to {local}, not to {addr}; pass the socket's own address"
        )));
    }
    let Some(runtime) = quinn::default_runtime() else {
        return Err(TunnelError::Invalid(
            "the quic endpoint needs a tokio runtime".into(),
        ));
    };
    let config = server_config(cert)?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        runtime,
    )
    .map_err(|e| {
        TunnelError::Io(std::io::Error::other(format!(
            "bind the quic endpoint: {e}"
        )))
    })
}

/// Where the gateway keeps the tunnel's certificate.
pub fn certificate_dir(cert_dir: &Path) -> PathBuf {
    cert_dir.join("tunnel")
}

/// The local address the client's QUIC endpoint binds.
///
/// The socket has to be in the **same address family** as the
/// gateway: an IPv4 socket cannot reach an IPv6 gateway at all, and
/// the attempt would fail as "unreachable" — which is the failure
/// that makes the client fall back to the unencrypted transport.
fn bind_address(target: SocketAddr) -> SocketAddr {
    if target.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    }
}

/// The QUIC transport settings for a tunnel session.
///
/// A tunnel session is long-lived — a WebSocket connection can sit
/// idle for minutes between frames. QUIC's default idle timeout
/// would close such a session, so the timeout is paired with a
/// keep-alive interval that keeps the connection warm: the same
/// shape as the yamux session's keepalive on the WebSocket
/// transport.
///
/// The idle timeout is still what notices a peer that disappeared:
/// the keep-alive PINGs go unanswered and the connection times out.
///
/// The stream limit and the flow-control windows are the ones the
/// tunnel needs rather than the ones a general-purpose QUIC
/// application needs: a session carries one stream per request, and
/// a request may be a long-lived one. See [`MAX_CONCURRENT_BIDI_STREAMS`],
/// [`SEND_WINDOW`], [`RECEIVE_WINDOW`] and [`STREAM_RECEIVE_WINDOW`].
///
/// Both ends of a session use this configuration, so the settings
/// apply whichever side opens the streams.
pub fn transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(10)));
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(std::time::Duration::from_secs(30))
            .unwrap_or(quinn::IdleTimeout::try_from(std::time::Duration::from_secs(10)).unwrap()),
    ));
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(MAX_CONCURRENT_BIDI_STREAMS));
    transport.send_window(SEND_WINDOW);
    transport.receive_window(quinn::VarInt::from_u32(RECEIVE_WINDOW));
    transport.stream_receive_window(quinn::VarInt::from_u32(STREAM_RECEIVE_WINDOW));
    transport
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A generated certificate is usable and has a stable fingerprint.
    #[test]
    fn generated_certificate_has_a_fingerprint() {
        let cert = QuicCert::generate().unwrap();
        assert_eq!(cert.fingerprint.len(), 64, "sha-256 hex is 64 chars");
        assert!(cert.fingerprint.chars().all(|c| c.is_ascii_hexdigit()));
        // The fingerprint is the SHA-256 of the DER bytes.
        assert_eq!(fingerprint(&cert.cert_der), cert.fingerprint);
    }

    /// Two generated certificates differ — otherwise the pin would
    /// not identify anything.
    #[test]
    fn generated_certificates_differ() {
        let a = QuicCert::generate().unwrap();
        let b = QuicCert::generate().unwrap();
        assert_ne!(a.fingerprint, b.fingerprint);
    }

    /// The certificate survives a round-trip through the PEM files it
    /// is persisted in — a restart must not change the fingerprint.
    #[test]
    fn certificate_pem_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let first = QuicCert::load_or_generate(dir.path()).unwrap();
        let second = QuicCert::load_or_generate(dir.path()).unwrap();
        assert_eq!(first.fingerprint, second.fingerprint);
        assert_eq!(first.cert_der, second.cert_der);
        assert_eq!(first.key_der, second.key_der);
    }

    /// A missing **key** is an error, not a reason to rotate the
    /// certificate: rotating it would change the fingerprint and every
    /// client that pinned the old one would refuse the gateway.
    #[test]
    fn a_missing_key_is_refused_rather_than_rotated() {
        let dir = tempfile::tempdir().unwrap();
        let first = QuicCert::load_or_generate(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join(QUIC_KEY_FILE)).unwrap();
        let err = QuicCert::load_or_generate(dir.path()).unwrap_err();
        assert!(matches!(err, TunnelError::Invalid(_)), "{err}");
        // The certificate on disk is untouched.
        assert!(
            QuicCert::load_or_generate(dir.path()).is_err(),
            "the pair must stay broken until it is repaired by hand"
        );
        let _ = first;
    }

    /// A deleted certificate is regenerated — but then the fingerprint
    /// changes, which is exactly why the tun's pin has to be updated.
    #[test]
    fn a_deleted_certificate_is_regenerated() {
        let dir = tempfile::tempdir().unwrap();
        let first = QuicCert::load_or_generate(dir.path()).unwrap();
        std::fs::remove_file(dir.path().join(QUIC_CERT_FILE)).unwrap();
        std::fs::remove_file(dir.path().join(QUIC_KEY_FILE)).unwrap();
        let second = QuicCert::load_or_generate(dir.path()).unwrap();
        assert_ne!(first.fingerprint, second.fingerprint);
    }

    /// The client's endpoint binds the gateway's address family: an
    /// IPv4 socket cannot reach an IPv6 gateway at all.
    #[test]
    fn the_endpoint_binds_the_gateway_s_address_family() {
        let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
        assert!(bind_address(v4).is_ipv4());
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert!(bind_address(v6).is_ipv6());
        // The port is picked by the operating system.
        assert_eq!(bind_address(v4).port(), 0);
        assert_eq!(bind_address(v6).port(), 0);
    }

    /// The QUIC error keeps its own variants when it becomes the
    /// crate's error: a caller tells an unreachable gateway from an
    /// untrusted one from a refused one.
    #[test]
    fn the_quic_error_keeps_its_variants() {
        let err: TunnelError = QuicConnectError::Unreachable("no route".into()).into();
        assert!(matches!(err, TunnelError::Unreachable(_)), "{err}");
        let err: TunnelError = QuicConnectError::Untrusted("not pinned".into()).into();
        assert!(matches!(err, TunnelError::Untrusted(_)), "{err}");
        let err: TunnelError = QuicConnectError::Refused("bad token".into()).into();
        assert!(matches!(err, TunnelError::Refused(_)), "{err}");
    }

    /// A peer that closed the connection with a **crypto** error ran
    /// the TLS handshake and refused our protocol. It answered, so it
    /// must not be downgraded to the unencrypted transport.
    #[test]
    fn a_tls_alert_is_a_refusal() {
        let close = quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::crypto(120),
            frame_type: None,
            reason: Default::default(),
        };
        let error = classify_handshake_failure(quinn::ConnectionError::ConnectionClosed(close));
        assert!(
            matches!(error, QuicConnectError::Refused(_)),
            "a TLS alert must be a refusal: {error}"
        );
    }

    /// A peer that speaks another QUIC version answered as well — it
    /// is not a tunnel gateway this tun can talk to.
    #[test]
    fn a_version_mismatch_is_a_refusal() {
        let error = classify_handshake_failure(quinn::ConnectionError::VersionMismatch);
        assert!(
            matches!(error, QuicConnectError::Refused(_)),
            "a version mismatch must be a refusal: {error}"
        );
    }

    /// A failure that is not a crypto error leaves the gateway
    /// unreachable: the address may be wrong and the UDP path may be
    /// blocked, and the fallback is the way through.
    #[test]
    fn any_other_failure_leaves_the_gateway_unreachable() {
        let close = quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::NO_ERROR,
            frame_type: None,
            reason: Default::default(),
        };
        let error = classify_handshake_failure(quinn::ConnectionError::ConnectionClosed(close));
        assert!(
            matches!(error, QuicConnectError::Unreachable(_)),
            "a plain close must leave the gateway unreachable: {error}"
        );
        let error = classify_handshake_failure(quinn::ConnectionError::TimedOut);
        assert!(
            matches!(error, QuicConnectError::Unreachable(_)),
            "a timeout must leave the gateway unreachable: {error}"
        );
    }

    /// A crypto error code is the TLS alert in the low byte.
    #[test]
    fn the_crypto_error_codes_are_recognised() {
        assert!(is_crypto_error_code(quinn::TransportErrorCode::crypto(120)));
        assert!(!is_crypto_error_code(quinn::TransportErrorCode::NO_ERROR));
        assert!(!is_crypto_error_code(0x100u64 - 1));
        assert!(!is_crypto_error_code(0x200u64));
    }
}
