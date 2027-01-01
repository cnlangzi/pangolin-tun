//! The tunnel client — a **byte relay**.
//!
//! ## Architecture
//!
//! The gateway's proxy stack writes the client's request bytes into a
//! tunnel stream and reads the backend's bytes out of it. The client's
//! job is therefore tiny:
//!
//! 1. read the `CONNECT <host>:<port>` instruction;
//! 2. resolve the host **in the operator's own network** and dial it;
//! 3. answer `OK` (or `ERR <reason>`);
//! 4. copy bytes in both directions until both sides are done.
//!
//! The client does not speak HTTP. It never parses a request, never
//! builds one and never buffers a response — which is why SSE,
//! WebSocket upgrades and any other protocol feature the gateway
//! owns work over the tunnel without a counterpart on this side.
//!
//! ## Transports
//!
//! Two transports implement the same interface
//! ([`crate::tunnel::TunnelTransport`]):
//!
//! * **QUIC** (primary) — one connection per tun, one bidirectional
//!   stream per request. Encrypted by default. The client authenticates
//!   on a control stream right after the handshake.
//! * **WebSocket over TCP** (fallback) — the transport used before
//!   QUIC existed, kept for networks where UDP is blocked.
//!
//! The transport is chosen **once per session**. At the start of a
//! session the client attempts QUIC with a five-second handshake
//! timeout; on failure it falls back to the WebSocket/TCP transport
//! and stays on it for the rest of the session. It records the time of
//! the failure and does not probe QUIC again for ten minutes, so a
//! network that blocks UDP does not pay the timeout on every
//! reconnect.
//!
//! A failure that is **not** "the gateway could not be reached" never
//! falls back: the fallback is unencrypted, so it would hand the
//! relayed traffic and a session credential to whoever is presenting
//! the wrong certificate, or to a gateway that already refused.
//!
//! ## Authentication
//!
//! The client never sends its token. Every connection attempt carries
//! a fresh **proof of possession** — `HMAC-SHA256(token, ts || nonce)`
//! over a `(ts, nonce)` pair drawn for that attempt — so a QUIC attempt
//! that falls back to TCP sends a different proof.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use log::{debug, error, info, warn};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::sleep;

use crate::error::{Error as TunnelError, Result};
use crate::settings::{TransportSelector, TunSettings};
use crate::tunnel::pin::PinStore;
use crate::tunnel::quic::{QuicClientTransport, QuicConnectError, QuicHandshake};
use crate::tunnel::ws::{
    TUNNEL_HOSTNAME_HEADER, TUNNEL_NONCE_HEADER, TUNNEL_PID_HEADER, TUNNEL_PROOF_HEADER,
    TUNNEL_TS_HEADER, TUNNEL_VERSION_HEADER, build_ws_upgrade_request, read_ws_accept_response,
    tunnel_over_websocket,
};
use crate::tunnel::{
    AuthLine, TUNNEL_PROTOCOL_VERSION, TransportKind, TunnelRole, TunnelTransport,
    decode_auth_reply, encode_auth, proof_for, protocol_version_mismatch, read_crlf_line,
    sanitize_hostname, serve_tunnel_stream,
};

/// How long the client waits for the QUIC handshake before it gives up
/// and falls back to the WebSocket/TCP transport.
///
/// A network that silently drops UDP (no ICMP) never produces an
/// error — the timeout is what saves the connection, so it has to be
/// short enough to keep the fallback responsive and long enough for a
/// slow link to complete the handshake.
pub const QUIC_HANDSHAKE_TIMEOUT_SECS: u64 = 5;

/// How long the client skips the QUIC probe after a failed attempt.
///
/// Without this, every reconnect in a UDP-blocked network would pay
/// the handshake timeout again.
pub const QUIC_PROBE_SKIP_SECS: i64 = 600;

/// How long the client waits for the gateway's answer to its `AUTH`
/// line.
///
/// A gateway that accepts the QUIC connection but never answers would
/// otherwise hang the client's session forever.
const AUTH_REPLY_TIMEOUT_SECS: u64 = 10;

/// How long the client waits for the gateway's answer to its upgrade
/// request.
///
/// A gateway that accepts the connection but never answers would
/// otherwise hang the client forever — and the reconnect loop with it.
///
/// The bound matches [`AUTH_REPLY_TIMEOUT_SECS`]: a wedged gateway
/// costs the same wait on either transport.
const UPGRADE_REPLY_TIMEOUT_SECS: u64 = 10;

/// How long a resolved backend host stays in the cache.
///
/// A tun resolves the same backend host once per request, and every
/// one of those lookups costs the resolver's round trip. The window
/// is short enough that a backend that moved is picked up soon, and
/// long enough that the requests that follow the first one reuse its
/// addresses.
const BACKEND_DNS_TTL: Duration = Duration::from_secs(30);

/// How many backend hosts the cache holds.
///
/// The host of a request comes from the gateway, so the number of
/// hosts the tun sees is the gateway's to decide. The bound keeps a
/// gateway that sends a new host with every request from growing the
/// tun's memory without limit.
const MAX_CACHED_BACKEND_HOSTS: usize = 1024;

/// How long the next address waits before it is tried alongside the
/// first one.
///
/// The gap is short enough that a backend that only answers on the
/// second address is reached at once, and long enough that the first
/// address — the one the resolver put first — gets its chance alone.
/// An attempt that **fails** releases the next one at once: an address
/// that is refused must not delay the one that would have answered.
const BACKEND_DIAL_STAGGER: Duration = Duration::from_millis(250);

/// How long one backend address has to answer.
///
/// The wait is bounded because an address that does not answer at all
/// — a black hole, or an address a backend has moved away from — would
/// otherwise hold the request until the operating system's own timeout,
/// which is minutes.
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The outcome of one connect-and-serve cycle.
///
/// The transport is part of the outcome because a session that
/// silently fell back must be distinguishable from a QUIC session.
#[non_exhaustive]
#[derive(Debug)]
pub enum SessionOutcome {
    /// The session was established and ended cleanly.
    Ended {
        /// The transport the session actually used.
        transport: crate::tunnel::TransportKind,
    },
    /// The session was established and ended with an error.
    Errored {
        /// The transport the session actually used.
        transport: crate::tunnel::TransportKind,
        /// What ended the session.
        error: TunnelError,
    },
    /// The session could not be established at all.
    NotConnected {
        /// The transport that was attempted, if one was.
        transport: Option<crate::tunnel::TransportKind>,
        /// Why the session could not be established.
        error: TunnelError,
    },
}

/// The diagnostics the tun reports in its handshake.
///
/// The gateway records them, so an operator can tell which process on
/// which host a session belongs to — several tuns on one machine are
/// otherwise indistinguishable.
struct SessionMetadata {
    /// The tun's process id.
    pid: u32,
    /// The host the tun runs on, when it could be named.
    hostname: Option<String>,
}

impl SessionMetadata {
    /// Collect the metadata of one session.
    ///
    /// The hostname is optional: a host that cannot name itself still
    /// makes a tunnel, so the handshake carries the pid alone.
    fn collect() -> Self {
        Self {
            pid: std::process::id(),
            hostname: hostname(),
        }
    }
}

/// The host the tun runs on, when it could be named.
///
/// Reading the name can fail, and the platform call panics when it
/// does on Windows. A diagnostic must never take the handshake down
/// with it, so the panic is caught and the name is left out.
fn hostname() -> Option<String> {
    let name = std::panic::catch_unwind(gethostname::gethostname).ok()?;
    sanitize_hostname(&name.to_string_lossy())
}

/// One connection attempt's proof of possession.
///
/// The triple is drawn once per attempt — a QUIC attempt that falls
/// back to TCP sends a different one — so two attempts in the same
/// second still carry different proofs.
struct AttemptProof {
    /// The tun's Unix time in seconds, as decimal ASCII.
    ts: String,
    /// The nonce: 32 lower-case hex characters.
    nonce: String,
    /// `HMAC-SHA256(token, ts || nonce)`, 64 lower-case hex characters.
    proof: String,
}

impl AttemptProof {
    /// A fresh proof for one attempt.
    ///
    /// `None` means the clock is before the Unix epoch: a negative
    /// timestamp would put a sign on the wire.
    fn fresh(token: &str) -> Option<Self> {
        let ts = unix_now_secs()?.to_string();
        let nonce = fresh_nonce();
        let proof = proof_for(token, &ts, &nonce);
        Some(Self { ts, nonce, proof })
    }
}

/// Why a clock before the Unix epoch refuses the attempt.
///
/// A negative timestamp would put a sign on the wire. The pre-flight
/// check refuses it before anything is dialled; the per-attempt draws
/// repeat it for a clock that crosses the epoch in between.
const CLOCK_BEFORE_EPOCH: &str =
    "the system clock is before the Unix epoch: the handshake's timestamp would carry a sign";

/// 16 bytes from the CSPRNG, in lower-case hex.
fn fresh_nonce() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill(&mut bytes);
    let mut nonce = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(nonce, "{byte:02x}");
    }
    nonce
}

/// Whether a tun name can travel on the wire.
///
/// The name rides in the `AUTH` line's whitespace-split fields and in
/// the `/tunnel?name=…` query of the upgrade request. A control
/// character or whitespace splits the line, and `&`, `#`, `?` and `%`
/// end or escape the query value — a name carrying one of them
/// produces a malformed handshake, so it is refused up front and the
/// operator gets an error instead of a silent failure.
fn name_is_wire_safe(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '&' | '#' | '?' | '%'))
}

/// The tunnel client: it dials the gateway, serves the streams the
/// gateway opens and relays them to their targets.
pub struct TunnelClient {
    settings: TunSettings,
}

impl TunnelClient {
    /// Build the client from the settings the caller supplies.
    pub fn new(settings: TunSettings) -> Self {
        Self { settings }
    }

    /// The settings the client runs with.
    pub fn settings(&self) -> &TunSettings {
        &self.settings
    }

    /// Run the client: connect, serve, reconnect with a backoff,
    /// forever.
    ///
    /// The call never returns. A caller that needs to stop the client
    /// cancels the future it awaits, e.g. by selecting it against a
    /// signal:
    ///
    /// ```no_run
    /// # use pangolin_tun::TunnelClient;
    /// # async fn run(client: TunnelClient) {
    /// let (_shutdown, mut stopped) = tokio::sync::watch::channel(false);
    /// tokio::select! {
    ///     _ = client.run() => {}
    ///     _ = stopped.changed() => {}
    /// }
    /// # }
    /// ```
    ///
    /// The backoff runs from one second to thirty seconds, doubling,
    /// with at most 500 ms of jitter, and is reset to one second after
    /// a session that ended.
    pub async fn run(&self) {
        info!(
            "tun {} starting, target {} (transport: {})",
            self.settings.name, self.settings.server, self.settings.transport
        );

        const INITIAL_BACKOFF_SECS: u64 = 1;
        const MAX_BACKOFF_SECS: u64 = 30;
        const MAX_JITTER_MS: u64 = 500;

        let mut backoff_secs: u64 = INITIAL_BACKOFF_SECS;

        loop {
            match self.connect_once().await {
                SessionOutcome::Ended { transport } => {
                    info!(
                        "tun {} disconnected ({transport}), will reconnect",
                        self.settings.name
                    );
                    backoff_secs = INITIAL_BACKOFF_SECS;
                }
                SessionOutcome::Errored { transport, error } => {
                    warn!(
                        "tun {} session errored ({transport}): {error}, will reconnect",
                        self.settings.name
                    );
                    backoff_secs = INITIAL_BACKOFF_SECS;
                }
                SessionOutcome::NotConnected { transport, error } => {
                    error!(
                        "tun {} connect error ({transport:?}): {error}, reconnecting in {}s",
                        self.settings.name, backoff_secs,
                    );
                }
            }

            let jitter_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_millis() as u64)
                .unwrap_or(0)
                % (MAX_JITTER_MS + 1);
            sleep(Duration::from_millis(backoff_secs * 1000 + jitter_ms)).await;
            backoff_secs = (backoff_secs * 2).min(MAX_BACKOFF_SECS);
        }
    }

    /// Run one connect-and-serve cycle and report its outcome.
    ///
    /// The cycle ends when the gateway closes the session, when the
    /// session fails, or when the client could not connect at all. The
    /// outcome names the transport that was actually used, so a caller
    /// can tell a QUIC session from a fallback session.
    pub async fn connect_once(&self) -> SessionOutcome {
        if let Err(error) = self.preflight() {
            return SessionOutcome::NotConnected {
                transport: None,
                error,
            };
        }

        let (host, port) = match parse_server(&self.settings.server) {
            Ok(server) => server,
            Err(error) => {
                return SessionOutcome::NotConnected {
                    transport: None,
                    error,
                };
            }
        };

        // The metadata is collected once per session and shared by
        // both transports, so a fallback reports the same process and
        // host as the QUIC attempt it replaces.
        let metadata = SessionMetadata::collect();

        let transport = match self.settings.transport {
            TransportSelector::Tcp => match self.connect_tcp(&host, port, &metadata).await {
                Ok(transport) => transport,
                Err(error) => {
                    return SessionOutcome::NotConnected {
                        transport: Some(TransportKind::Tcp),
                        error,
                    };
                }
            },
            TransportSelector::Quic => match self.connect_quic(&host, port, &metadata).await {
                Ok(transport) => transport,
                Err(error) => {
                    return SessionOutcome::NotConnected {
                        transport: Some(TransportKind::Quic),
                        error: error.into(),
                    };
                }
            },
            TransportSelector::Auto => {
                if self.quic_recently_failed() {
                    info!(
                        "tun {}: skipping the QUIC probe (the last attempt failed less than {}s ago)",
                        self.settings.name, QUIC_PROBE_SKIP_SECS
                    );
                    match self.connect_tcp(&host, port, &metadata).await {
                        Ok(transport) => transport,
                        Err(error) => {
                            return SessionOutcome::NotConnected {
                                transport: Some(TransportKind::Tcp),
                                error,
                            };
                        }
                    }
                } else {
                    match self.connect_quic(&host, port, &metadata).await {
                        Ok(transport) => transport,
                        Err(e) if quic_failure_falls_back(&e) => {
                            // The gateway could not be reached — the
                            // network most likely blocks UDP. The
                            // fallback is the right answer here.
                            warn!(
                                "tun {}: the QUIC attempt failed ({e}); falling back to the \
                                 WebSocket/TCP transport",
                                self.settings.name
                            );
                            self.record_quic_failure();
                            match self.connect_tcp(&host, port, &metadata).await {
                                Ok(transport) => transport,
                                Err(error) => {
                                    return SessionOutcome::NotConnected {
                                        transport: Some(TransportKind::Tcp),
                                        error,
                                    };
                                }
                            }
                        }
                        Err(e) => {
                            // The gateway could not be **trusted**,
                            // or it refused the session. Falling
                            // back here would send the relayed traffic
                            // and a session credential over the
                            // unencrypted WebSocket/TCP transport — to
                            // whoever is presenting the wrong
                            // certificate, or with no gain at all.
                            // That is the exact downgrade the QUIC
                            // transport exists to prevent, so refuse
                            // and let the operator fix it (or choose
                            // the fallback transport deliberately).
                            let reason = match &e {
                                QuicConnectError::Untrusted(_) => format!(
                                    "the gateway's QUIC certificate is not trusted ({e}); refusing \
                                     to fall back to the unencrypted WebSocket/TCP transport — \
                                     falling back would hand the relayed traffic and a session \
                                     credential to a peer that is not the pinned gateway"
                                ),
                                _ => format!(
                                    "the QUIC session was refused ({e}); not falling back to the \
                                     unencrypted WebSocket/TCP transport — it would carry the \
                                     relayed traffic and a session credential in cleartext for \
                                     no gain"
                                ),
                            };
                            error!(
                                "tun {}: {reason}. Fix the problem, or select the fallback \
                                 transport deliberately",
                                self.settings.name
                            );
                            return SessionOutcome::NotConnected {
                                transport: Some(TransportKind::Quic),
                                error: e.into(),
                            };
                        }
                    }
                }
            }
        };

        let kind = transport.kind();
        match serve_tun_session(&self.settings, transport).await {
            Ok(()) => SessionOutcome::Ended { transport: kind },
            Err(error) => SessionOutcome::Errored {
                transport: kind,
                error,
            },
        }
    }

    /// The refusals that happen before anything is dialled.
    ///
    /// No connection is opened for a refusal, so the outcome names no
    /// transport. `Invalid` is not `Unreachable`, so nothing falls
    /// back either.
    fn preflight(&self) -> Result<()> {
        if self.settings.token.is_empty() {
            return Err(TunnelError::Invalid(
                "the tun's token is empty: a proof of possession cannot be computed without it"
                    .into(),
            ));
        }
        if !name_is_wire_safe(&self.settings.name) {
            return Err(TunnelError::Invalid(format!(
                "the tun's name {:?} is not usable on the wire: it must not be empty or carry a \
                 control character, whitespace or one of & # ? %",
                self.settings.name
            )));
        }
        if unix_now_secs().is_none() {
            return Err(TunnelError::Invalid(CLOCK_BEFORE_EPOCH.into()));
        }
        Ok(())
    }

    /// Connect over QUIC and authenticate on a control stream.
    ///
    /// The error says **whether** the gateway was unreachable or
    /// untrusted — the caller must not fall back to the unencrypted
    /// transport after a trust failure.
    async fn connect_quic(
        &self,
        host: &str,
        port: u16,
        metadata: &SessionMetadata,
    ) -> std::result::Result<Arc<dyn TunnelTransport>, QuicConnectError> {
        let addrs = resolve_server(host, port)
            .await
            .map_err(|e| QuicConnectError::Unreachable(e.to_string()))?;
        let server_name = host.to_string();
        let pins = PinStore::open(&self.settings.pin_path).map_err(|e| {
            QuicConnectError::PinStore(format!(
                "the pin file {} could not be read: {e}",
                self.settings.pin_path.display()
            ))
        })?;

        let (transport, handshake) = self.connect_quic_over(&addrs, &server_name, &pins).await?;

        // The first contact is the weak spot of any trust-on-first-use
        // scheme: the operator compares this fingerprint against the
        // gateway's own log.
        info!(
            "tun {}: the gateway presented the QUIC certificate {} ({})",
            self.settings.name,
            handshake.fingerprint,
            if handshake.newly_pinned {
                "pinned"
            } else {
                "already pinned"
            }
        );

        // QUIC has no upgrade request to carry the proof in, so the
        // client opens a control stream and authenticates there.
        //
        // A failure here is **not** "the gateway is unreachable": the
        // handshake completed, so the gateway was reached. Calling it
        // unreachable would let the client fall back to the
        // unencrypted transport and hand the relayed traffic and a
        // session credential to the very gateway that just failed the
        // exchange.
        //
        // The proof is drawn here, once the connection is up: a `ts`
        // taken before the dial could be minutes old by the time the
        // gateway reads it, and the gateway's freshness window would
        // refuse it.
        let attempt = AttemptProof::fresh(&self.settings.token).ok_or_else(|| {
            // The pre-flight check refuses a clock before the epoch
            // before anything is dialled; this is the same condition
            // for a clock that crossed the epoch in between. Every
            // variant of the QUIC error is about the gateway, so a
            // local state is reported as the refusal it must not fall
            // back from, with a message that names the clock.
            QuicConnectError::Refused(CLOCK_BEFORE_EPOCH.into())
        })?;
        let mut control = transport
            .open_stream()
            .await
            .map_err(|e| QuicConnectError::Refused(format!("open the QUIC control stream: {e}")))?;
        control
            .write_all(&encode_auth(&AuthLine {
                proof: attempt.proof,
                name: self.settings.name.clone(),
                version: TUNNEL_PROTOCOL_VERSION,
                ts: attempt.ts,
                nonce: attempt.nonce,
                pid: Some(metadata.pid),
                hostname: metadata.hostname.clone(),
            }))
            .await
            .map_err(|e| QuicConnectError::Refused(format!("write the AUTH line: {e}")))?;
        control
            .flush()
            .await
            .map_err(|e| QuicConnectError::Refused(format!("flush the AUTH line: {e}")))?;
        let reply = tokio::time::timeout(
            Duration::from_secs(AUTH_REPLY_TIMEOUT_SECS),
            read_crlf_line(&mut control),
        )
        .await
        .map_err(|_| {
            QuicConnectError::Refused(format!(
                "the gateway did not answer the AUTH line within {AUTH_REPLY_TIMEOUT_SECS}s"
            ))
        })?
        .map_err(|e| QuicConnectError::Refused(format!("read the AUTH reply: {e}")))?;
        match decode_auth_reply(reply.as_bytes())
            .map_err(|e| QuicConnectError::Refused(e.to_string()))?
        {
            Ok(version) => {
                if version != TUNNEL_PROTOCOL_VERSION {
                    return Err(QuicConnectError::Untrusted(protocol_version_mismatch(
                        TUNNEL_PROTOCOL_VERSION,
                        version,
                    )));
                }
            }
            Err(reason) => {
                return Err(QuicConnectError::Refused(format!(
                    "the gateway refused the tun: {reason}"
                )));
            }
        }

        info!(
            "tun {} connected to ngx {} over quic",
            self.settings.name, self.settings.server
        );
        Ok(Arc::new(transport))
    }

    /// Establish the QUIC connection, trying every address the
    /// gateway's name resolves to.
    ///
    /// The resolver's order is OS-dependent, and a gateway whose
    /// first address does not answer must not cost a fallback to the
    /// unencrypted transport — the next address is tried instead. A
    /// trust failure or a refusal is the same for every address, so
    /// it ends the attempt right away.
    async fn connect_quic_over(
        &self,
        addrs: &[SocketAddr],
        server_name: &str,
        pins: &PinStore,
    ) -> std::result::Result<(QuicClientTransport, QuicHandshake), QuicConnectError> {
        let mut last: Option<QuicConnectError> = None;
        for addr in addrs {
            match tokio::time::timeout(
                Duration::from_secs(QUIC_HANDSHAKE_TIMEOUT_SECS),
                QuicClientTransport::connect(*addr, server_name, pins),
            )
            .await
            {
                Ok(Ok(connected)) => return Ok(connected),
                Ok(Err(e)) if !matches!(e, QuicConnectError::Unreachable(_)) => return Err(e),
                Ok(Err(e)) => last = Some(e),
                Err(_) => {
                    last = Some(QuicConnectError::Unreachable(format!(
                        "the QUIC handshake to {addr} timed out after {QUIC_HANDSHAKE_TIMEOUT_SECS}s"
                    )))
                }
            }
        }
        Err(last.unwrap_or_else(|| {
            QuicConnectError::Unreachable(format!(
                "the server address {server_name} did not resolve to any address"
            ))
        }))
    }

    /// Connect over the WebSocket/TCP fallback transport.
    async fn connect_tcp(
        &self,
        host: &str,
        port: u16,
        metadata: &SessionMetadata,
    ) -> Result<Arc<dyn TunnelTransport>> {
        let tcp = TcpStream::connect((host, port)).await.map_err(|e| {
            TunnelError::Unreachable(format!("tcp connect to {}: {e}", self.settings.server))
        })?;
        let (mut tcp_read, mut tcp_write) = tcp.into_split();
        let path = format!("/tunnel?name={}", self.settings.name);
        let host_header = &self.settings.server;
        // The proof is drawn once the connection is up: the dial has
        // no timeout of its own, so a `ts` taken before it could be
        // minutes old by the time the gateway reads it, and the
        // gateway's freshness window would refuse it.
        let attempt = AttemptProof::fresh(&self.settings.token)
            .ok_or_else(|| TunnelError::Invalid(CLOCK_BEFORE_EPOCH.into()))?;
        // The proof, the protocol version and the diagnostics ride in
        // the upgrade request — it is the only handshake the TCP
        // fallback has.
        let extra_headers = upgrade_headers(metadata, &attempt);
        let (req_bytes, key) = build_ws_upgrade_request(&path, host_header, &extra_headers);
        tcp_write
            .write_all(&req_bytes)
            .await
            .map_err(TunnelError::Io)?;
        tcp_write.flush().await.map_err(TunnelError::Io)?;
        tokio::time::timeout(
            Duration::from_secs(UPGRADE_REPLY_TIMEOUT_SECS),
            read_ws_accept_response(&mut tcp_read, &key),
        )
        .await
        .map_err(|_| {
            TunnelError::Refused(format!(
                "the gateway did not answer the upgrade within {UPGRADE_REPLY_TIMEOUT_SECS}s"
            ))
        })?
        // A wrong clock is the likeliest reason for a refusal the tun
        // cannot see into, so the message carries the status line the
        // gateway answered and the tun's own `ts` — never the proof or
        // the nonce.
        .map_err(|e| {
            TunnelError::Refused(format!(
                "the gateway refused the upgrade (tun ts={}): {e}",
                attempt.ts
            ))
        })?;
        let transport = OwnedTcpHalf {
            reader: tcp_read,
            writer: tcp_write,
        };
        let tunnel = tunnel_over_websocket(transport, TunnelRole::Client);
        info!(
            "tun {} connected to ngx {} over the WebSocket/TCP transport",
            self.settings.name, self.settings.server
        );
        Ok(Arc::new(tunnel))
    }

    /// Whether the last QUIC attempt failed recently enough that the
    /// probe should be skipped.
    fn quic_recently_failed(&self) -> bool {
        let Ok(text) = std::fs::read_to_string(&self.settings.quic_failure_path) else {
            return false;
        };
        let Ok(failed_at) = text.trim().parse::<i64>() else {
            return false;
        };
        unix_now() - failed_at < QUIC_PROBE_SKIP_SECS
    }

    /// Record the time of the failed QUIC attempt so the next session
    /// goes straight to the fallback.
    fn record_quic_failure(&self) {
        // The record has to land in a directory that exists: without
        // it the write fails, the probe is not skipped and every
        // reconnect pays the handshake timeout again.
        if let Some(parent) = self.settings.quic_failure_path.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            warn!(
                "tun {}: could not create {}: {e}",
                self.settings.name,
                parent.display()
            );
        }
        if let Err(e) = std::fs::write(&self.settings.quic_failure_path, unix_now().to_string()) {
            warn!(
                "tun {}: could not record the QUIC failure in {}: {}",
                self.settings.name,
                self.settings.quic_failure_path.display(),
                e
            );
        }
    }
}

/// The headers the tun's upgrade request carries besides the built-in
/// ones: the proof of possession, the protocol version and the
/// session's diagnostics.
///
/// The hostname header is left out when the host could not be named —
/// the handshake does not depend on it.
fn upgrade_headers(metadata: &SessionMetadata, attempt: &AttemptProof) -> Vec<(String, String)> {
    let mut headers = vec![
        (
            TUNNEL_VERSION_HEADER.to_string(),
            TUNNEL_PROTOCOL_VERSION.to_string(),
        ),
        (TUNNEL_PROOF_HEADER.to_string(), attempt.proof.clone()),
        (TUNNEL_TS_HEADER.to_string(), attempt.ts.clone()),
        (TUNNEL_NONCE_HEADER.to_string(), attempt.nonce.clone()),
        (TUNNEL_PID_HEADER.to_string(), metadata.pid.to_string()),
    ];
    if let Some(hostname) = &metadata.hostname {
        headers.push((TUNNEL_HOSTNAME_HEADER.to_string(), hostname.clone()));
    }
    headers
}

/// The current time as a Unix timestamp in seconds.
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The current time as a Unix timestamp in seconds, refused before
/// the epoch.
fn unix_now_secs() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Split `host:port` into the host and the port.
///
/// The host may be a name or an IP literal. Either way it is the
/// operator's gateway address, and the certificate is pinned by
/// fingerprint — so the name is only used for the TLS handshake
/// itself, never for verification.
fn parse_server(server: &str) -> Result<(String, u16)> {
    let (host, port) = server.rsplit_once(':').ok_or_else(|| {
        TunnelError::Invalid(format!("the server address {server:?} has no port"))
    })?;
    let port: u16 = port.parse().map_err(|_| {
        TunnelError::Invalid(format!("the server address {server:?} has a bad port"))
    })?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    Ok((host.to_string(), port))
}

/// Resolve `host` into the socket addresses it answers on.
///
/// Every address is returned: the resolver's order is OS-dependent,
/// and the client tries them in turn. The host name itself is what
/// the TLS handshake presents.
async fn resolve_server(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let addrs = tokio::net::lookup_host((host, port)).await.map_err(|e| {
        TunnelError::Unreachable(format!("resolve the server address {host}:{port}: {e}"))
    })?;
    let addrs: Vec<SocketAddr> = addrs.collect();
    if addrs.is_empty() {
        return Err(TunnelError::Unreachable(format!(
            "the server address {host}:{port} did not resolve"
        )));
    }
    Ok(addrs)
}

struct OwnedTcpHalf {
    reader: tokio::net::tcp::OwnedReadHalf,
    writer: tokio::net::tcp::OwnedWriteHalf,
}

impl AsyncRead for OwnedTcpHalf {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for OwnedTcpHalf {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.writer).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

/// Run the tun-side accept loop: every stream the gateway opens is a
/// request the client has to relay to a backend.
async fn serve_tun_session(
    settings: &TunSettings,
    transport: Arc<dyn TunnelTransport>,
) -> Result<()> {
    let name = settings.name.clone();
    loop {
        let stream = match transport.accept_stream().await {
            Some(Ok(s)) => s,
            Some(Err(e)) => {
                warn!("tun {} accept error: {}", name, e);
                return Err(e);
            }
            None => {
                info!("tun {} session ended", name);
                return Ok(());
            }
        };

        let name_for_log = name.clone();
        tokio::spawn(async move {
            let dial = |host: &str, port: u16| {
                let host = host.to_owned();
                async move { dial_target(host, port).await }
            };
            if let Err(e) = serve_tunnel_stream(stream, dial).await {
                warn!("tun {} relay error: {}", name_for_log, e);
            }
        });
    }
}

/// Resolve the target and dial it.
///
/// The host is resolved **here**, in the operator's own network — a
/// backend that is only reachable from the tun's side is reachable
/// through the tunnel.
///
/// The addresses are tried at the same time: the first one at once,
/// the next ones a quarter of a second apart. Every address the
/// resolver returns is tried, not just the first: `lookup_host`
/// ordering is OS-dependent (Linux lists `::1` before `127.0.0.1` for
/// `localhost`), and the back-half of the connection failures are
/// "wrong address family" — the backend only listens on v4 but the
/// resolver hands us v6 first. Waiting for the first address to time
/// out before the second one is tried costs the request seconds it
/// does not have to wait.
///
/// The resolution is cached for [`BACKEND_DNS_TTL`], so the requests
/// that follow the first one reuse its addresses. A cached address
/// that no longer answers is not trusted either: the host is looked up
/// again, the addresses it answers on now are tried, and they replace
/// the stale ones.
async fn dial_target(host: String, port: u16) -> Result<TcpStream> {
    let (addrs, cached) = BACKEND_DNS
        .resolve(&host, || lookup_backend(&host))
        .await
        .map_err(|e| {
            TunnelError::Io(std::io::Error::other(format!(
                "DNS lookup failed for {host}: {e}"
            )))
        })?;

    let first = connect_backend(&addrs, port).await;
    let failure = match first {
        Ok(stream) => return Ok(stream),
        Err(e) => e,
    };

    if !cached {
        // The addresses came from the resolver and they do not answer:
        // looking the host up again would give the same answer.
        return Err(TunnelError::Io(std::io::Error::other(format!(
            "no reachable address for {host}:{port}: {failure}"
        ))));
    }

    // The cached addresses may be stale: the backend moved. Look the
    // host up again and try the addresses it answers on now.
    let fresh = match lookup_backend(&host).await {
        Ok(fresh) if fresh != addrs => fresh,
        _ => {
            return Err(TunnelError::Io(std::io::Error::other(format!(
                "no reachable address for {host}:{port}: {failure}"
            ))));
        }
    };
    // The fresh addresses replace the stale ones: the next request
    // must not pay for them again.
    BACKEND_DNS.put(&host, &fresh);
    connect_backend(&fresh, port).await.map_err(|e| {
        TunnelError::Io(std::io::Error::other(format!(
            "no reachable address for {host}:{port}: {e}"
        )))
    })
}

/// The addresses of a backend host and the time they were resolved.
struct BackendAddresses {
    /// The addresses the host resolved to.
    addrs: Vec<IpAddr>,
    /// When the host was resolved.
    resolved_at: Instant,
}

/// The cache of the backend hosts the tun has resolved.
///
/// A tun resolves the same backend host once per request, and every
/// one of those lookups costs the resolver's round trip. The cache
/// holds the addresses of a host for [`BACKEND_DNS_TTL`].
struct BackendDnsCache {
    /// How long a resolution stays in the cache.
    ttl: Duration,
    /// The resolved hosts, by name.
    hosts: Mutex<HashMap<String, BackendAddresses>>,
}

impl BackendDnsCache {
    /// A cache that keeps a resolution for `ttl`.
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            hosts: Mutex::new(HashMap::new()),
        }
    }

    /// The addresses of `host`, as long as its resolution is fresh.
    ///
    /// An expired resolution is dropped: it is of no use, and the
    /// host's entry would otherwise stay in the map for the life of
    /// the process.
    fn get(&self, host: &str) -> Option<Vec<IpAddr>> {
        let mut hosts = self.hosts.lock();
        let entry = hosts.get(host)?;
        if entry.resolved_at.elapsed() >= self.ttl {
            hosts.remove(host);
            return None;
        }
        Some(entry.addrs.clone())
    }

    /// Remember the addresses of `host`.
    ///
    /// The cache holds a bounded number of hosts. When it is full the
    /// expired resolutions go first, and a host that does not fit is
    /// not cached at all — the next request looks it up again.
    fn put(&self, host: &str, addrs: &[IpAddr]) {
        let mut hosts = self.hosts.lock();
        if hosts.len() >= MAX_CACHED_BACKEND_HOSTS {
            hosts.retain(|_, entry| entry.resolved_at.elapsed() < self.ttl);
            if hosts.len() >= MAX_CACHED_BACKEND_HOSTS {
                return;
            }
        }
        hosts.insert(
            host.to_string(),
            BackendAddresses {
                addrs: addrs.to_vec(),
                resolved_at: Instant::now(),
            },
        );
    }

    /// The addresses of `host`: the cached ones while they are fresh,
    /// the ones `lookup` returns otherwise. The flag says whether the
    /// addresses came from the cache — a resolution that did not is
    /// the resolver's own answer, and looking the host up again would
    /// give the same one.
    async fn resolve<F, Fut>(&self, host: &str, lookup: F) -> std::io::Result<(Vec<IpAddr>, bool)>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = std::io::Result<Vec<IpAddr>>>,
    {
        if let Some(addrs) = self.get(host) {
            return Ok((addrs, true));
        }
        let addrs = lookup().await?;
        if addrs.is_empty() {
            return Err(std::io::Error::other("it did not resolve to any address"));
        }
        self.put(host, &addrs);
        Ok((addrs, false))
    }
}

/// The cache of the backend hosts the tun has resolved.
static BACKEND_DNS: LazyLock<BackendDnsCache> =
    LazyLock::new(|| BackendDnsCache::new(BACKEND_DNS_TTL));

/// The addresses of `host`, from the resolver.
async fn lookup_backend(host: &str) -> std::io::Result<Vec<IpAddr>> {
    let addrs = tokio::net::lookup_host((host, 0)).await?;
    Ok(addrs.map(|addr| addr.ip()).collect())
}

/// Try the addresses at the same time and keep the first that answers.
///
/// The attempts follow the "Happy Eyeballs" rule of RFC 8305: the
/// first address is tried at once, the next one joins a quarter of a
/// second later, and an attempt that **fails** releases the next one
/// at once. An address that is refused — the resolver hands out an
/// IPv6 address for a backend that listens on IPv4 only — must not
/// delay the address that would have answered.
///
/// Every attempt is bounded: an address that does not answer at all
/// would otherwise hold the request until the operating system's own
/// timeout, which is minutes.
///
/// The first connection that succeeds wins; the attempts that are
/// still running are dropped, and with them their sockets.
///
/// Nagle's algorithm is turned off on the socket that wins: the tun
/// relays small writes, and Nagle would hold them back until the
/// peer's acknowledgement came back.
async fn connect_backend(addrs: &[IpAddr], port: u16) -> std::io::Result<TcpStream> {
    use futures_util::stream::{FuturesUnordered, StreamExt};
    use tokio::sync::oneshot;

    let mut attempts: FuturesUnordered<_> = FuturesUnordered::new();
    // The signal that releases the next attempt when this one fails.
    let mut release: Option<oneshot::Receiver<()>> = None;
    for (index, ip) in addrs.iter().enumerate() {
        let addr = SocketAddr::new(*ip, port);
        let (failed, wait) = oneshot::channel();
        let previous = release.take();
        attempts.push(async move {
            if let Some(previous) = previous {
                // The attempt before this one failed, or the stagger is
                // over — whichever comes first.
                tokio::select! {
                    _ = previous => {}
                    _ = tokio::time::sleep(BACKEND_DIAL_STAGGER * index as u32) => {}
                }
            }
            let connected =
                tokio::time::timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(addr)).await;
            match connected {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(e)) => {
                    debug!("tun: connect to {addr} failed: {e}");
                    let _ = failed.send(());
                    Err(e)
                }
                Err(_) => {
                    debug!(
                        "tun: the backend at {addr} did not answer within {BACKEND_CONNECT_TIMEOUT:?}"
                    );
                    let _ = failed.send(());
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("the backend at {addr} did not answer"),
                    ))
                }
            }
        });
        release = Some(wait);
    }

    let mut last_err: Option<std::io::Error> = None;
    loop {
        let result = attempts.next().await;
        let Some(result) = result else {
            break;
        };
        match result {
            Ok(stream) => {
                attempts.clear();
                if let Err(e) = stream.set_nodelay(true) {
                    debug!("tun: could not turn Nagle off on the backend socket: {e}");
                }
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("the backend has no address")))
}

/// Whether a failed QUIC attempt may fall back to the WebSocket/TCP
/// transport.
///
/// A gateway that cannot be **reached** may: the network most likely
/// blocks UDP, and the fallback is the only way through. A gateway
/// that cannot be **trusted** may not — the fallback is unencrypted,
/// so falling back would hand the relayed traffic and a session
/// credential to whoever is presenting the wrong certificate. That is
/// the exact downgrade the QUIC transport exists to prevent, so the
/// client refuses and the operator has to fix the pin (or choose the
/// fallback transport deliberately).
fn quic_failure_falls_back(error: &QuicConnectError) -> bool {
    matches!(error, QuicConnectError::Unreachable(_))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// A gateway that cannot be **reached** may fall back to the
    /// unencrypted transport — that is the "the network blocks UDP"
    /// case.
    #[test]
    fn an_unreachable_gateway_may_fall_back() {
        assert!(quic_failure_falls_back(&QuicConnectError::Unreachable(
            "connection refused".into()
        )));
    }

    /// A gateway that cannot be **trusted** may not: falling back
    /// would send the relayed traffic and a session credential in
    /// cleartext to whoever is presenting the wrong certificate.
    /// Neither may a refused session or a pin store that cannot be
    /// written.
    #[test]
    fn an_untrusted_gateway_may_not_fall_back() {
        assert!(!quic_failure_falls_back(&QuicConnectError::Untrusted(
            "the certificate is not pinned".into()
        )));
        assert!(!quic_failure_falls_back(&QuicConnectError::Refused(
            "the gateway refused the tun".into()
        )));
        assert!(!quic_failure_falls_back(&QuicConnectError::PinStore(
            "the pin file is not writable".into()
        )));
    }

    /// The server address is split into the host and the port.
    #[test]
    fn the_server_address_is_split() {
        let (host, port) = parse_server("127.0.0.1:9001").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 9001);
    }

    /// An IPv6 literal arrives bracketed; the brackets are stripped.
    #[test]
    fn the_server_address_strips_the_brackets_of_an_ipv6_literal() {
        let (host, port) = parse_server("[::1]:9001").unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 9001);
    }

    /// The resolver's answers are all returned: the client tries them
    /// in turn, because the order is OS-dependent and a gateway whose
    /// first address does not answer must not cost a fallback to the
    /// unencrypted transport.
    #[tokio::test]
    async fn every_resolved_address_is_returned() {
        let addrs = resolve_server("localhost", 9001).await.unwrap();
        assert!(!addrs.is_empty(), "localhost must resolve to an address");
    }

    /// An address without a port is refused up front rather than at
    /// the first connect.
    #[test]
    fn the_server_address_without_port_is_refused() {
        assert!(parse_server("gateway.example.com").is_err());
        assert!(parse_server("gateway.example.com:not-a-port").is_err());
    }

    /// The backend's addresses are looked up once and then reused.
    ///
    /// Every request to a backend used to cost a DNS lookup of its
    /// own. The cache keeps the addresses for its lifetime, and a
    /// lookup that happens after the lifetime has passed resolves the
    /// host again.
    #[tokio::test]
    async fn backend_dns_lookup_is_cached_within_ttl() {
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let lookup = move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok(vec![IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)])
            }
        };

        let cache = BackendDnsCache::new(Duration::from_secs(30));
        let (first, cached) = cache.resolve("backend.internal", &lookup).await.unwrap();
        let (second, cached_again) = cache.resolve("backend.internal", &lookup).await.unwrap();
        assert_eq!(first, second, "the cached addresses must be the same");
        assert!(!cached, "the first resolution comes from the resolver");
        assert!(cached_again, "the second resolution comes from the cache");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the host must be looked up once within the TTL"
        );

        // The lifetime is over: the host is resolved again.
        let cache = BackendDnsCache::new(Duration::from_millis(20));
        cache.resolve("backend.internal", &lookup).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        cache.resolve("backend.internal", &lookup).await.unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "the host must be looked up again once the TTL is over"
        );
    }

    /// An expired resolution is dropped from the cache: it is of no
    /// use, and it would otherwise stay in the map for the life of the
    /// process.
    #[tokio::test]
    async fn an_expired_resolution_leaves_the_cache() {
        let cache = BackendDnsCache::new(Duration::from_millis(20));
        cache.put(
            "backend.internal",
            &[IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        );
        assert!(cache.get("backend.internal").is_some());
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(cache.get("backend.internal").is_none());
        assert!(
            !cache.hosts.lock().contains_key("backend.internal"),
            "the expired resolution must not stay in the cache"
        );
    }

    /// The dial path fills the cache: the next request to the same
    /// backend does not look it up again.
    #[tokio::test]
    async fn the_dial_path_caches_the_backend_addresses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // The cache starts empty for this host, so the entry below is
        // the one the dial leaves.
        BACKEND_DNS.hosts.lock().remove("127.0.0.1");

        dial_target("127.0.0.1".to_string(), port).await.unwrap();

        assert!(
            BACKEND_DNS.get("127.0.0.1").is_some(),
            "the dial must leave the backend's addresses in the cache"
        );
    }

    /// The addresses the host answers on now replace the stale ones.
    ///
    /// A backend that moved leaves the cache with an address that does
    /// not answer. The tun looks the host up again, and the fresh
    /// addresses must stay in the cache — the next request must not
    /// pay for the stale ones again.
    #[tokio::test]
    async fn the_fresh_addresses_replace_the_stale_ones_in_the_cache() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // The stale address answers on nothing.
        let stale = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 9));
        BACKEND_DNS.hosts.lock().remove("localhost");
        BACKEND_DNS.put("localhost", &[stale]);

        dial_target("localhost".to_string(), port).await.unwrap();

        let cached = BACKEND_DNS
            .get("localhost")
            .expect("the host must be cached");
        assert_ne!(
            cached,
            vec![stale],
            "the stale addresses must have been replaced"
        );
    }

    /// The backend's addresses are tried at the same time, so a
    /// backend that only answers on the second address is reached
    /// without waiting for the first one to time out.
    #[tokio::test]
    async fn a_backend_behind_an_unreachable_address_is_still_reached() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // The first address is one nothing answers on. The second one
        // is the backend.
        let addrs = vec![
            IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        ];
        let stream = tokio::time::timeout(Duration::from_secs(5), connect_backend(&addrs, port))
            .await
            .expect("the backend must be reached without waiting for the first address")
            .expect("the backend must answer");
        assert_eq!(
            stream.peer_addr().unwrap().port(),
            port,
            "the connection must be the one to the backend"
        );
    }

    /// An address that is refused does not delay the next one.
    ///
    /// The resolver hands out an address for a backend that listens on
    /// another one, and the first address is refused at once. The
    /// address that answers must be tried right away — not after the
    /// stagger.
    #[tokio::test]
    async fn a_refused_address_does_not_delay_the_next_one() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // Nothing listens on the second loopback address, so the
        // attempt to it is refused at once.
        let addrs = vec![
            IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        ];
        let started = Instant::now();
        let stream = tokio::time::timeout(Duration::from_secs(5), connect_backend(&addrs, port))
            .await
            .expect("the backend must be reached")
            .expect("the backend must answer");
        assert_eq!(
            stream.peer_addr().unwrap().port(),
            port,
            "the connection must be the one to the backend"
        );
        assert!(
            started.elapsed() < BACKEND_DIAL_STAGGER,
            "a refused address must not delay the next one: {:?}",
            started.elapsed()
        );
    }

    fn client_for(dir: &std::path::Path) -> TunnelClient {
        let settings = TunSettings {
            server: "127.0.0.1:9001".into(),
            token: "t".into(),
            name: "office".into(),
            transport: TransportSelector::Auto,
            pin_path: dir.join("tun.pins"),
            quic_failure_path: dir.join("tun.quic-fail"),
        };
        TunnelClient::new(settings)
    }

    /// A client that has never tried QUIC probes it on the next
    /// session.
    #[test]
    fn a_fresh_client_probes_quic() {
        let dir = tempfile::tempdir().unwrap();
        let client = client_for(dir.path());
        assert!(
            !client.quic_recently_failed(),
            "a client that never tried QUIC must probe it"
        );
    }

    /// After a failed QUIC attempt the client skips the probe — and the
    /// record survives a restart, so a client that is restarted every
    /// few minutes does not pay the handshake timeout every time.
    #[test]
    fn a_failed_quic_attempt_skips_the_probe_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let client = client_for(dir.path());
        client.record_quic_failure();
        assert!(client.quic_recently_failed());

        // A "restart" — a new client reading the same directory.
        let restarted = client_for(dir.path());
        assert!(
            restarted.quic_recently_failed(),
            "the QUIC failure record must survive a restart"
        );
    }

    /// The client's relay keeps the **response** direction open after
    /// the gateway's direction ended.
    ///
    /// A backend that answers only after the request is complete has
    /// to reach the gateway — that is what the relay's half-close
    /// handling is for.
    #[tokio::test]
    async fn the_relay_keeps_the_response_direction_open_after_the_request_ended() {
        // A backend that answers only once it saw the end of the
        // request.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let backend_task = tokio::spawn(async move {
            let (mut backend, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = backend.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            // Wait for the half-close: the client shuts the backend's
            // write side down when the gateway's direction ended.
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
            backend.write_all(b"pong").await.unwrap();
            backend.shutdown().await.unwrap();
        });

        let (mut gateway, tunnel) = tokio::io::duplex(4096);
        let relay = tokio::spawn(async move {
            let dial = |host: &str, port: u16| {
                let host = host.to_owned();
                async move { dial_target(host, port).await }
            };
            serve_tunnel_stream(tunnel, dial).await
        });

        gateway
            .write_all(format!("CONNECT 127.0.0.1:{port}\r\n").as_bytes())
            .await
            .unwrap();
        gateway.flush().await.unwrap();
        assert_eq!(read_crlf_line(&mut gateway).await.unwrap(), "OK");

        // The gateway writes the request and ends its direction.
        gateway.write_all(b"ping").await.unwrap();
        gateway.flush().await.unwrap();
        gateway.shutdown().await.unwrap();

        // The response still arrives.
        let mut seen = Vec::new();
        gateway.read_to_end(&mut seen).await.unwrap();
        assert_eq!(seen, b"pong");

        relay.await.unwrap().unwrap();
        backend_task.await.unwrap();
    }

    /// The client's relay keeps the **request** direction open after
    /// the backend's direction ended.
    ///
    /// A backend that answers and then hangs up must not cost the
    /// gateway the bytes it still had to send.
    #[tokio::test]
    async fn the_relay_keeps_the_request_direction_open_after_the_response_ended() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let backend_task = tokio::spawn(async move {
            let (mut backend, _) = listener.accept().await.unwrap();
            // Answer, then end the response direction.
            backend.write_all(b"pong").await.unwrap();
            backend.shutdown().await.unwrap();
            // The request direction is still open.
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"more");
        });

        let (mut gateway, tunnel) = tokio::io::duplex(4096);
        let relay = tokio::spawn(async move {
            let dial = |host: &str, port: u16| {
                let host = host.to_owned();
                async move { dial_target(host, port).await }
            };
            serve_tunnel_stream(tunnel, dial).await
        });

        gateway
            .write_all(format!("CONNECT 127.0.0.1:{port}\r\n").as_bytes())
            .await
            .unwrap();
        gateway.flush().await.unwrap();
        assert_eq!(read_crlf_line(&mut gateway).await.unwrap(), "OK");

        // The gateway reads the answer, then sends what it still had
        // to say.
        let mut answered = Vec::new();
        gateway.read_to_end(&mut answered).await.unwrap();
        assert_eq!(answered, b"pong");
        gateway.write_all(b"more").await.unwrap();
        gateway.flush().await.unwrap();
        gateway.shutdown().await.unwrap();

        relay.await.unwrap().unwrap();
        backend_task.await.unwrap();
    }

    /// The skip expires: after the ten-minute window the client probes
    /// QUIC again, so a network that unblocks UDP is picked up
    /// without operator action.
    #[test]
    fn the_quic_probe_skip_expires() {
        let dir = tempfile::tempdir().unwrap();
        let client = client_for(dir.path());
        client.record_quic_failure();
        // Backdate the record past the skip window.
        let old = unix_now() - QUIC_PROBE_SKIP_SECS - 60;
        std::fs::write(&client.settings.quic_failure_path, old.to_string()).unwrap();
        assert!(
            !client.quic_recently_failed(),
            "the client must probe QUIC again after the skip window"
        );
    }

    /// The upgrade request carries the pid even when the host could
    /// not be named: the handshake must not depend on the hostname.
    #[test]
    fn the_upgrade_request_carries_the_pid_without_a_hostname() {
        let metadata = SessionMetadata {
            pid: 4242,
            hostname: None,
        };
        let attempt = AttemptProof::fresh("secret-token").unwrap();
        let headers = upgrade_headers(&metadata, &attempt);
        assert!(
            headers
                .iter()
                .any(|(name, value)| name == TUNNEL_PID_HEADER && value == "4242"),
            "the pid must be reported: {headers:?}"
        );
        assert!(
            !headers
                .iter()
                .any(|(name, _)| name == TUNNEL_HOSTNAME_HEADER),
            "a host without a name must not report one: {headers:?}"
        );
        let (bytes, _) = build_ws_upgrade_request("/tunnel?name=office", "gw:8080", &headers);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains(&format!("{TUNNEL_PID_HEADER}: 4242\r\n")),
            "{text}"
        );
        assert!(!text.contains(TUNNEL_HOSTNAME_HEADER), "{text}");
    }

    /// The upgrade request carries the hostname when the host could be
    /// named.
    #[test]
    fn the_upgrade_request_carries_the_hostname() {
        let metadata = SessionMetadata {
            pid: 4242,
            hostname: Some("office.example.com".to_string()),
        };
        let attempt = AttemptProof::fresh("secret-token").unwrap();
        let headers = upgrade_headers(&metadata, &attempt);
        let (bytes, _) = build_ws_upgrade_request("/tunnel?name=office", "gw:8080", &headers);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains(&format!("{TUNNEL_HOSTNAME_HEADER}: office.example.com\r\n")),
            "{text}"
        );
    }

    /// The upgrade request carries the proof, the timestamp and the
    /// nonce — and no bearer token.
    #[test]
    fn the_upgrade_request_carries_the_proof_and_no_token() {
        let metadata = SessionMetadata {
            pid: 4242,
            hostname: None,
        };
        let attempt = AttemptProof::fresh("secret-token").unwrap();
        let headers = upgrade_headers(&metadata, &attempt);
        let (bytes, _) = build_ws_upgrade_request("/tunnel?name=office", "gw:8080", &headers);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains(&format!("{TUNNEL_PROOF_HEADER}: {}\r\n", attempt.proof)),
            "{text}"
        );
        assert!(
            text.contains(&format!("{TUNNEL_TS_HEADER}: {}\r\n", attempt.ts)),
            "{text}"
        );
        assert!(
            text.contains(&format!("{TUNNEL_NONCE_HEADER}: {}\r\n", attempt.nonce)),
            "{text}"
        );
        assert!(!text.contains("secret-token"), "{text}");
        assert!(!text.contains("Authorization"), "{text}");
    }

    /// The timestamp is the tun's Unix time in seconds, as decimal
    /// ASCII: parsing it and rendering it again gives the string
    /// itself, so the bytes the MAC covers are canonical.
    #[test]
    fn the_timestamp_is_canonical_decimal_ascii() {
        let attempt = AttemptProof::fresh("secret-token").unwrap();
        let parsed: u64 = attempt.ts.parse().expect("the timestamp must be a number");
        assert_eq!(parsed.to_string(), attempt.ts);
        assert!(
            attempt.ts.bytes().all(|byte| byte.is_ascii_digit()),
            "the timestamp must carry digits only: {}",
            attempt.ts
        );
    }

    /// The nonce is exactly 32 lower-case hex characters, and two
    /// attempts never carry the same one — so two attempts in the same
    /// second still carry different proofs.
    #[test]
    fn the_nonce_is_fresh_and_well_formed() {
        let first = AttemptProof::fresh("secret-token").unwrap();
        let second = AttemptProof::fresh("secret-token").unwrap();
        for attempt in [&first, &second] {
            assert_eq!(attempt.nonce.len(), 32, "{}", attempt.nonce);
            assert!(
                attempt
                    .nonce
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
                "the nonce must be lower-case hex: {}",
                attempt.nonce
            );
            assert_eq!(attempt.proof.len(), 64, "{}", attempt.proof);
        }
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.proof, second.proof);
        assert!(crate::tunnel::verify_proof(
            "secret-token",
            &first.ts,
            &first.nonce,
            &first.proof
        ));
    }

    /// A name that travels on the wire is not empty and carries none of
    /// the characters that would break the `AUTH` line's whitespace
    /// split or the `/tunnel?name=…` query.
    #[test]
    fn a_wire_safe_name_is_accepted_and_anything_else_is_refused() {
        for name in ["office", "office.example.com", "home-nas_1"] {
            assert!(name_is_wire_safe(name), "{name:?} must be accepted");
        }
        for name in [
            "",
            "two words",
            "tab\tname",
            "line\r\nbreak",
            "nul\0name",
            "a&b",
            "a#b",
            "a?b",
            "a%b",
        ] {
            assert!(!name_is_wire_safe(name), "{name:?} must be refused");
        }
    }

    /// A name that is not wire-safe is refused before anything is
    /// dialled: the outcome names no transport.
    #[tokio::test]
    async fn an_unusable_name_opens_no_connection() {
        let dir = tempfile::tempdir().unwrap();
        let client = TunnelClient::new(TunSettings {
            server: "127.0.0.1:9001".into(),
            token: "secret-token".into(),
            name: "not a name".into(),
            transport: TransportSelector::Auto,
            pin_path: dir.path().join("tun.pins"),
            quic_failure_path: dir.path().join("tun.quic-fail"),
        });
        match client.connect_once().await {
            SessionOutcome::NotConnected { transport, error } => {
                assert_eq!(transport, None, "no transport may be attempted");
                assert!(matches!(error, TunnelError::Invalid(_)), "{error}");
            }
            other => panic!("the session must not have been established: {other:?}"),
        }
    }

    /// An empty token is refused before anything is dialled: a proof of
    /// possession cannot be computed without a key.
    #[tokio::test]
    async fn an_empty_token_opens_no_connection() {
        let dir = tempfile::tempdir().unwrap();
        let client = TunnelClient::new(TunSettings {
            server: "127.0.0.1:9001".into(),
            token: String::new(),
            name: "office".into(),
            transport: TransportSelector::Auto,
            pin_path: dir.path().join("tun.pins"),
            quic_failure_path: dir.path().join("tun.quic-fail"),
        });
        match client.connect_once().await {
            SessionOutcome::NotConnected { transport, error } => {
                assert_eq!(transport, None, "no transport may be attempted");
                assert!(matches!(error, TunnelError::Invalid(_)), "{error}");
            }
            other => panic!("the session must not have been established: {other:?}"),
        }
    }
}
