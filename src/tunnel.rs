//! The tunnel's wire protocol.
//!
//! # The shape of a tunnel
//!
//! ```text
//!                 raw HTTP/1.1 bytes (or WS frame bytes)
//!                           │
//!                           ▼
//!                tokio::io::copy_bidirectional_with_sizes  ← both paths
//!                           │
//!                           ▼
//!                 yamux::Stream (one per request/conn)
//!                           │
//!                           ▼
//!                 yamux::Session
//!                           │
//!                           ▼
//!              tokio::io::DuplexStream   ← yamux's "transport"
//!                           │
//!                           ▼
//!              WsBridge task: pumps bytes between
//!              the DuplexStream and the fastwebsockets
//!              WebSocket, dealing with frame boundaries.
//!                           │
//!                           ▼
//!                       tokio TCP
//! ```
//!
//! # The splice
//!
//! A tunnel stream carries a single `CONNECT <host>:<port>`
//! instruction, the tun's `OK` (or `ERR <reason>`) answer and then
//! nothing but bytes. The gateway writes the client's request bytes
//! into the stream and the tun copies them to the backend socket
//! without interpreting them — so the tun speaks no HTTP at all, and
//! SSE, WebSocket upgrades and every other protocol feature the
//! gateway owns work over the tunnel without a counterpart on the
//! tun's side.
//!
//! # Design choices
//!
//! * **yamux** is HashiCorp's compact 12-byte-header multiplexer
//!   (used by libp2p / Consul / Nomad). Its sliding-window flow
//!   control is what the old msgpack frame protocol lacked.
//! * **fastwebsockets** is a 2-4×-faster zero-copy WS parser.
//!   The `permessage-deflate` extension is built in and tuned
//!   for tun (sliding window).
//! * **A proof of possession** is the auth channel: the tun sends
//!   `HMAC-SHA256(token, ts || nonce)` instead of the token, and the
//!   gateway recomputes it — in the WebSocket upgrade callback or,
//!   over QUIC, on the control stream.
//! * **One stream per HTTP request / WS connection** — no
//!   shared-stream multiplexing, no rid correlation. Eliminates the
//!   msgpack double-parse (ngx struct → tun re-serialize).
//! * **Hop-by-hop header stripping** is the gateway's
//!   responsibility (RFC 7230 §6.1) when re-serializing the
//!   HTTP/1.1 byte stream to the backend.
//!
//! # Failure modes
//!
//! * A torn yamux stream is signalled to the peer as RST, not
//!   FIN. The peer sees EOF on the read side and surfaces the
//!   5xx to the client.
//! * A refused tunnel answers `ERR <reason>` on the stream and
//!   closes it; the gateway turns that into a 502 for the client.
//! * Relay half-close: when one side sends EOF, the relay shuts
//!   down that direction of the *other* leg and continues
//!   forwarding bytes for the still-open direction.

use std::fmt::Write as _;
use std::future::Future;
use std::io::{Error, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::{Error as TunnelError, Result};

/// The tun's trust-on-first-use pin store.
pub mod pin;

/// The QUIC client and server transports.
pub mod quic;

/// The WebSocket/TCP transport.
pub mod ws;

/// Largest protocol line the tunnel accepts.
///
/// The protocol fixes the length of every line it puts on the wire:
/// the `CONNECT` instruction, the `OK` / `ERR` reply and the `AUTH`
/// control line are all at most this long.
///
/// The reader applies the limit to the bytes it accumulates before
/// the LF, so the CR of a CRLF terminator counts against it.
pub(crate) const MAX_INSTRUCTION_LEN: usize = 4096;

/// Marker for which side of a tunnel we are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRole {
    /// The gateway — accepts inbound connections and runs the yamux
    /// server.
    Server,
    /// The tun — dials outbound and runs the yamux client.
    Client,
}

/// Which transport carries a tunnel's byte streams.
///
/// Two exist: QUIC (the primary transport) and WebSocket-over-TCP
/// (the fallback for networks where UDP is blocked).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportKind {
    /// QUIC — one connection per tun, one bidirectional stream per
    /// request. Encrypted by default.
    Quic,
    /// WebSocket over TCP — the fallback transport.
    Tcp,
}

impl TransportKind {
    /// The stable, lower-case name of the transport — the spelling the
    /// log lines and the admin UI use.
    pub fn as_str(&self) -> &'static str {
        match self {
            TransportKind::Quic => "quic",
            TransportKind::Tcp => "tcp",
        }
    }
}

impl std::fmt::Display for TransportKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A byte stream carried by a tunnel transport.
///
/// The tunnel is a **splice**: the gateway writes HTTP into a tunnel
/// stream and the tun copies those bytes to the backend socket
/// without interpreting them. Both transports therefore hand out plain
/// byte streams — nothing above this seam knows whether the bytes
/// travel over a QUIC bidirectional stream or a yamux stream inside a
/// WebSocket.
///
/// A stream is moved into the one task that serves it, so `Send` is
/// what the crate needs; `Sync` would constrain every transport's
/// stream for nothing.
pub trait TunnelByteStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> TunnelByteStream for T {}

/// A boxed tunnel byte stream.
pub type TunnelStream = Box<dyn TunnelByteStream>;

/// A transport that carries a tun's byte streams.
///
/// The gateway uses [`TunnelTransport::open_stream`] to start a new
/// request stream towards a tun; the tun uses
/// [`TunnelTransport::accept_stream`] to pick up the streams the
/// gateway opened. Both directions exist on both transports (yamux and
/// QUIC are symmetric), so a single trait covers the two roles.
#[async_trait::async_trait]
pub trait TunnelTransport: Send + Sync {
    /// Open a new byte stream towards the tun.
    async fn open_stream(&self) -> Result<TunnelStream>;

    /// Accept the next inbound byte stream from the gateway. `None`
    /// means the session has ended.
    async fn accept_stream(&self) -> Option<Result<TunnelStream>>;

    /// Which transport this is — for the logs and the admin UI.
    fn kind(&self) -> TransportKind;
}

// ---------------------------------------------------------------------------
// Connection instruction
// ---------------------------------------------------------------------------

/// Encode the connection instruction the gateway writes at the start of
/// every tunnel stream:
///
/// ```text
/// CONNECT <host>:<port>\r\n
/// ```
///
/// The host is sent as a **name**, not as an address: the tun resolves
/// it in the operator's own network, so a backend that is only
/// reachable from the tun's side works. The instruction is a single
/// line, so the tun can read it before it has connected to anything.
pub fn encode_connect(host: &str, port: u16) -> Vec<u8> {
    // The instruction is a **line**: a host carrying CR, LF or NUL
    // would split it and leave a forged line in the tun's stream. The
    // backend URL is admin-controlled, so this is a defence in depth
    // rather than a reachable hole.
    if host.contains(['\r', '\n', '\0']) {
        // The host cannot be encoded safely, so the instruction is
        // deliberately malformed: the tun refuses it and the request
        // fails instead of smuggling a line.
        return b"CONNECT <invalid-host>\r\n".to_vec();
    }
    format!("CONNECT {host}:{port}\r\n").into_bytes()
}

/// Decode a `CONNECT <host>:<port>` instruction.
pub fn decode_connect(line: &[u8]) -> Result<(String, u16)> {
    let text = std::str::from_utf8(line)
        .map_err(|e| TunnelError::Protocol(format!("connect line: utf-8: {e}")))?;
    let text = text.trim_end_matches(['\r', '\n']);
    let rest = text.strip_prefix("CONNECT ").ok_or_else(|| {
        TunnelError::Protocol(format!("expected a CONNECT instruction, got {text:?}"))
    })?;
    let (host, port) = rest.rsplit_once(':').ok_or_else(|| {
        TunnelError::Protocol(format!("CONNECT instruction has no port: {text:?}"))
    })?;
    if host.is_empty() {
        return Err(TunnelError::Protocol(format!(
            "CONNECT instruction has no host: {text:?}"
        )));
    }
    let port: u16 = port.parse().map_err(|e| {
        TunnelError::Protocol(format!("CONNECT instruction has a bad port: {text:?}: {e}"))
    })?;
    // An IPv6 literal arrives bracketed (`[::1]:8080`). The brackets
    // are URL syntax, not part of the host — and `getaddrinfo` does
    // not accept them, so the tun would fail to resolve the backend.
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Ok((host.to_string(), port))
}

/// The tun's answer to a `CONNECT` instruction: `OK\r\n`, or
/// `ERR <reason>\r\n` when the target could not be reached.
///
/// The reason is one line: CR and LF are replaced with a space, so a
/// reason can never smuggle a second line into the gateway's stream.
/// It is bounded as well — the reply is a protocol line, and a reason
/// that quotes the instruction it is about would push it past the
/// line limit.
pub fn encode_connect_reply(result: std::result::Result<(), &str>) -> Vec<u8> {
    match result {
        Ok(()) => b"OK\r\n".to_vec(),
        Err(reason) => {
            let reason = bounded_reason(reason);
            format!("ERR {reason}\r\n").into_bytes()
        }
    }
}

/// The reason of an `ERR` reply, on one line and within the line
/// limit.
///
/// The reason can quote the instruction it is about — and the
/// instruction is a protocol line itself, so the reply has to be
/// bounded: the peer's line reader would refuse a longer one.
fn bounded_reason(reason: &str) -> String {
    // The "ERR " prefix and the CRLF terminator count against the
    // limit, and the ellipsis that marks a cut reason takes three
    // more.
    const LIMIT: usize = MAX_INSTRUCTION_LEN - "ERR ".len() - 2;
    const MARKER: &str = "...";
    let reason = reason.replace(['\r', '\n'], " ");
    if reason.len() <= LIMIT {
        return reason;
    }
    let mut end = LIMIT - MARKER.len();
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{MARKER}", &reason[..end])
}

/// Decode the tun's answer to a `CONNECT` instruction.
pub fn decode_connect_reply(line: &[u8]) -> Result<std::result::Result<(), String>> {
    let text = std::str::from_utf8(line)
        .map_err(|e| TunnelError::Protocol(format!("reply: utf-8: {e}")))?;
    let text = text.trim_end_matches(['\r', '\n']);
    if text == "OK" {
        return Ok(Ok(()));
    }
    if let Some(reason) = text.strip_prefix("ERR ") {
        return Ok(Err(reason.to_string()));
    }
    Err(TunnelError::Protocol(format!(
        "unexpected CONNECT reply: {text:?}"
    )))
}

// ---------------------------------------------------------------------------
// QUIC control-stream authentication
// ---------------------------------------------------------------------------

/// How many characters a proof has: a SHA-256 tag, lower-case hex.
const PROOF_LEN: usize = 64;

/// How many characters a nonce has: 16 random bytes, lower-case hex.
const NONCE_LEN: usize = 32;

/// Whether `value` is exactly `len` lower-case hexadecimal characters.
fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// The proof of possession a tun authenticates with.
///
/// ```text
/// proof = hex_lower( HMAC-SHA256( key = token_bytes, msg = ts_bytes || nonce_bytes ) )
/// ```
///
/// The key is the configured token's UTF-8 bytes; the message is the
/// ASCII of `ts` immediately followed by the ASCII of `nonce` — no
/// separator, no trimming and no re-serialisation of either field.
/// Both fields are canonical (`ts` is ASCII digits, `nonce` is exactly
/// 32 lower-case hex characters at the end), so the concatenation
/// parses back unambiguously.
///
/// The proof is computed over the exact bytes that are transmitted, so
/// the two ends cannot disagree about the layout. The verifier
/// recomputes it over what it received and only *parses* `ts`
/// afterwards, for its freshness window.
pub fn proof_for(token: &str, ts: &str, nonce: &str) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(token.as_bytes())
        .expect("HMAC accepts a key of any length");
    mac.update(ts.as_bytes());
    mac.update(nonce.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut out = String::with_capacity(tag.len() * 2);
    for byte in tag {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Whether `proof` proves possession of `token` for this `(ts, nonce)`
/// pair.
///
/// The comparison is constant time: an XOR fold over two equal-length
/// strings, with no early return on the first differing byte. The
/// length check is not constant time — the length is not secret.
///
/// A proof that is not 64 lower-case hex characters, and an empty
/// token, are both `false`; a verifier must never accept an empty key.
pub fn verify_proof(token: &str, ts: &str, nonce: &str, proof: &str) -> bool {
    if token.is_empty() || !is_lower_hex(proof, PROOF_LEN) {
        return false;
    }
    let expected = proof_for(token, ts, nonce);
    let mut difference = 0u8;
    for (ours, theirs) in expected.bytes().zip(proof.bytes()) {
        difference |= ours ^ theirs;
    }
    difference == 0
}

/// The tun's authentication line.
///
/// The proof convinces the gateway that the peer holds the token
/// without putting the token on the wire; the name identifies the tun
/// and the version says which wire format it speaks. `ts` and `nonce`
/// are the raw transmitted bytes the proof was computed over, so a
/// verifier never re-serialises them. The pid and the hostname are the
/// diagnostics the gateway records, so an operator can tell which
/// process on which host a session belongs to.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthLine {
    /// The proof of possession: `HMAC-SHA256(token, ts || nonce)`, 64
    /// lower-case hex characters.
    pub proof: String,
    /// The tun's registered name.
    pub name: String,
    /// The tunnel protocol version the tun speaks.
    pub version: u32,
    /// The tun's Unix time in seconds, as transmitted: decimal ASCII.
    pub ts: String,
    /// The nonce the proof was computed over, as transmitted: 32
    /// lower-case hex characters.
    pub nonce: String,
    /// The tun's process id.
    pub pid: Option<u32>,
    /// The host the tun runs on.
    pub hostname: Option<String>,
}

impl std::fmt::Debug for AuthLine {
    /// Redacts the proof and the nonce.
    ///
    /// The proof and the nonce are the credential now — together with
    /// `ts` they authenticate a session inside the gateway's freshness
    /// window — so the derived `Debug` would put a replayable
    /// credential into every log line that dumps the struct. `ts` is
    /// not secret: it travels in cleartext and it is what makes a
    /// wrong clock diagnosable.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthLine")
            .field("proof", &"<redacted>")
            .field("name", &self.name)
            .field("version", &self.version)
            .field("ts", &self.ts)
            .field("nonce", &"<redacted>")
            .field("pid", &self.pid)
            .field("hostname", &self.hostname)
            .finish()
    }
}

/// Longest hostname the tun reports.
const MAX_HOSTNAME_LEN: usize = 64;

/// Clean a hostname into the characters the protocol allows.
///
/// Only `[A-Za-z0-9._-]` survives, and the result is cut at 64
/// characters. The set is ASCII, so a character is a byte and the cut
/// cannot split one. A hostname that is empty after the cleaning has no
/// value at all.
///
/// The rule lives here alone: the tun writes the cleaned value and the
/// gateway reads it, and two copies of the rule would drift.
pub fn sanitize_hostname(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(MAX_HOSTNAME_LEN)
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    Some(cleaned)
}

/// Encode the QUIC control line the tun writes right after the
/// handshake:
///
/// ```text
/// AUTH <proof> <name> <protocol-version> ts=<ts> nonce=<nonce>[ pid=<pid>][ hostname=<hostname>]\r\n
/// ```
///
/// QUIC has no upgrade request to carry the proof in, so the tun opens
/// a control stream and authenticates there. The gateway verifies the
/// proof against the `tun` table **before** it opens any request stream
/// on that connection.
///
/// The pid and the hostname are the diagnostics. Both are optional: a
/// host that cannot name itself still makes a tunnel. The encoder is
/// pure: the caller builds canonical values by construction.
pub fn encode_auth(line: &AuthLine) -> Vec<u8> {
    let mut text = format!(
        "AUTH {} {} {} ts={} nonce={}",
        line.proof, line.name, line.version, line.ts, line.nonce
    );
    if let Some(pid) = line.pid {
        let _ = write!(text, " pid={pid}");
    }
    if let Some(hostname) = line.hostname.as_deref().and_then(sanitize_hostname) {
        let _ = write!(text, " hostname={hostname}");
    }
    text.push_str("\r\n");
    text.into_bytes()
}

/// Decode an `AUTH` control line.
///
/// The first three fields are the proof, the name and the protocol
/// version, and all three are required. The fields after them are
/// key-value pairs: `ts` and `nonce` are required and are kept as the
/// raw transmitted bytes, `pid` and `hostname` are the diagnostics, and
/// every other key is ignored.
///
/// The credential fields are validated: the proof is 64 lower-case hex
/// characters, the nonce is 32 lower-case hex characters and `ts` is
/// non-empty ASCII digits. Canonical fields are what make "the MAC
/// over what arrived" unambiguous, so a line that carries anything else
/// is refused.
///
/// A diagnostic never refuses a handshake: a `pid` that is not a
/// number is read as absent, and a hostname is cleaned before it is
/// returned. A key that appears twice keeps its **first** value.
pub fn decode_auth(line: &[u8]) -> Result<AuthLine> {
    let text = std::str::from_utf8(line)
        .map_err(|e| TunnelError::Protocol(format!("auth line: utf-8: {e}")))?;
    let text = text.trim_end_matches(['\r', '\n']);
    let masked = masked_auth_line(text);
    let mut parts = text.split_whitespace();
    if parts.next() != Some("AUTH") {
        return Err(TunnelError::Protocol(format!(
            "expected an AUTH line, got {masked:?}"
        )));
    }
    let proof = parts
        .next()
        .ok_or_else(|| TunnelError::Protocol(format!("AUTH line has no proof: {masked:?}")))?;
    let name = parts
        .next()
        .ok_or_else(|| TunnelError::Protocol(format!("AUTH line has no name: {masked:?}")))?;
    let version = parts
        .next()
        .ok_or_else(|| {
            TunnelError::Protocol(format!("AUTH line has no protocol version: {masked:?}"))
        })?
        .parse::<u32>()
        .map_err(|e| {
            TunnelError::Protocol(format!(
                "AUTH line has a bad protocol version: {masked:?}: {e}"
            ))
        })?;

    let mut ts = None;
    let mut nonce = None;
    let mut pid = None;
    let mut hostname = None;
    let mut seen_ts = false;
    let mut seen_nonce = false;
    let mut seen_pid = false;
    let mut seen_hostname = false;
    for field in parts {
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        match key {
            "ts" if !seen_ts => {
                seen_ts = true;
                ts = Some(value);
            }
            "nonce" if !seen_nonce => {
                seen_nonce = true;
                nonce = Some(value);
            }
            "pid" if !seen_pid => {
                seen_pid = true;
                pid = value.parse::<u32>().ok();
            }
            "hostname" if !seen_hostname => {
                seen_hostname = true;
                hostname = sanitize_hostname(value);
            }
            _ => {}
        }
    }

    let ts =
        ts.ok_or_else(|| TunnelError::Protocol(format!("AUTH line has no ts= field: {masked:?}")))?;
    let nonce = nonce.ok_or_else(|| {
        TunnelError::Protocol(format!("AUTH line has no nonce= field: {masked:?}"))
    })?;
    if !is_lower_hex(proof, PROOF_LEN) {
        return Err(TunnelError::Protocol(format!(
            "AUTH line has a malformed proof: {masked:?}"
        )));
    }
    if !is_lower_hex(nonce, NONCE_LEN) {
        return Err(TunnelError::Protocol(format!(
            "AUTH line has a malformed nonce: {masked:?}"
        )));
    }
    if ts.is_empty() || !ts.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(TunnelError::Protocol(format!(
            "AUTH line has a malformed ts: {masked:?}"
        )));
    }

    Ok(AuthLine {
        proof: proof.to_string(),
        name: name.to_string(),
        version,
        ts: ts.to_string(),
        nonce: nonce.to_string(),
        pid,
        hostname,
    })
}

/// The AUTH line with its proof and nonce masked, for an error message.
///
/// The proof and the nonce are the tun's credential for the gateway's
/// freshness window and an error message ends up in the operator's
/// log, so neither ever appears in one.
fn masked_auth_line(text: &str) -> String {
    let mut masked = String::new();
    for (index, field) in text.split_whitespace().enumerate() {
        if index > 0 {
            masked.push(' ');
        }
        if index == 1 {
            masked.push_str("<redacted>");
        } else if field.starts_with("nonce=") {
            masked.push_str("nonce=<redacted>");
        } else {
            masked.push_str(field);
        }
    }
    masked
}

/// The message both sides use when the protocol versions disagree.
///
/// It names **both** versions so the operator can tell which side is
/// behind, instead of guessing from a generic protocol error.
pub fn protocol_version_mismatch(ours: u32, theirs: u32) -> String {
    // ASCII only: the message travels in an HTTP status line (the
    // WebSocket/TCP transport refuses the upgrade with it), and a
    // status line has to stay ASCII.
    format!(
        "tunnel protocol version mismatch: this side speaks v{ours}, the peer speaks v{theirs} \
         - upgrade the tun and the gateway together"
    )
}

/// Encode the gateway's answer to an `AUTH` control line:
/// `OK <protocol-version>\r\n`, or `ERR <reason>\r\n`.
pub fn encode_auth_reply(result: std::result::Result<u32, &str>) -> Vec<u8> {
    match result {
        Ok(version) => format!("OK {version}\r\n").into_bytes(),
        Err(reason) => format!("ERR {reason}\r\n").into_bytes(),
    }
}

/// Decode the gateway's answer to an `AUTH` control line.
///
/// On success the answer carries the gateway's protocol version, so
/// the tun can refuse a gateway that speaks a different one even when
/// the tun's own line was accepted.
pub fn decode_auth_reply(line: &[u8]) -> Result<std::result::Result<u32, String>> {
    let text = std::str::from_utf8(line)
        .map_err(|e| TunnelError::Protocol(format!("auth reply: utf-8: {e}")))?;
    let text = text.trim_end_matches(['\r', '\n']);
    if let Some(rest) = text.strip_prefix("OK") {
        let version = rest
            .trim()
            .parse::<u32>()
            .map_err(|e| TunnelError::Protocol(format!("auth reply: {e}")))?;
        return Ok(Ok(version));
    }
    if let Some(reason) = text.strip_prefix("ERR ") {
        return Ok(Err(reason.to_string()));
    }
    Err(TunnelError::Protocol(format!(
        "unexpected AUTH reply: {text:?}"
    )))
}

/// Wire-format version of the tunnel protocol.
///
/// A tun and a gateway that disagree on this number speak different
/// protocols, so both sides refuse the connection with a message
/// naming **both** versions instead of failing later inside the
/// protocol with an opaque error.
///
/// The version travels in its own handshake on each transport: as an
/// extra header of the WebSocket upgrade request (TCP fallback) and in
/// the `AUTH` control line (QUIC).
///
/// Version 4 is the proof of possession: the tun sends
/// `HMAC-SHA256(token, ts || nonce)` instead of the token, on both
/// transports. There is no version-3 path — the bearer token is gone,
/// and the two ends are upgraded together.
pub const TUNNEL_PROTOCOL_VERSION: u32 = 4;

/// Read a single CRLF-terminated line off a byte stream.
///
/// Used for the `CONNECT` instruction, the `OK` / `ERR` reply and the
/// `AUTH` control line. The line is returned **without** its
/// terminator. The crate enforces the line limit itself, so a peer
/// that never sends a newline cannot make us allocate without limit.
///
/// **The read is one byte at a time on purpose.** The gateway reads
/// the tun's `OK` reply off the *same* stream that later carries the
/// response, so a buffered read would swallow the first response
/// bytes. One byte at a time leaves the rest of the stream exactly
/// where it was.
pub async fn read_crlf_line<R>(r: &mut R) -> Result<String>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(64);
    let mut tmp = [0u8; 1];
    loop {
        let n = r.read(&mut tmp).await?;
        if n == 0 {
            return Err(TunnelError::Io(Error::new(
                ErrorKind::UnexpectedEof,
                "eof before the end of the line",
            )));
        }
        if tmp[0] == b'\n' {
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        buf.push(tmp[0]);
        if buf.len() > MAX_INSTRUCTION_LEN {
            return Err(TunnelError::Protocol(format!(
                "line longer than {MAX_INSTRUCTION_LEN} bytes without a terminator"
            )));
        }
    }
}

// ---------------------------------------------------------------------------
// The relay
// ---------------------------------------------------------------------------

/// The size of the buffer each direction of the relay copies into.
///
/// The buffer is what a direction holds while the other one waits for
/// the peer, so it decides how many bytes a direction moves per round
/// trip. The relay's stall came from copying the two directions one
/// after the other, not from this size.
const RELAY_BUFFER_SIZE: usize = 64 * 1024;

/// Copy bytes in both directions.
///
/// The two directions run at the same time: a write that waits for
/// the other side to accept the bytes must not keep the other
/// direction from being read. A backend that answers while it reads
/// deadlocks a splice that reads and writes one direction at a time.
///
/// When one direction reaches end-of-file, only the *write* half of
/// the other side is shut down; the other direction keeps running.
/// That is what makes a long-lived response survive the end of the
/// request: the tun shuts the backend socket's write side down when
/// the gateway's direction ends and keeps reading the response. The
/// half-close itself is best effort — a peer that is already gone
/// cannot be shut down, and that must not cost the direction that is
/// still running its bytes.
///
/// A plain "copy until both sides are done" would tear the whole
/// connection down as soon as one side finished — killing a response
/// whose request side had already ended.
///
/// The first error either side reports ends the relay: both
/// directions are torn down and the error is returned. An error is
/// not an end-of-file — it says that the bytes that were still to
/// come will never come, and a caller that cannot tell the two apart
/// reads a failed tunnel as a finished one.
pub async fn relay_bidirectional<A, B>(a: &mut A, b: &mut B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut a = BestEffortShutdown { inner: a };
    let mut b = BestEffortShutdown { inner: b };
    match tokio::io::copy_bidirectional_with_sizes(
        &mut a,
        &mut b,
        RELAY_BUFFER_SIZE,
        RELAY_BUFFER_SIZE,
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(e) => {
            // The failure ends the relay: both write halves go down,
            // so the peer sees a FIN and not a connection that hangs.
            let _ = a.shutdown().await;
            let _ = b.shutdown().await;
            Err(TunnelError::Io(e))
        }
    }
}

/// A stream whose half-close is best effort.
///
/// `copy_bidirectional` ends the whole relay when the half-close of a
/// finished direction fails. A peer that is already gone makes that
/// half-close fail — and the direction that is still running still
/// has bytes to deliver.
struct BestEffortShutdown<W> {
    inner: W,
}

impl<W: AsyncRead + Unpin> AsyncRead for BestEffortShutdown<W> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for BestEffortShutdown<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.get_mut().inner).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(_) => Poll::Ready(Ok(())),
        }
    }
}

/// Serve one tunnel stream: read the CONNECT instruction, reach the
/// target, answer `OK` or `ERR`, and relay the bytes.
///
/// The dialer decides how the target is reached. The client's own
/// dialer resolves the host in the operator's network and connects
/// over TCP; a caller may dial something else.
///
/// A target that cannot be reached is answered with `ERR <reason>` and
/// the stream is closed — the gateway turns that into a 502 for the
/// client. So is an instruction that cannot be decoded: the line was
/// read, so the reason can be answered with it.
pub async fn serve_tunnel_stream<S, F, Fut, B>(mut stream: S, mut dial: F) -> Result<()>
where
    S: TunnelByteStream,
    F: FnMut(&str, u16) -> Fut,
    Fut: Future<Output = std::result::Result<B, TunnelError>>,
    B: TunnelByteStream,
{
    let line = read_crlf_line(&mut stream)
        .await
        .map_err(|e| e.with_context("read the CONNECT instruction"))?;
    let (host, port) = match decode_connect(line.as_bytes()) {
        Ok(target) => target,
        Err(e) => {
            // The instruction is malformed: the target is not even
            // known.
            refuse(&mut stream, &e.reason()).await?;
            return Ok(());
        }
    };

    let backend = match dial(&host, port).await {
        Ok(backend) => backend,
        Err(e) => {
            refuse(&mut stream, &e.reason()).await?;
            return Ok(());
        }
    };

    stream.write_all(&encode_connect_reply(Ok(()))).await?;
    stream.flush().await?;

    let mut backend = backend;
    relay_bidirectional(&mut stream, &mut backend).await
}

/// Answer a request with `ERR <reason>`.
///
/// The reason is one line and within the line limit, so the answer
/// cannot smuggle a second line into the peer's stream — and the
/// peer's line reader accepts it.
async fn refuse<S: TunnelByteStream>(stream: &mut S, reason: &str) -> Result<()> {
    stream.write_all(&encode_connect_reply(Err(reason))).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    // -------------------------------------------------------------------
    // Connection instruction
    // -------------------------------------------------------------------

    /// The `CONNECT` instruction is one line, so the tun can read it
    /// before it has connected to anything.
    #[test]
    fn connect_instruction_roundtrips() {
        let bytes = encode_connect("10.0.0.7", 9000);
        assert_eq!(bytes, b"CONNECT 10.0.0.7:9000\r\n");
        let (host, port) = decode_connect(&bytes).unwrap();
        assert_eq!(host, "10.0.0.7");
        assert_eq!(port, 9000);
    }

    /// The host travels as a **name**: the tun resolves it in the
    /// operator's own network, so a backend that is only reachable
    /// from the tun's side works.
    #[test]
    fn connect_instruction_carries_a_host_name() {
        let bytes = encode_connect("backend.internal", 8080);
        let (host, port) = decode_connect(&bytes).unwrap();
        assert_eq!(host, "backend.internal");
        assert_eq!(port, 8080);
    }

    /// An IPv6 literal arrives bracketed; the brackets are URL syntax
    /// and `getaddrinfo` does not accept them, so they must be
    /// stripped before the tun resolves the host.
    #[test]
    fn connect_instruction_strips_the_brackets_of_an_ipv6_literal() {
        let bytes = encode_connect("[::1]", 8080);
        let (host, port) = decode_connect(&bytes).unwrap();
        assert_eq!(host, "::1");
        assert_eq!(port, 8080);
    }

    /// A host carrying a line break would split the instruction and
    /// leave a forged line in the tun's stream, so it is refused.
    #[test]
    fn connect_instruction_refuses_a_host_with_a_line_break() {
        let bytes = encode_connect("evil\r\nCONNECT other:1", 80);
        // The instruction must stay a single line.
        assert_eq!(
            bytes.iter().filter(|b| **b == b'\n').count(),
            1,
            "the instruction must not contain a second line: {:?}",
            String::from_utf8_lossy(&bytes)
        );
        assert!(!String::from_utf8_lossy(&bytes).contains("evil"));
    }

    /// A `CONNECT` instruction without a port is refused — the tun
    /// would have nothing to dial.
    #[test]
    fn connect_instruction_without_port_is_refused() {
        let err = decode_connect(b"CONNECT 10.0.0.7\r\n").unwrap_err();
        assert!(matches!(err, TunnelError::Protocol(_)), "{err}");
    }

    /// A line that is not a `CONNECT` at all is refused too.
    #[test]
    fn connect_instruction_with_wrong_verb_is_refused() {
        let err = decode_connect(b"GET / HTTP/1.1\r\n").unwrap_err();
        assert!(matches!(err, TunnelError::Protocol(_)), "{err}");
    }

    /// The tun answers `OK` or `ERR <reason>`; both must survive the
    /// round-trip, and `ERR` must keep its reason.
    #[test]
    fn connect_reply_roundtrips() {
        assert_eq!(
            decode_connect_reply(&encode_connect_reply(Ok(()))).unwrap(),
            Ok(())
        );
        let err = decode_connect_reply(&encode_connect_reply(Err("no route to host"))).unwrap();
        assert_eq!(err, Err("no route to host".to_string()));
    }

    /// The reason of an `ERR` reply is one line: a reason carrying a
    /// line break would smuggle a second line into the gateway's
    /// stream.
    #[test]
    fn the_err_reason_stays_on_one_line() {
        let bytes = encode_connect_reply(Err("no route\r\nCONNECT other:1"));
        assert_eq!(
            bytes.iter().filter(|b| **b == b'\n').count(),
            1,
            "the reply must not contain a second line: {:?}",
            String::from_utf8_lossy(&bytes)
        );
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.lines().any(|line| line.starts_with("CONNECT")),
            "the reason must not become a line of its own: {text}"
        );
    }

    /// The reply is a protocol line: a reason that quotes the
    /// instruction it is about must not push it past the line limit,
    /// or the peer's line reader would refuse it.
    #[test]
    fn the_err_reply_stays_within_the_line_limit() {
        let reason = "x".repeat(MAX_INSTRUCTION_LEN * 2);
        let bytes = encode_connect_reply(Err(&reason));
        assert!(
            bytes.len() <= MAX_INSTRUCTION_LEN,
            "the reply must fit the line limit: {} bytes",
            bytes.len()
        );
        assert_eq!(
            bytes.iter().filter(|b| **b == b'\n').count(),
            1,
            "the reply must not contain a second line"
        );
    }

    /// An unknown reply is a protocol error, not a silent success.
    #[test]
    fn connect_reply_with_unknown_verb_is_refused() {
        let err = decode_connect_reply(b"MAYBE\r\n").unwrap_err();
        assert!(matches!(err, TunnelError::Protocol(_)), "{err}");
    }

    /// A malformed CONNECT instruction is refused with a reason: the
    /// gateway turns the `ERR` into a 502, and the reason names what
    /// was wrong with the instruction.
    #[tokio::test]
    async fn a_malformed_connect_instruction_is_answered_with_err() {
        let (mut gateway, tunnel) = tokio::io::duplex(4096);
        let relay = tokio::spawn(async move {
            let dial =
                |_host: &str, _port: u16| async { Ok::<_, TunnelError>(tokio::io::duplex(8).0) };
            serve_tunnel_stream(tunnel, dial).await
        });

        gateway
            .write_all(b"CONNECT <invalid-host>\r\n")
            .await
            .unwrap();
        gateway.flush().await.unwrap();

        let reply = read_crlf_line(&mut gateway).await.unwrap();
        assert!(reply.starts_with("ERR "), "the tun must refuse it: {reply}");
        // The reply is the last thing on the stream: the reason
        // cannot have smuggled a second line behind it.
        let mut rest = Vec::new();
        gateway.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "nothing may follow the reply: {rest:?}");
        relay.await.unwrap().unwrap();
    }

    // -------------------------------------------------------------------
    // QUIC control-stream authentication
    // -------------------------------------------------------------------

    /// The tun's token in the tests below.
    const TOKEN: &str = "secret-token";

    /// The timestamp the tests below transmit.
    const TS: &str = "1700000000";

    /// The nonce the tests below transmit.
    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    /// `proof_for(TOKEN, TS, NONCE)` — the layout, pinned.
    const PROOF: &str = "d35ca1ce1c8745944204542917e19c4ee63b8435c3027ce6debfb27641197eb7";

    /// An `AUTH` line with the credential fields of the tests below.
    fn auth_line() -> AuthLine {
        AuthLine {
            proof: PROOF.into(),
            name: "office".into(),
            version: TUNNEL_PROTOCOL_VERSION,
            ts: TS.into(),
            nonce: NONCE.into(),
            pid: None,
            hostname: None,
        }
    }

    /// The `AUTH` line carries the proof, the tun's name, the protocol
    /// version and the `(ts, nonce)` pair the proof was computed over.
    #[test]
    fn auth_line_roundtrips() {
        let bytes = encode_auth(&auth_line());
        let line = decode_auth(&bytes).unwrap();
        assert_eq!(line.proof, PROOF);
        assert_eq!(line.name, "office");
        assert_eq!(line.version, TUNNEL_PROTOCOL_VERSION);
        assert_eq!(line.ts, TS);
        assert_eq!(line.nonce, NONCE);
        assert_eq!(line.pid, None);
        assert_eq!(line.hostname, None);
    }

    /// The proof is `HMAC-SHA256(key = token, msg = ts || nonce)`, with
    /// no separator between the two fields.
    ///
    /// An implementer in another language builds against this vector:
    /// two implementations of one byte layout that drift would only
    /// show up as a handshake that never succeeds.
    #[test]
    fn the_proof_pins_the_layout() {
        assert_eq!(proof_for(TOKEN, TS, NONCE), PROOF);
    }

    /// The proof covers the token and both fields: a byte that differs
    /// anywhere in them changes the tag.
    #[test]
    fn changing_the_token_the_ts_or_the_nonce_changes_the_proof() {
        let proof = proof_for(TOKEN, TS, NONCE);
        assert_ne!(proof, proof_for("secret-token ", TS, NONCE));
        assert_ne!(proof, proof_for(TOKEN, "1700000001", NONCE));
        assert_ne!(
            proof,
            proof_for(TOKEN, TS, "0123456789abcdef0123456789abcdee")
        );
    }

    /// A proof verifies for the pair it was computed over, and for
    /// nothing else.
    #[test]
    fn a_proof_verifies_only_for_its_own_pair() {
        assert!(verify_proof(TOKEN, TS, NONCE, PROOF));
        assert!(!verify_proof(TOKEN, "1700000001", NONCE, PROOF));
        assert!(!verify_proof(
            TOKEN,
            TS,
            "0123456789abcdef0123456789abcdee",
            PROOF
        ));
        assert!(!verify_proof("another-token", TS, NONCE, PROOF));
        assert!(!verify_proof(
            TOKEN,
            TS,
            NONCE,
            &proof_for(TOKEN, TS, NONCE).to_uppercase()
        ));
    }

    /// A proof that is not 64 lower-case hex characters, and an empty
    /// token, are both refused — a verifier must never accept an empty
    /// key, and must never panic on a malformed proof.
    #[test]
    fn a_malformed_proof_and_an_empty_token_never_verify() {
        let short = PROOF[..63].to_string();
        let long = format!("{PROOF}0");
        let upper = PROOF.to_uppercase();
        let not_hex = PROOF.replace('a', "g");
        for proof in [
            "",
            "abc",
            short.as_str(),
            long.as_str(),
            upper.as_str(),
            not_hex.as_str(),
        ] {
            assert!(
                !verify_proof(TOKEN, TS, NONCE, proof),
                "a malformed proof must not verify: {proof:?}"
            );
        }
        assert!(!verify_proof("", TS, NONCE, &proof_for("", TS, NONCE)));
    }

    /// The credential fields are validated: without them the line is
    /// refused, and so is a field that is not in its canonical shape.
    #[test]
    fn an_auth_line_without_a_well_formed_credential_is_refused() {
        let line = |fields: &str| {
            decode_auth(
                format!("AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} {fields}\r\n").as_bytes(),
            )
        };
        assert!(
            line("").is_err(),
            "a line without ts= and nonce= is refused"
        );
        assert!(
            line(&format!("ts={TS}")).is_err(),
            "a line without a nonce is refused"
        );
        assert!(
            line(&format!("nonce={NONCE}")).is_err(),
            "a line without a ts is refused"
        );
        for fields in [
            format!("ts={TS} nonce=abc"),
            format!("ts={TS} nonce={}", NONCE.to_uppercase()),
            format!("ts= nonce={NONCE}"),
            format!("ts=-1 nonce={NONCE}"),
            format!("ts=1700000000.5 nonce={NONCE}"),
        ] {
            assert!(line(&fields).is_err(), "{fields:?} must be refused");
        }
        for proof in ["abc", &PROOF.to_uppercase(), &format!("{PROOF}0")] {
            let err = decode_auth(
                format!("AUTH {proof} office {TUNNEL_PROTOCOL_VERSION} ts={TS} nonce={NONCE}\r\n")
                    .as_bytes(),
            )
            .unwrap_err();
            assert!(matches!(err, TunnelError::Protocol(_)), "{err}");
        }
    }

    /// The diagnostics are optional, and the line reads back as it was
    /// written — with and without each of them.
    #[test]
    fn an_auth_line_roundtrips_with_every_combination_of_diagnostics() {
        for (pid, hostname) in [
            (None, None),
            (Some(4242), None),
            (None, Some("office.example.com".to_string())),
            (Some(4242), Some("office.example.com".to_string())),
        ] {
            let bytes = encode_auth(&AuthLine {
                pid,
                hostname: hostname.clone(),
                ..auth_line()
            });
            let line = decode_auth(&bytes).unwrap();
            assert_eq!(line.pid, pid);
            assert_eq!(line.hostname, hostname);
        }
    }

    /// The diagnostics ride behind the positional fields, in any
    /// order.
    #[test]
    fn the_diagnostics_of_an_auth_line_are_read_in_any_order() {
        let line = decode_auth(
            format!(
                "AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} hostname=office pid=4242 \
                 ts={TS} nonce={NONCE}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(line.pid, Some(4242));
        assert_eq!(line.hostname.as_deref(), Some("office"));
        assert_eq!(line.ts, TS);
        assert_eq!(line.nonce, NONCE);
    }

    /// A key the reader does not know is ignored: a later version of
    /// the tun may report more than this one understands.
    #[test]
    fn an_unknown_key_of_an_auth_line_is_ignored() {
        let line = decode_auth(
            format!(
                "AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} colour=blue pid=4242 \
                 ts={TS} nonce={NONCE}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(line.pid, Some(4242));
        assert_eq!(line.hostname, None);
    }

    /// A field that is not a key-value pair is ignored too.
    #[test]
    fn a_field_without_an_equals_sign_is_ignored() {
        let line = decode_auth(
            format!(
                "AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} nonsense ts={TS} nonce={NONCE}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(line.pid, None);
        assert_eq!(line.hostname, None);
    }

    /// A key that appears twice keeps its first value: a peer cannot
    /// talk a gateway into a second reading of the same field.
    #[test]
    fn a_repeated_key_of_an_auth_line_keeps_its_first_value() {
        let line = decode_auth(
            format!(
                "AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} pid=1 pid=2 hostname=a hostname=b \
                 ts={TS} ts=1 nonce={NONCE} nonce={}\r\n",
                "0".repeat(32)
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(line.pid, Some(1));
        assert_eq!(line.hostname.as_deref(), Some("a"));
        assert_eq!(line.ts, TS);
        assert_eq!(line.nonce, NONCE);
    }

    /// A pid that is not a number is read as absent: a diagnostic must
    /// not refuse a handshake.
    #[test]
    fn an_unusable_pid_of_an_auth_line_is_read_as_absent() {
        for value in ["", "abc", "-1", "99999999999"] {
            let line = decode_auth(
                format!(
                    "AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} pid={value} ts={TS} \
                     nonce={NONCE}\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
            assert_eq!(line.pid, None, "pid={value:?} must not be read");
        }
    }

    /// A hostname longer than the bound is cut, on the way in as well
    /// as on the way out.
    #[test]
    fn a_long_hostname_of_an_auth_line_is_cut() {
        let long = "a".repeat(100);
        let line = decode_auth(
            format!(
                "AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} hostname={long} ts={TS} \
                 nonce={NONCE}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(line.hostname.as_deref().map(str::len), Some(64));
    }

    /// The hostname is cleaned on the way in as well: what a reader
    /// gets is safe to record.
    #[test]
    fn the_hostname_of_an_auth_line_is_cleaned() {
        let line = decode_auth(
            format!(
                "AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} hostname=my/host ts={TS} \
                 nonce={NONCE}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(line.hostname.as_deref(), Some("myhost"));
    }

    /// The line is split on whitespace, so a hostname ends at the
    /// first space. The tun cleans the name before it goes on the
    /// wire, so a line that reaches a reader never carries one.
    #[test]
    fn a_hostname_of_an_auth_line_ends_at_the_first_space() {
        let line = decode_auth(
            format!(
                "AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} hostname=my host ts={TS} \
                 nonce={NONCE}\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(line.hostname.as_deref(), Some("my"));
    }

    /// A line that carries no hostname carries no hostname value: the
    /// handshake does not depend on the field.
    #[test]
    fn an_auth_line_without_a_hostname_carries_none() {
        let bytes = encode_auth(&AuthLine {
            pid: Some(4242),
            ..auth_line()
        });
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("hostname="), "{text}");
        let line = decode_auth(&bytes).unwrap();
        assert_eq!(line.pid, Some(4242));
        assert_eq!(line.hostname, None);
    }

    /// A hostname that was not cleaned on the way in is cleaned on the
    /// way out: the line only ever carries a safe value.
    #[test]
    fn an_auth_line_carries_the_cleaned_hostname() {
        let bytes = encode_auth(&AuthLine {
            hostname: Some("my host\r\nname".into()),
            ..auth_line()
        });
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains(" hostname=myhostname\r\n"), "{text:?}");
    }

    /// The `Debug` impl redacts the proof and the nonce — a log line
    /// that dumps the line must not leak a replayable credential — and
    /// keeps `ts`, the name and the diagnostics.
    #[test]
    fn the_debug_impl_of_an_auth_line_redacts_the_credential() {
        let line = AuthLine {
            pid: Some(4242),
            hostname: Some("office".into()),
            ..auth_line()
        };
        let dumped = format!("{line:?}");
        assert!(!dumped.contains(PROOF), "{dumped}");
        assert!(!dumped.contains(NONCE), "{dumped}");
        assert!(dumped.contains("<redacted>"), "{dumped}");
        assert!(dumped.contains(TS), "{dumped}");
        assert!(dumped.contains("4242"), "{dumped}");
    }

    /// An error that quotes the line must not carry the proof or the
    /// nonce: the message ends up in the operator's log.
    #[test]
    fn an_error_about_an_auth_line_does_not_carry_the_credential() {
        let line =
            format!("AUTH {PROOF} office {TUNNEL_PROTOCOL_VERSION} ts={TS} nonce={NONCE}\r\n");
        for broken in [
            line.replace("AUTH ", "NOPE "),
            line.replace(&format!(" {TUNNEL_PROTOCOL_VERSION} "), " not-a-version "),
            line.replace(TS, "not-a-timestamp"),
            line.replace(NONCE, "abc"),
            line.replace(PROOF, "abc"),
            line.replace(&format!(" ts={TS}"), ""),
            line.replace(&format!(" nonce={NONCE}"), ""),
        ] {
            let err = decode_auth(broken.as_bytes()).unwrap_err();
            let message = err.to_string();
            assert!(!message.contains(PROOF), "{message}");
            assert!(!message.contains(NONCE), "{message}");
        }
    }

    /// A hostname keeps only the characters a protocol line and an
    /// HTTP header allow unescaped.
    #[test]
    fn a_hostname_keeps_only_the_safe_characters() {
        assert_eq!(
            sanitize_hostname("office-1.example.com"),
            Some("office-1.example.com".to_string())
        );
        assert_eq!(sanitize_hostname("my host"), Some("myhost".to_string()));
        assert_eq!(
            sanitize_hostname("bad\r\nname"),
            Some("badname".to_string())
        );
        assert_eq!(sanitize_hostname("tab\tname"), Some("tabname".to_string()));
        assert_eq!(sanitize_hostname("héllo"), Some("hllo".to_string()));
        assert_eq!(sanitize_hostname("a=b"), Some("ab".to_string()));
    }

    /// A hostname longer than the bound is cut.
    #[test]
    fn a_long_hostname_is_cut() {
        let cleaned = sanitize_hostname(&"a".repeat(100)).unwrap();
        assert_eq!(cleaned.len(), 64);
    }

    /// A hostname with nothing sanitary in it has no value at all.
    #[test]
    fn a_hostname_with_nothing_sanitary_is_none() {
        assert_eq!(sanitize_hostname(""), None);
        assert_eq!(sanitize_hostname("!!!"), None);
        assert_eq!(sanitize_hostname(" \r\n\t"), None);
    }

    /// An `AUTH` line without a protocol version is refused: the
    /// gateway could not tell whether the peer speaks the same wire
    /// format.
    #[test]
    fn auth_line_without_version_is_refused() {
        let err = decode_auth(format!("AUTH {PROOF} office\r\n").as_bytes()).unwrap_err();
        assert!(matches!(err, TunnelError::Protocol(_)), "{err}");
    }

    /// The gateway's answer carries the protocol version, so a tun can
    /// refuse a gateway that speaks a different one.
    #[test]
    fn auth_reply_roundtrips() {
        let bytes = encode_auth_reply(Ok(TUNNEL_PROTOCOL_VERSION));
        assert_eq!(
            decode_auth_reply(&bytes).unwrap(),
            Ok(TUNNEL_PROTOCOL_VERSION)
        );
        let refused = decode_auth_reply(&encode_auth_reply(Err("bad token"))).unwrap();
        assert_eq!(refused, Err("bad token".to_string()));
    }

    /// An unknown answer is a protocol error, not a silent success.
    #[test]
    fn auth_reply_with_unknown_verb_is_refused() {
        let err = decode_auth_reply(b"MAYBE\r\n").unwrap_err();
        assert!(matches!(err, TunnelError::Protocol(_)), "{err}");
    }

    /// A version mismatch must name **both** versions, so the operator
    /// can tell which side is behind.
    #[test]
    fn protocol_version_mismatch_names_both_versions() {
        let msg = protocol_version_mismatch(TUNNEL_PROTOCOL_VERSION, 1);
        assert!(
            msg.contains(&format!("v{}", TUNNEL_PROTOCOL_VERSION)),
            "{msg}"
        );
        assert!(msg.contains("v1"), "{msg}");
    }

    // -------------------------------------------------------------------
    // Transport kind
    // -------------------------------------------------------------------

    /// The transport names are the crate's output vocabulary — the log
    /// lines and the admin UI print them.
    #[test]
    fn the_transport_kind_names_are_stable() {
        assert_eq!(TransportKind::Quic.as_str(), "quic");
        assert_eq!(TransportKind::Tcp.as_str(), "tcp");
        assert_eq!(TransportKind::Quic.to_string(), "quic");
        assert_eq!(TransportKind::Tcp.to_string(), "tcp");
    }

    // -------------------------------------------------------------------
    // The line reader
    // -------------------------------------------------------------------

    /// The line reader returns the line without its terminator.
    #[tokio::test]
    async fn the_line_reader_strips_the_terminator() {
        let (mut client, mut server) = tokio::io::duplex(64);
        server.write_all(b"CONNECT host:80\r\nrest").await.unwrap();
        assert_eq!(
            read_crlf_line(&mut client).await.unwrap(),
            "CONNECT host:80"
        );
    }

    /// The line reader reads one byte at a time, so the bytes after the
    /// line stay in the stream — the gateway reads the tun's `OK` reply
    /// off the same stream that later carries the response.
    #[tokio::test]
    async fn the_line_reader_leaves_the_rest_of_the_stream() {
        let (mut client, mut server) = tokio::io::duplex(64);
        server.write_all(b"OK\r\npayload").await.unwrap();
        assert_eq!(read_crlf_line(&mut client).await.unwrap(), "OK");
        let mut rest = [0u8; 7];
        client.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"payload");
    }

    /// A peer that never sends a terminator cannot make the reader
    /// allocate without limit: the protocol's line limit is the
    /// crate's own.
    #[tokio::test]
    async fn the_line_reader_bounds_the_line() {
        let (mut client, mut server) = tokio::io::duplex(MAX_INSTRUCTION_LEN + 1);
        let too_long = vec![b'x'; MAX_INSTRUCTION_LEN + 1];
        server.write_all(&too_long).await.unwrap();
        let err = read_crlf_line(&mut client).await.unwrap_err();
        assert!(matches!(err, TunnelError::Protocol(_)), "{err}");
        assert!(err.to_string().contains("4096"), "{err}");
    }

    // -------------------------------------------------------------------
    // The relay
    // -------------------------------------------------------------------

    /// The relay must keep the response direction open after the
    /// request direction has ended — that is the whole point of the
    /// half-close handling. A backend that answers only after the
    /// request is finished has to reach the client.
    #[tokio::test]
    async fn relay_keeps_the_response_direction_open_after_the_request_ends() {
        let (mut gateway, mut backend) = tokio::io::duplex(1024);

        // The backend only answers once it has seen the end of the
        // request — i.e. after the gateway half-closed.
        let backend_task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let n = backend.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            // Wait for the half-close (EOF on the request side).
            let mut rest = Vec::new();
            backend.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
            backend.write_all(b"pong").await.unwrap();
            backend.shutdown().await.unwrap();
        });

        // The gateway writes the request and then closes its write
        // side; the response must still arrive.
        gateway.write_all(b"ping").await.unwrap();
        gateway.shutdown().await.unwrap();

        let mut seen = Vec::new();
        let mut buf = [0u8; 16];
        loop {
            let n = gateway.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            seen.extend_from_slice(&buf[..n]);
        }
        assert_eq!(seen, b"pong");
        backend_task.await.unwrap();
    }

    /// The relay must stop when both directions are done — it must not
    /// spin forever after the backend closed.
    #[tokio::test]
    async fn relay_returns_when_both_directions_end() {
        let (mut a, mut a_peer) = tokio::io::duplex(64);
        let (mut b, mut b_peer) = tokio::io::duplex(64);
        let backend = tokio::spawn(async move {
            b_peer.write_all(b"hello").await.unwrap();
            b_peer.shutdown().await.unwrap();
        });
        // The gateway side closes its write half, so the relay's first
        // direction ends as well and the relay can finish.
        a_peer.shutdown().await.unwrap();
        relay_bidirectional(&mut a, &mut b).await.unwrap();
        backend.await.unwrap();
        let mut seen = Vec::new();
        a_peer.read_to_end(&mut seen).await.unwrap();
        assert_eq!(seen, b"hello");
    }

    /// A side that fails ends the relay, and the error reaches the
    /// caller. A relay that swallows it reads a dead tunnel as a
    /// finished one — and the truncated response it relays looks like
    /// a whole one.
    #[tokio::test]
    async fn the_relay_reports_a_failing_side() {
        let (mut other, _other_peer) = tokio::io::duplex(64);
        let mut failing = FailingStream;
        let err = relay_bidirectional(&mut failing, &mut other)
            .await
            .expect_err("a failing side must not be swallowed");
        match err {
            TunnelError::Io(e) => assert_eq!(e.kind(), ErrorKind::NotConnected, "{e}"),
            other => panic!("the relay must report the I/O failure: {other:?}"),
        }
    }

    /// A write that fails ends the relay too: the bytes the other side
    /// sent cannot be handed over, and the failure is reported.
    #[tokio::test]
    async fn the_relay_reports_a_failing_write() {
        let (mut other, mut other_peer) = tokio::io::duplex(64);
        other_peer.write_all(b"hello").await.unwrap();
        let mut failing = FailingWriteStream;
        let err = relay_bidirectional(&mut other, &mut failing)
            .await
            .expect_err("a failing write must not be swallowed");
        match err {
            TunnelError::Io(e) => assert_eq!(e.kind(), ErrorKind::BrokenPipe, "{e}"),
            other => panic!("the relay must report the I/O failure: {other:?}"),
        }
    }

    /// A stream whose read always fails — the tunnel's session died
    /// under it.
    struct FailingStream;

    impl AsyncRead for FailingStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(Error::new(
                ErrorKind::NotConnected,
                "the tunnel session ended",
            )))
        }
    }

    impl AsyncWrite for FailingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A stream that carries the bytes and cannot be half-closed.
    ///
    /// The peer of the half-close is already gone, so the half-close
    /// cannot be carried out — but the bytes that are still on their
    /// way must still arrive.
    struct FailingShutdownStream {
        stream: tokio::io::DuplexStream,
    }

    impl AsyncRead for FailingShutdownStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for FailingShutdownStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.get_mut().stream).poll_flush(cx)
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(Error::new(
                ErrorKind::BrokenPipe,
                "the half-close failed",
            )))
        }
    }

    /// A failed half-close does not end the relay.
    ///
    /// The direction that is finished cannot be shut down — its peer
    /// is gone — but the direction that is still running has bytes
    /// left to deliver, and a relay that stops there loses them.
    #[tokio::test]
    async fn a_failed_half_close_does_not_end_the_relay() {
        let (mut a, mut a_peer) = tokio::io::duplex(64);
        let (b, b_peer) = tokio::io::duplex(64);
        let mut b = FailingShutdownStream { stream: b };
        let (mut b_read, mut b_write) = tokio::io::split(b_peer);

        let relay = tokio::spawn(async move { relay_bidirectional(&mut a, &mut b).await });

        // The request ends: the gateway half-closes.
        a_peer.write_all(b"ping").await.unwrap();
        a_peer.shutdown().await.unwrap();

        // The backend answers.
        let mut request = vec![0u8; 4];
        b_read.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"ping");
        b_write.write_all(b"pong").await.unwrap();
        b_write.shutdown().await.unwrap();

        // The answer arrives.
        let mut answer = vec![0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), a_peer.read_exact(&mut answer))
            .await
            .expect("the answer must arrive")
            .expect("read the answer");
        assert_eq!(&answer, b"pong");

        tokio::time::timeout(Duration::from_secs(5), relay)
            .await
            .expect("the relay must end")
            .expect("the relay must not panic")
            .expect("the relay must not fail");
    }

    /// A stream that takes every byte and hands none of them on: the
    /// other side is gone.
    struct FailingWriteStream;

    impl AsyncRead for FailingWriteStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl AsyncWrite for FailingWriteStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Err(Error::new(
                ErrorKind::BrokenPipe,
                "the other side is gone",
            )))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }
}
