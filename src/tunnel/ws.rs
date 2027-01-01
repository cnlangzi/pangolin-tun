//! The WebSocket/TCP transport — the tunnel's fallback.
//!
//! It is the transport that existed before QUIC: a WebSocket upgrade
//! carries the tun's proof of possession and the protocol version, and
//! a yamux session multiplexes the tunnel's byte streams over it.
//!
//! The transport is **unencrypted** unless the operator put TLS in
//! front of the gateway, so the client only falls back to it when the
//! QUIC attempt failed because the gateway was *unreachable* — never
//! when it failed because the gateway was *untrusted* or *refused*.

use std::collections::VecDeque;
use std::io::{Error, ErrorKind};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use fastwebsockets::{Frame, OpCode, Payload, WebSocket};
use log::{debug, warn};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use tokio_yamux as yamux;
use yamux::{Config as YamuxConfig, Session, StreamHandle};

use crate::error::{Error as TunnelError, Result};
use crate::tunnel::{TunnelRole, TunnelStream, TunnelTransport};

/// A stream of the WebSocket transport.
///
/// It wraps the upstream handle and the tunnel's liveness flag, so
/// that the end of the tunnel's **session** is reported as an error
/// instead of as a clean end-of-file.
///
/// The wrapper dereferences to the upstream handle, so `id()`,
/// `state()`, `recv_window()`, `send_window()` and `peek()` keep
/// working for a caller that holds the concrete type. `peek()` is the
/// upstream method, though: it reports the end of the byte stream the
/// way it always did, and only a read reports the session's death.
///
/// Once the session is dead, every read reports it — including a read
/// on a stream whose peer had already closed it cleanly. The upstream
/// handle cannot tell the two apart: a peer's FIN and a dropped
/// session end the stream the same way.
#[derive(Debug)]
pub struct YamuxStream {
    handle: StreamHandle,
    session_ended: Arc<AtomicBool>,
}

impl YamuxStream {
    /// Wrap a handle of a session and the flag that marks the
    /// session's end.
    fn new(handle: StreamHandle, session_ended: Arc<AtomicBool>) -> Self {
        Self {
            handle,
            session_ended,
        }
    }
}

impl std::ops::Deref for YamuxStream {
    type Target = StreamHandle;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

impl std::ops::DerefMut for YamuxStream {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.handle
    }
}

impl AsyncRead for YamuxStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        // A read into a buffer with no room fills nothing by itself:
        // it says nothing about the end of the byte stream.
        let had_room = buf.remaining() > 0;
        match Pin::new(&mut this.handle).poll_read(cx, buf) {
            // A read that filled no bytes is the end of the byte
            // stream. On a dead session it is the session's death and
            // not the peer's goodbye.
            Poll::Ready(Ok(())) if had_room && buf.filled().len() == before => {
                if this.session_ended.load(Ordering::Acquire) {
                    Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "the tunnel session ended",
                    )))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            other => other,
        }
    }
}

impl AsyncWrite for YamuxStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().handle).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().handle).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().handle).poll_shutdown(cx)
    }
}

/// Owns the yamux session and marks the tunnel dead when it goes.
///
/// The `Drop` body runs before the fields are dropped, so the flag is
/// set before the session's per-stream frame senders are dropped — and
/// therefore before any stream can read the end-of-file that the dead
/// session causes.
struct SessionGuard<T> {
    session: Session<T>,
    session_ended: Arc<AtomicBool>,
}

impl<T> Drop for SessionGuard<T> {
    fn drop(&mut self) {
        self.session_ended.store(true, Ordering::Release);
    }
}

// Re-exports for the manual WS handshake helpers below.
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use sha1::{Digest, Sha1};

/// The largest window a yamux stream may grow to, in bytes.
///
/// The yamux protocol opens every stream with a fixed 256 KiB window
/// and grows it with window-update frames. The window is the
/// bandwidth-delay product of the stream: at the 100 ms round trip a
/// tun sees across the internet, 4 MiB carries about 40 MB/s — enough
/// for a large transfer or a busy event stream. The fixed 256 KiB
/// window carries about 2.5 MB/s, and it is what a stream is stuck
/// with as long as the window never grows.
pub const YAMUX_MAX_STREAM_WINDOW_SIZE: u32 = 4 * 1024 * 1024;

/// yamux session config tuned for the HTTP-reverse-proxy
/// traffic shape Pangolin sees. Defaults are mostly fine —
/// `max_stream_count` is set explicitly so the limit is part
/// of the code we own (not a yamux-default that could change
/// between versions). It bounds the streams a session carries;
/// the streams that arrive before anybody accepts them wait in
/// the driver's own queue (see [`MAX_QUEUED_STREAMS`]).
/// `max_stream_window_size` is set for the same reason: the window
/// a stream may grow to is part of the code we own, and the
/// protocol's fixed 256 KiB window is too small for the traffic a
/// tunnel carries.
fn yamux_config() -> YamuxConfig {
    YamuxConfig {
        max_stream_count: 4096,
        max_stream_window_size: YAMUX_MAX_STREAM_WINDOW_SIZE,
        ..YamuxConfig::default()
    }
}

/// A live tunnel: yamux session over a WebSocket, glued by a
/// `WsBridge` task.
///
/// The session is owned by a single task (spawned by
/// [`tunnel_over_websocket`]) and is driven from there.
/// `open_stream` and `accept_stream` send commands to the
/// driver task via mpsc channels; the driver task holds
/// the `&mut Session` it needs to make those calls and
/// pumps the session's `Stream` impl to dispatch incoming
/// stream-open events back to callers waiting on
/// `accept_stream`. This avoids the `Mutex<Session>`
/// approach (where a long-poll on `next()` would block any
/// other caller from making progress) and keeps the
/// session's invariants in one place.
pub struct YamuxTunnel {
    /// Channel for sending `open_stream` requests to the
    /// driver task. Each request is a oneshot that the
    /// driver replies to with the resulting
    /// `Result<YamuxStream, Error>`.
    open_tx: mpsc::UnboundedSender<OpenRequest>,
    /// Channel for sending `accept_stream` requests. The
    /// driver task maintains a queue of pending accepts
    /// and routes incoming stream-open events to the
    /// next waiting caller.
    accept_tx: mpsc::UnboundedSender<oneshot::Sender<Result<YamuxStream>>>,
    /// Which role this endpoint plays.
    pub role: TunnelRole,
    /// Abort handle for the bridge/driver task. Held for
    /// the lifetime of the tunnel; aborting it forces
    /// both down.
    pub bridge_abort: tokio::task::AbortHandle,
    /// Notification fired by the driver when the session
    /// ends (the WebSocket EOF'd, or the session saw a
    /// go-away). Callers that need to wait for the
    /// tunnel to close `.await` this notify.
    pub session_end: Arc<tokio::sync::Notify>,
}

struct OpenRequest {
    reply: oneshot::Sender<std::result::Result<YamuxStream, yamux::Error>>,
}

impl std::fmt::Debug for YamuxTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("YamuxTunnel")
            .field("role", &self.role)
            .finish()
    }
}

impl Clone for YamuxTunnel {
    fn clone(&self) -> Self {
        Self {
            open_tx: self.open_tx.clone(),
            accept_tx: self.accept_tx.clone(),
            role: self.role,
            bridge_abort: self.bridge_abort.clone(),
            session_end: self.session_end.clone(),
        }
    }
}

impl YamuxTunnel {
    /// Open a new outbound yamux stream. Each HTTP request or
    /// WS connection gets its own stream.
    pub async fn open_stream(&self) -> Result<YamuxStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.open_tx
            .send(OpenRequest { reply: reply_tx })
            .map_err(|_| TunnelError::Io(Error::new(ErrorKind::BrokenPipe, "tunnel closed")))?;
        match reply_rx.await {
            Ok(Ok(s)) => Ok(s),
            Ok(Err(e)) => Err(TunnelError::Io(Error::other(format!("open_stream: {e}")))),
            Err(_) => Err(TunnelError::Io(Error::new(
                ErrorKind::BrokenPipe,
                "open_stream: no reply",
            ))),
        }
    }

    /// Accept the next inbound yamux stream. Returns
    /// `None` when the session has ended.
    pub async fn accept_stream(&self) -> Option<Result<YamuxStream>> {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self.accept_tx.send(reply_tx).is_err() {
            return None;
        }
        match reply_rx.await {
            Ok(Ok(s)) => Some(Ok(s)),
            Ok(Err(e)) => Some(Err(TunnelError::Io(Error::other(format!(
                "accept_stream: {e}"
            ))))),
            Err(_) => None,
        }
    }
}

#[async_trait::async_trait]
impl TunnelTransport for YamuxTunnel {
    async fn open_stream(&self) -> Result<TunnelStream> {
        // `YamuxTunnel::open_stream` is the inherent method; call it
        // explicitly so the trait method does not shadow it.
        let stream = YamuxTunnel::open_stream(self).await?;
        Ok(Box::new(stream))
    }

    async fn accept_stream(&self) -> Option<Result<TunnelStream>> {
        match YamuxTunnel::accept_stream(self).await {
            Some(Ok(stream)) => Some(Ok(Box::new(stream))),
            Some(Err(e)) => Some(Err(e)),
            None => None,
        }
    }

    fn kind(&self) -> crate::tunnel::TransportKind {
        crate::tunnel::TransportKind::Tcp
    }
}

/// Build a `YamuxTunnel` over a WebSocket transport.
///
/// The transport is the stream the WebSocket upgrade ran on: the
/// crate builds the WebSocket itself, so the caller does not have to
/// know the frame protocol's settings — and no `fastwebsockets` type
/// reaches the caller's code.
///
/// The transport is moved into a `WsBridge` task that ferries bytes
/// between the WS frame protocol and a `tokio::io::DuplexStream`.
/// Yamux operates on the duplex stream, which is an in-memory byte
/// pipe that quacks like `AsyncRead + AsyncWrite + Unpin`.
pub fn tunnel_over_websocket<S>(stream: S, role: TunnelRole) -> YamuxTunnel
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (yamux_side, ws_side) = tokio::io::duplex(64 * 1024);
    let session = match role {
        TunnelRole::Server => Session::new_server(yamux_side, yamux_config()),
        TunnelRole::Client => Session::new_client(yamux_side, yamux_config()),
    };
    // The flag marks the session's end. The guard sets it when the
    // session goes, and every stream the tunnel hands out carries it.
    let session_ended = Arc::new(AtomicBool::new(false));
    let guard = SessionGuard {
        session,
        session_ended,
    };
    let (open_tx, open_rx) = mpsc::unbounded_channel::<OpenRequest>();
    let (accept_tx, accept_rx) = mpsc::unbounded_channel::<oneshot::Sender<Result<YamuxStream>>>();
    let session_end = Arc::new(tokio::sync::Notify::new());
    let session_end_for_task = session_end.clone();

    // Bridge + driver in one task: the bridge ferries bytes
    // between the WebSocket and the duplex, while the
    // driver owns the `Session` exclusively and pumps its
    // `Stream` impl to dispatch accept events to callers
    // waiting on `accept_stream`. Because the session is
    // owned by a single task, there is no Mutex<Session>
    // — and no risk of a long-poll on `next()` blocking
    // other callers.
    let bridge = tokio::spawn(async move {
        // Bridge the WebSocket and the duplex.
        let (duplex_read, duplex_write) = tokio::io::split(ws_side);
        let bridge_fut = ws_bridge(stream, role, duplex_read, duplex_write);
        // Drive the session.
        let driver_fut = session_driver(guard, open_rx, accept_rx);
        // Whichever finishes first cancels the other.
        tokio::select! {
            _ = bridge_fut => {}
            _ = driver_fut => {}
        }
        session_end_for_task.notify_waiters();
    });
    let bridge_abort = bridge.abort_handle();
    YamuxTunnel {
        open_tx,
        accept_tx,
        role,
        bridge_abort,
        session_end,
    }
}

/// How many inbound streams the driver keeps while no accept is
/// waiting for them.
///
/// The queue is the driver's own accept backlog: a stream that
/// arrives before anybody asks for it waits here instead of being
/// dropped. The bound is the one tokio-yamux keeps for itself.
const MAX_QUEUED_STREAMS: usize = 256;

/// Single-task driver for a `yamux::Session` over a
/// `tokio::io::DuplexStream`. Owns the session; pumps its
/// `Stream` impl to route incoming stream-open events to
/// callers waiting on `accept_stream`; processes
/// `open_stream` requests received on `open_rx`.
async fn session_driver(
    mut guard: SessionGuard<tokio::io::DuplexStream>,
    mut open_rx: mpsc::UnboundedReceiver<OpenRequest>,
    mut accept_rx: mpsc::UnboundedReceiver<oneshot::Sender<Result<YamuxStream>>>,
) {
    use futures_util::StreamExt;
    let session_ended = guard.session_ended.clone();
    let mut pending_accepts: VecDeque<oneshot::Sender<Result<YamuxStream>>> = VecDeque::new();
    // The streams that arrived while nobody was waiting for one.
    let mut queued: VecDeque<YamuxStream> = VecDeque::new();
    // Whether the session failed, as opposed to ending.
    let mut failed = false;
    loop {
        tokio::select! {
            biased;
            // Open-stream requests from callers.
            req = open_rx.recv() => {
                let Some(req) = req else { break; };
                let result = guard.session.open_stream()
                    .map(|handle| YamuxStream::new(handle, session_ended.clone()));
                let _ = req.reply.send(result);
            }
            // Accept-stream requests from callers.
            req = accept_rx.recv() => {
                let Some(req) = req else { break; };
                // A stream that arrived before the accept waits in
                // the queue: it is handed over now.
                match queued.pop_front() {
                    Some(stream) => {
                        let _ = req.send(Ok(stream));
                    }
                    None => pending_accepts.push_back(req),
                }
            }
            // Incoming yamux events: an opened stream
            // (server side) is dispatched to the next
            // pending accept.
            ev = guard.session.next() => {
                match ev {
                    Some(Ok(stream)) => {
                        let stream = YamuxStream::new(stream, session_ended.clone());
                        match pending_accepts.pop_front() {
                            Some(reply) => {
                                let _ = reply.send(Ok(stream));
                            }
                            None => {
                                // Nobody is waiting for it yet: the
                                // stream waits in the queue instead of
                                // being dropped.
                                if queued.len() < MAX_QUEUED_STREAMS {
                                    queued.push_back(stream);
                                } else {
                                    // The queue is full: the stream is
                                    // dropped, and the remote opener
                                    // sees a RST.
                                    warn!(
                                        "tunnel: {} inbound streams are already waiting — the stream is dropped",
                                        queued.len()
                                    );
                                }
                            }
                        }
                    }
                    // `session.next()` yields Err only for **session-level**
                    // fatals — today this is exclusively the yamux
                    // keepalive timeout (ping outstanding longer than
                    // `TIMEOUT` ≈ 30s; triggered by `kill -9`, OOM,
                    // container restart, network partition, etc.) and
                    // any transport-level I/O error on the underlying
                    // duplex (yamux surfaces transport errors through
                    // the same path). yamux's `Stream` impl does not
                    // surface per-stream errors here — those are
                    // observed by the `StreamHandle`'s own read/write
                    // methods, not by `Session::poll_next`.
                    //
                    // This Err must therefore terminate the driver
                    // loop: forwarding it to a single pending
                    // acceptor and continuing leaves
                    // `session.is_dead()` false, so the surrounding
                    // bridge task never wakes up `session_end` and the
                    // `mark_tun_offline` call site never runs; the DB
                    // row stays `online=1` until the OS TCP timeout
                    // (minutes to hours) finally catches the half-open
                    // connection. Breaking out lets the surrounding
                    // `tokio::select!` reach the
                    // `session_end_for_task.notify_waiters()` line so
                    // the existing call site fires.
                    //
                    // Pending acceptors are drained with EOF below the
                    // loop, so they don't hang.
                    Some(Err(e)) => {
                        // Surface the error at debug so operators can
                        // distinguish a clean peer disconnect (the
                        // `None` arm above) from a real session-level
                        // fatal — keepalive timeout (the half-open
                        // case), transport I/O error, or go-away.
                        // Without this, every session end looks
                        // identical in the logs.
                        debug!("tunnel: session ended with error: {e}");
                        failed = true;
                        break;
                    }
                    None => break,
                }
            }
        }
    }
    // The session ended: the pending acceptors must not hang. A
    // session that failed answers them with the failure; a session
    // that ended closes the tunnel, and their accept sees the end of
    // the tunnel and not an error.
    if failed {
        while let Some(reply) = pending_accepts.pop_front() {
            let _ = reply.send(Err(TunnelError::Io(Error::new(
                ErrorKind::UnexpectedEof,
                "yamux session ended",
            ))));
        }
    } else {
        // Dropping the replies is what tells the acceptors that the
        // tunnel is over.
        pending_accepts.clear();
    }
}

// ---------------------------------------------------------------------------
// WsBridge: ferries bytes between a WebSocket and a DuplexStream.
// ---------------------------------------------------------------------------

/// The largest WebSocket frame the bridge accepts.
///
/// The limit is checked per frame, and the tunnel's frames are the
/// bytes it carries.
const MAX_WS_FRAME_SIZE: usize = 64 * 1024 * 1024;

/// The size of the buffer the bridge reads the tunnel's bytes into.
const BRIDGE_BUFFER_SIZE: usize = 64 * 1024;

/// The `fastwebsockets` role that goes with a tunnel role.
///
/// The tunnel's role is the only source: a WebSocket whose role
/// contradicts the tunnel's would mask the wrong way and unmask
/// frames that must not be unmasked.
fn ws_role(role: TunnelRole) -> fastwebsockets::Role {
    match role {
        TunnelRole::Server => fastwebsockets::Role::Server,
        TunnelRole::Client => fastwebsockets::Role::Client,
    }
}

/// Bridge task: pump bytes between the WebSocket and the
/// `DuplexStream` (in both directions).
///
/// Each WebSocket Binary frame is a chunk of bytes on the duplex
/// stream; the receiving side reads them transparently. The bridge
/// is symmetric: the *y* end of the duplex is owned by yamux; the
/// *s* end is owned by this task.
///
/// The two directions run as two independent futures. A write that
/// waits for a socket buffer to drain must not keep the other
/// direction from being read — a bridge that waits in one direction
/// waits in both, and the tunnel stalls with it.
async fn ws_bridge<S>(
    stream: S,
    role: TunnelRole,
    duplex_read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    duplex_write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, write_half) = tokio::io::split(stream);
    let role = ws_role(role);

    let mut reader = WebSocket::after_handshake(ReadSide { inner: read_half }, role);
    // The pong and the close echo are the write side's business: a
    // read side that answered them would write into the byte stream
    // the tunnel reads.
    reader.set_auto_pong(false);
    reader.set_auto_close(false);
    reader.set_max_message_size(MAX_WS_FRAME_SIZE);

    let writer = Arc::new(tokio::sync::Mutex::new(WebSocket::after_handshake(
        WriteSide { inner: write_half },
        role,
    )));
    let closed = Arc::new(AtomicBool::new(false));

    tokio::join!(
        pump_to_websocket(duplex_read, writer.clone(), closed.clone()),
        pump_from_websocket(reader, duplex_write, writer, closed),
    );
}

/// The tunnel's bytes towards the WebSocket.
///
/// The end of the tunnel's byte stream is a close frame: the peer
/// learns that the tunnel is over instead of waiting for a socket to
/// time out.
async fn pump_to_websocket<S>(
    mut duplex: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    writer: Arc<tokio::sync::Mutex<WebSocket<WriteSide<S>>>>,
    closed: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut buffer = vec![0u8; BRIDGE_BUFFER_SIZE];
    loop {
        let read = duplex.read(&mut buffer).await;
        let n = match read {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let frame = Frame::new(true, OpCode::Binary, None, Payload::Borrowed(&buffer[..n]));
        if writer.lock().await.write_frame(frame).await.is_err() {
            break;
        }
    }
    close_websocket(&writer, &closed, None).await;
}

/// The WebSocket's frames towards the tunnel's byte stream.
///
/// The pong and the close echo are written here: the read side of
/// the WebSocket does not write, so the frames that answer the peer
/// have to come from the write side.
async fn pump_from_websocket<S>(
    mut reader: WebSocket<ReadSide<S>>,
    mut duplex: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    writer: Arc<tokio::sync::Mutex<WebSocket<WriteSide<S>>>>,
    closed: Arc<AtomicBool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut message = MessageKind::None;
    loop {
        let frame = match reader.read_frame().await {
            Ok(frame) => frame,
            Err(_) => break,
        };
        match frame.opcode {
            OpCode::Binary => {
                message = if frame.fin {
                    MessageKind::None
                } else {
                    MessageKind::Binary
                };
                if duplex.write_all(&frame.payload).await.is_err() {
                    break;
                }
            }
            OpCode::Continuation => {
                // The fragments of a binary message carry the tunnel's
                // bytes; the fragments of a text message carry
                // something the tunnel does not speak.
                if message == MessageKind::Binary && duplex.write_all(&frame.payload).await.is_err()
                {
                    break;
                }
                if frame.fin {
                    message = MessageKind::None;
                }
            }
            OpCode::Text => {
                debug!("ws bridge: ignoring a text message");
                message = if frame.fin {
                    MessageKind::None
                } else {
                    MessageKind::Text
                };
            }
            OpCode::Close => {
                close_websocket(&writer, &closed, Some(frame.payload)).await;
                break;
            }
            OpCode::Ping => {
                let pong = Frame::pong(frame.payload);
                if writer.lock().await.write_frame(pong).await.is_err() {
                    break;
                }
            }
            OpCode::Pong => {}
        }
    }
    // The WebSocket is gone: the tunnel reads the end of the file.
    let _ = duplex.shutdown().await;
}

/// The kind of the message the peer is sending.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MessageKind {
    /// No message is in progress.
    None,
    /// A binary message: its bytes are the tunnel's bytes.
    Binary,
    /// A text message: the tunnel carries bytes, so it has none.
    Text,
}

/// Tell the peer that the tunnel is over.
///
/// `echo` is the peer's close frame: the answer carries the status
/// code the peer sent, so that it learns why the tunnel ended
/// (RFC 6455 §5.5.1). Without it the peer reads "no status" — the
/// code 1005 that means "the peer did not say".
///
/// Only the first close frame goes out: the side that sent one does
/// not answer the peer's echo of it, and a second close frame on a
/// connection that is going away turns the peer's teardown into a
/// reset.
async fn close_websocket<S>(
    writer: &Arc<tokio::sync::Mutex<WebSocket<WriteSide<S>>>>,
    closed: &AtomicBool,
    echo: Option<Payload<'_>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if closed.swap(true, Ordering::AcqRel) {
        return;
    }
    let payload = match echo {
        Some(payload) => payload,
        None => Payload::Owned(Vec::new()),
    };
    let frame = Frame::new(true, OpCode::Close, None, payload);
    let _ = writer.lock().await.write_frame(frame).await;
}

/// The read half of the transport.
///
/// `fastwebsockets` holds a stream that reads *and* writes, so the
/// read half carries a write that fails: the read side of the
/// WebSocket never writes.
struct ReadSide<S> {
    inner: tokio::io::ReadHalf<S>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ReadSide<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for ReadSide<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Poll::Ready(Err(Error::new(
            ErrorKind::Unsupported,
            "the read half of the transport cannot write",
        )))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The write half of the transport.
///
/// `fastwebsockets` holds a stream that reads *and* writes, so the
/// write half carries a read that fails: the write side of the
/// WebSocket never reads.
struct WriteSide<S> {
    inner: tokio::io::WriteHalf<S>,
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WriteSide<S> {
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
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

impl<S> AsyncRead for WriteSide<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(Error::new(
            ErrorKind::Unsupported,
            "the write half of the transport cannot read",
        )))
    }
}

// ---------------------------------------------------------------------------
// Manual WebSocket handshake helpers (server + client)
// ---------------------------------------------------------------------------

const WS_MAGIC: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Generate a random 16-byte base64-encoded
/// `Sec-WebSocket-Key` value (RFC 6455 §1.3).
pub fn generate_ws_key() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill(&mut bytes);
    BASE64.encode(bytes)
}

/// Compute the `Sec-WebSocket-Accept` value for the given
/// `Sec-WebSocket-Key` (RFC 6455 §1.3).
pub fn compute_ws_accept(key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(key.trim().as_bytes());
    sha.update(WS_MAGIC.as_bytes());
    BASE64.encode(sha.finalize())
}

/// A parsed minimal view of a WebSocket upgrade request.
///
/// The `Debug` impl redacts the proof and the nonce headers: together
/// with the timestamp they authenticate a session inside the gateway's
/// freshness window, and a `{:?}` dump would put that credential into
/// the log.
#[derive(Clone)]
pub struct WsUpgradeRequest {
    /// The request's method — `GET` for an upgrade.
    pub method: String,
    /// The request's target — the tun's path with its query.
    pub target: String,
    /// The HTTP version of the request line.
    pub version: String,
    /// The `Sec-WebSocket-Key` header, if the request carried one.
    pub sec_websocket_key: Option<String>,
    /// Every header of the request, in order. The tunnel protocol
    /// version travels in [`TUNNEL_VERSION_HEADER`] and the credential
    /// in [`TUNNEL_PROOF_HEADER`], [`TUNNEL_TS_HEADER`] and
    /// [`TUNNEL_NONCE_HEADER`]; the named fields above are the ones the
    /// handshake itself needs.
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for WsUpgradeRequest {
    /// Redacts the proof and the nonce headers.
    ///
    /// The proof and the nonce are the tun's credential for the
    /// gateway's freshness window; the derived `Debug` would put it
    /// into every log line that dumps the request.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |name: &str| {
            name.eq_ignore_ascii_case(TUNNEL_PROOF_HEADER)
                || name.eq_ignore_ascii_case(TUNNEL_NONCE_HEADER)
        };
        f.debug_struct("WsUpgradeRequest")
            .field("method", &self.method)
            .field("target", &self.target)
            .field("version", &self.version)
            .field("sec_websocket_key", &self.sec_websocket_key)
            .field(
                "headers",
                &self
                    .headers
                    .iter()
                    .map(|(k, v)| {
                        if redact(k) {
                            (k, "<redacted>".to_string())
                        } else {
                            (k, v.clone())
                        }
                    })
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// The header the WebSocket/TCP transport carries the tunnel protocol
/// version in.
///
/// The WebSocket upgrade request is the only handshake the TCP
/// fallback has, so the version rides along as an extra header. A
/// tun that omits it is a tun that predates the splice — the gateway
/// refuses the upgrade rather than speaking two protocols at once.
pub const TUNNEL_VERSION_HEADER: &str = "X-Pangolin-Tunnel-Version";

/// The header the WebSocket/TCP transport carries the tun's process id
/// in.
///
/// The upgrade request is the only handshake the fallback transport
/// has, so the diagnostics ride along in it.
pub const TUNNEL_PID_HEADER: &str = "X-Pangolin-Tunnel-Pid";

/// The header the WebSocket/TCP transport carries the tun's host name
/// in.
///
/// The header is absent when the host could not name itself: the
/// handshake does not depend on it.
pub const TUNNEL_HOSTNAME_HEADER: &str = "X-Pangolin-Tunnel-Hostname";

/// The header the WebSocket/TCP transport carries the tun's proof of
/// possession in.
///
/// The proof is `HMAC-SHA256(token, ts || nonce)` — the gateway
/// recomputes it over the `ts` and `nonce` it received and never sees
/// the token itself.
pub const TUNNEL_PROOF_HEADER: &str = "X-Pangolin-Tunnel-Proof";

/// The header the WebSocket/TCP transport carries the tun's Unix time
/// in seconds in.
///
/// The timestamp travels in cleartext: it is what makes a wrong clock
/// diagnosable on the tun, and it is part of what the proof covers.
pub const TUNNEL_TS_HEADER: &str = "X-Pangolin-Tunnel-Ts";

/// The header the WebSocket/TCP transport carries the nonce the proof
/// was computed over in.
///
/// The nonce is fresh for every connection attempt, so two attempts in
/// the same second still carry different proofs.
pub const TUNNEL_NONCE_HEADER: &str = "X-Pangolin-Tunnel-Nonce";

/// Read a single WebSocket upgrade request off an arbitrary
/// `AsyncRead` stream.
pub async fn read_ws_upgrade_request<R>(r: &mut R) -> Result<WsUpgradeRequest>
where
    R: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    loop {
        let n = r.read(&mut tmp).await?;
        if n == 0 {
            return Err(TunnelError::Io(Error::new(
                ErrorKind::UnexpectedEof,
                "eof in upgrade headers",
            )));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(idx) = find_header_end(&buf) {
            let head = std::str::from_utf8(&buf[..idx])
                .map_err(|e| TunnelError::Protocol(format!("utf-8: {e}")))?;
            return Ok(parse_ws_upgrade_request(head));
        }
        if buf.len() > 16 * 1024 {
            return Err(TunnelError::Protocol(
                "upgrade headers >16 KiB without CRLFCRLF".to_string(),
            ));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_ws_upgrade_request(head: &str) -> WsUpgradeRequest {
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("").to_string();
    let mut parts = request_line.splitn(3, ' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let mut sec_websocket_key = None;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lc = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            if k_lc == "sec-websocket-key" {
                sec_websocket_key = Some(v.clone());
            }
            headers.push((k.trim().to_string(), v));
        }
    }
    WsUpgradeRequest {
        method,
        target,
        version,
        sec_websocket_key,
        headers,
    }
}

/// Write a `101 Switching Protocols` response to the stream.
pub async fn write_ws_accept_response<W>(w: &mut W, key: &str) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let accept = compute_ws_accept(key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\
         \r\n",
        accept
    );
    w.write_all(resp.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

/// Write an HTTP/1.1 error response and shut the stream down.
pub async fn write_http_error<W>(w: &mut W, status: u16, reason: &str) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let body = format!("{status} {reason}\n");
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {}",
        body.len(),
        body
    );
    w.write_all(resp.as_bytes()).await?;
    w.flush().await?;
    Ok(())
}

/// Build a WebSocket upgrade request bytes for the client
/// side. Returns the full HTTP/1.1 request text and the
/// `Sec-WebSocket-Key` it carries. The caller writes it to the stream
/// and then awaits the 101 response.
///
/// `extra_headers` are appended after the built-in ones — the tun's
/// handshake carries the proof of possession, the protocol version and
/// the diagnostics that way. The function takes no credential of its
/// own, so it has no argument to mis-order.
///
/// Header values are sanitized: CR / LF are stripped so a value
/// that reached us from the wire can never inject a header into the
/// backend's request.
pub fn build_ws_upgrade_request(
    path: &str,
    host: &str,
    extra_headers: &[(String, String)],
) -> (Vec<u8>, String) {
    let key = generate_ws_key();
    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n"
    );
    for (name, value) in extra_headers {
        req.push_str(name);
        req.push_str(": ");
        req.push_str(&sanitize_header_value(value));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    (req.into_bytes(), key)
}

/// Strip CR / LF from a header value so it cannot terminate the
/// header line it is written into.
fn sanitize_header_value(value: &str) -> String {
    value.chars().filter(|c| *c != '\r' && *c != '\n').collect()
}

/// Read the 101 response off the stream and validate the
/// `Sec-WebSocket-Accept` value matches what we sent.
pub async fn read_ws_accept_response<R>(r: &mut R, expected_key: &str) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    // **The read is one byte at a time on purpose.** The bytes that
    // follow the 101 response are the first frames of the WebSocket
    // session, so a buffered read that stopped at the header end
    // would have to hand the rest back to the caller — and a read
    // that simply swallowed them would destroy the first frame of
    // the session. One byte at a time leaves the stream exactly
    // where the response ended.
    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 1];
    loop {
        let n = r.read(&mut tmp).await?;
        if n == 0 {
            return Err(TunnelError::Io(Error::new(
                ErrorKind::UnexpectedEof,
                "eof in 101 response",
            )));
        }
        buf.push(tmp[0]);
        if buf.ends_with(b"\r\n\r\n") {
            // The terminator is not part of the head.
            let head = std::str::from_utf8(&buf[..buf.len() - 4])
                .map_err(|e| TunnelError::Protocol(format!("utf-8: {e}")))?;
            let status_line = head.lines().next().unwrap_or("");
            if !status_line.contains(" 101 ") {
                return Err(TunnelError::Protocol(format!(
                    "expected 101 Switching Protocols, got: {status_line}"
                )));
            }
            let expected = compute_ws_accept(expected_key);
            if !head.lines().any(|l| {
                l.split_once(':')
                    .map(|(k, v)| {
                        k.trim().eq_ignore_ascii_case("sec-websocket-accept")
                            && v.trim() == expected
                    })
                    .unwrap_or(false)
            }) {
                return Err(TunnelError::Protocol(
                    "Sec-WebSocket-Accept mismatch".to_string(),
                ));
            }
            return Ok(());
        }
        if buf.len() > 16 * 1024 {
            return Err(TunnelError::Protocol(
                "101 response headers >16 KiB".to_string(),
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::tunnel::TUNNEL_PROTOCOL_VERSION;

    /// The timestamp the tests below transmit.
    const TS: &str = "1700000000";

    /// The nonce the tests below transmit.
    const NONCE: &str = "0123456789abcdef0123456789abcdef";

    /// A proof in the shape the crate produces: 64 lower-case hex
    /// characters.
    const PROOF: &str = "d35ca1ce1c8745944204542917e19c4ee63b8435c3027ce6debfb27641197eb7";

    /// Two tunnels connected to each other over a WebSocket.
    fn tunnel_pair() -> (YamuxTunnel, YamuxTunnel) {
        let (client_side, server_side) = tokio::io::duplex(64 * 1024);
        (
            tunnel_over_websocket(client_side, TunnelRole::Client),
            tunnel_over_websocket(server_side, TunnelRole::Server),
        )
    }

    /// Open a stream on the client and accept it on the server.
    async fn open_and_accept(
        client: &YamuxTunnel,
        server: &YamuxTunnel,
    ) -> (YamuxStream, YamuxStream) {
        let client_stream = client.open_stream().await.unwrap();
        let server_stream = server.accept_stream().await.unwrap().unwrap();
        (client_stream, server_stream)
    }

    /// A fragmented message is relayed whole.
    ///
    /// A peer that splits its messages into fragments sends the bytes
    /// of the message in several frames. The bridge writes the bytes
    /// of every one of them: a fragment that is dropped truncates the
    /// tunnel's byte stream, and the peer waits for bytes that never
    /// come.
    #[tokio::test]
    async fn a_fragmented_message_is_relayed_whole() {
        let (ws_side, peer_side) = tokio::io::duplex(64 * 1024);
        let (tunnel_side, mut tunnel_peer) = tokio::io::duplex(64 * 1024);
        let (tunnel_read, tunnel_write) = tokio::io::split(tunnel_side);
        let bridge = tokio::spawn(ws_bridge(
            ws_side,
            TunnelRole::Server,
            tunnel_read,
            tunnel_write,
        ));

        let mut peer =
            fastwebsockets::WebSocket::after_handshake(peer_side, fastwebsockets::Role::Client);
        peer.write_frame(Frame::new(
            false,
            OpCode::Binary,
            None,
            Payload::Owned(b"hello".to_vec()),
        ))
        .await
        .unwrap();
        peer.write_frame(Frame::new(
            true,
            OpCode::Continuation,
            None,
            Payload::Owned(b" world".to_vec()),
        ))
        .await
        .unwrap();

        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        tokio::time::timeout(Duration::from_secs(5), async {
            while got.len() < b"hello world".len() {
                let n = tunnel_peer.read(&mut buf).await.unwrap();
                assert!(n > 0, "the message must arrive whole");
                got.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("the whole message must arrive");
        assert_eq!(got, b"hello world");

        bridge.abort();
    }

    /// The close echo carries the status code the peer sent.
    ///
    /// The peer learns why the tunnel ended from the echo: a close
    /// frame without a status says "the peer did not say" — the code
    /// 1005.
    #[tokio::test]
    async fn the_close_echo_carries_the_status_code() {
        let (ws_side, peer_side) = tokio::io::duplex(64 * 1024);
        let (tunnel_side, _tunnel_peer) = tokio::io::duplex(64 * 1024);
        let (tunnel_read, tunnel_write) = tokio::io::split(tunnel_side);
        let bridge = tokio::spawn(ws_bridge(
            ws_side,
            TunnelRole::Server,
            tunnel_read,
            tunnel_write,
        ));

        let mut peer =
            fastwebsockets::WebSocket::after_handshake(peer_side, fastwebsockets::Role::Client);
        // 1000, normal closure.
        peer.write_frame(Frame::new(
            true,
            OpCode::Close,
            None,
            Payload::Owned(vec![0x03, 0xe8]),
        ))
        .await
        .unwrap();

        let echo = peer.read_frame().await.unwrap();
        assert_eq!(echo.opcode, OpCode::Close);
        assert_eq!(&echo.payload[..], &[0x03, 0xe8]);

        bridge.abort();
    }

    /// A burst of streams is not dropped.
    ///
    /// The streams are opened before the first accept: a stream that
    /// arrives while nobody waits for it has to wait in the driver's
    /// queue. A driver that drops it resets the stream, and the peer
    /// sees a broken stream instead of a request.
    #[tokio::test]
    async fn a_burst_of_streams_is_not_dropped() {
        const COUNT: usize = 200;

        let (client, server) = tunnel_pair();

        let mut opened = Vec::new();
        for _ in 0..COUNT {
            opened.push(client.open_stream().await.unwrap());
        }

        let mut accepted = Vec::new();
        for _ in 0..COUNT {
            let stream = tokio::time::timeout(Duration::from_secs(5), server.accept_stream())
                .await
                .expect("the accept must not hang")
                .expect("the session must not end")
                .expect("the stream must not fail");
            accepted.push(stream);
        }

        // Every stream still carries bytes.
        for (index, (client_stream, server_stream)) in
            opened.iter_mut().zip(accepted.iter_mut()).enumerate()
        {
            let payload = format!("stream-{index}");
            client_stream.write_all(payload.as_bytes()).await.unwrap();
            client_stream.flush().await.unwrap();
            let mut answer = vec![0u8; payload.len()];
            server_stream.read_exact(&mut answer).await.unwrap();
            assert_eq!(answer, payload.as_bytes());
        }
    }

    /// The `Sec-WebSocket-Accept` value is the RFC 6455 §1.3
    /// derivation — a gateway and a tun that compute it differently
    /// would never complete the handshake.
    #[test]
    fn the_accept_value_follows_rfc_6455() {
        assert_eq!(
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    /// The window a yamux stream may grow to is beyond the window the
    /// protocol opens a stream with.
    ///
    /// The protocol opens every stream with a fixed 256 KiB window
    /// and grows it with window-update frames. A session that never
    /// grows it holds a stream at about 2.5 MB/s over a 100 ms round
    /// trip, however fast the link is.
    #[test]
    fn yamux_stream_window_grows_beyond_initial() {
        let config = yamux_config();
        assert!(
            config.max_stream_window_size > tokio_yamux::config::INITIAL_STREAM_WINDOW,
            "the window must grow beyond the protocol's initial window: {}",
            config.max_stream_window_size
        );
        assert_eq!(
            config.max_stream_window_size, YAMUX_MAX_STREAM_WINDOW_SIZE,
            "the window must be the one the crate documents"
        );
    }

    /// The accept value ignores the padding around the key.
    #[test]
    fn the_accept_value_ignores_the_padding_around_the_key() {
        assert_eq!(
            compute_ws_accept("  dGhlIHNhbXBsZSBub25jZQ==  "),
            compute_ws_accept("dGhlIHNhbXBsZSBub25jZQ==")
        );
    }

    /// The key is random, so two upgrades never carry the same one.
    #[test]
    fn the_key_is_random() {
        assert_ne!(generate_ws_key(), generate_ws_key());
    }

    /// The upgrade request is parsed into its parts, and the protocol
    /// version header is one of them.
    #[tokio::test]
    async fn the_upgrade_request_is_parsed() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let head = format!(
            "GET /tunnel?name=office HTTP/1.1\r\n\
             Host: gateway.example:8080\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             {TUNNEL_VERSION_HEADER}: {TUNNEL_PROTOCOL_VERSION}\r\n\
             {TUNNEL_PROOF_HEADER}: {PROOF}\r\n\
             {TUNNEL_TS_HEADER}: {TS}\r\n\
             {TUNNEL_NONCE_HEADER}: {NONCE}\r\n\
             \r\n"
        );
        server.write_all(head.as_bytes()).await.unwrap();
        let request = read_ws_upgrade_request(&mut client).await.unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.target, "/tunnel?name=office");
        assert_eq!(
            request.sec_websocket_key.as_deref(),
            Some("dGhlIHNhbXBsZSBub25jZQ==")
        );
        // Every header of the request stays in `headers`, so a reader
        // finds the credential by its constant name.
        let header = |name: &str| {
            request
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        };
        let version = header(TUNNEL_VERSION_HEADER);
        let expected = TUNNEL_PROTOCOL_VERSION.to_string();
        assert_eq!(version, Some(expected.as_str()));
        assert_eq!(header(TUNNEL_PROOF_HEADER), Some(PROOF));
        assert_eq!(header(TUNNEL_TS_HEADER), Some(TS));
        assert_eq!(header(TUNNEL_NONCE_HEADER), Some(NONCE));
        assert!(
            !request
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
            "the request must not carry an Authorization header: {:?}",
            request.headers
        );
    }

    /// The `Debug` impl redacts the proof and the nonce headers — a log
    /// line that dumps the request must not leak the credential — and
    /// keeps the timestamp, which travels in cleartext.
    #[test]
    fn the_debug_impl_redacts_the_proof_and_the_nonce_headers() {
        let request = WsUpgradeRequest {
            method: "GET".into(),
            target: "/tunnel".into(),
            version: "HTTP/1.1".into(),
            sec_websocket_key: None,
            headers: vec![
                (TUNNEL_PROOF_HEADER.into(), PROOF.into()),
                (TUNNEL_TS_HEADER.into(), TS.into()),
                (TUNNEL_NONCE_HEADER.into(), NONCE.into()),
                (TUNNEL_PID_HEADER.into(), "4242".into()),
            ],
        };
        let dumped = format!("{request:?}");
        assert!(!dumped.contains(PROOF), "{dumped}");
        assert!(!dumped.contains(NONCE), "{dumped}");
        assert!(dumped.contains("<redacted>"), "{dumped}");
        assert!(dumped.contains(TS), "{dumped}");
        assert!(dumped.contains("4242"), "{dumped}");
    }

    /// The bytes that follow the 101 response are the first frames
    /// of the session: the reader must not swallow them.
    #[tokio::test]
    async fn the_accept_response_leaves_the_rest_of_the_stream() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let key = generate_ws_key();
        let mut response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Sec-WebSocket-Accept: {}\r\n\
             \r\n",
            compute_ws_accept(&key)
        )
        .into_bytes();
        response.extend_from_slice(b"the first frame");
        server.write_all(&response).await.unwrap();

        read_ws_accept_response(&mut client, &key).await.unwrap();

        let mut rest = [0u8; 15];
        client.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"the first frame");
    }

    /// The upgrade request carries the protocol version as an extra
    /// header — the only handshake the fallback transport has.
    #[test]
    fn the_upgrade_request_carries_the_protocol_version() {
        let extra = vec![(
            TUNNEL_VERSION_HEADER.to_string(),
            TUNNEL_PROTOCOL_VERSION.to_string(),
        )];
        let (bytes, key) = build_ws_upgrade_request("/tunnel?name=office", "gw:8080", &extra);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            text.contains(&format!(
                "{TUNNEL_VERSION_HEADER}: {TUNNEL_PROTOCOL_VERSION}\r\n"
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!("Sec-WebSocket-Key: {key}\r\n")),
            "{text}"
        );
    }

    /// The upgrade request carries no bearer token: the credential is
    /// the proof, and a line named `Authorization` would be a bearer
    /// path that survived.
    #[test]
    fn the_upgrade_request_carries_no_authorization_header() {
        let extra = vec![
            (TUNNEL_PROOF_HEADER.to_string(), PROOF.to_string()),
            (TUNNEL_TS_HEADER.to_string(), TS.to_string()),
            (TUNNEL_NONCE_HEADER.to_string(), NONCE.to_string()),
        ];
        let (bytes, _) = build_ws_upgrade_request("/tunnel?name=office", "gw:8080", &extra);
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            !text.lines().any(|line| line
                .split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("authorization"))),
            "the request must not carry an Authorization header: {text}"
        );
        assert!(
            text.contains(&format!("{TUNNEL_PROOF_HEADER}: {PROOF}\r\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("{TUNNEL_TS_HEADER}: {TS}\r\n")),
            "{text}"
        );
        assert!(
            text.contains(&format!("{TUNNEL_NONCE_HEADER}: {NONCE}\r\n")),
            "{text}"
        );
    }

    /// A header value that reached the crate from the wire cannot
    /// inject a header into the request: the CR and the LF are
    /// stripped, so the value cannot terminate its own line and start
    /// a new header.
    #[test]
    fn the_upgrade_request_sanitizes_the_header_values() {
        let extra = vec![("X-Test".to_string(), "a\r\nX-Injected: yes".to_string())];
        let (bytes, _) = build_ws_upgrade_request("/tunnel", "gw:8080", &extra);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("X-Test: aX-Injected: yes\r\n"), "{text}");
        assert!(
            !text.lines().any(|line| line.starts_with("X-Injected")),
            "the value must not become a header of its own: {text}"
        );
    }

    /// A session that dies while a stream is open reports its death on
    /// that stream: the read is an error, not a clean end-of-file.
    ///
    /// A clean end-of-file says "the peer finished sending"; a dead
    /// session says "the bytes that were still to come will never
    /// come". A consumer that cannot tell the two apart relays a
    /// truncated response as if it were a whole one.
    #[tokio::test]
    async fn a_dead_session_reports_its_death_on_the_open_stream() {
        let (client, server) = tunnel_pair();
        let (_client_stream, mut server_stream) = open_and_accept(&client, &server).await;

        // The session dies: the bridge task is dropped, and with it
        // the yamux session.
        server.bridge_abort.abort();

        let mut buf = [0u8; 16];
        let err = tokio::time::timeout(Duration::from_secs(5), server_stream.read(&mut buf))
            .await
            .expect("the read must not hang")
            .expect_err("a dead session must not read as an end-of-file");
        assert_eq!(err.kind(), ErrorKind::NotConnected);
        assert_eq!(err.to_string(), "the tunnel session ended");
    }

    /// A read into a buffer with no room fills nothing by itself: it
    /// says nothing about the end of the byte stream, and it must not
    /// report the session's death either.
    #[tokio::test]
    async fn an_empty_read_is_not_the_death() {
        let (client, server) = tunnel_pair();
        let (_client_stream, mut server_stream) = open_and_accept(&client, &server).await;
        server.bridge_abort.abort();
        let mut empty: [u8; 0] = [];
        let n = tokio::time::timeout(Duration::from_secs(5), server_stream.read(&mut empty))
            .await
            .expect("the read must not hang")
            .expect("an empty read must not be the death");
        assert_eq!(n, 0);
    }

    /// A peer that closes its half of the stream sends a FIN: the read
    /// is still a clean end-of-file, and the new check does not fire.
    #[tokio::test]
    async fn a_cleanly_closed_stream_still_reads_an_end_of_file() {
        let (client, server) = tunnel_pair();
        let (mut client_stream, mut server_stream) = open_and_accept(&client, &server).await;

        // The gateway closes its half of the stream.
        server_stream.shutdown().await.unwrap();

        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), client_stream.read(&mut buf))
            .await
            .expect("the read must not hang")
            .expect("a clean close must not be an error");
        assert_eq!(n, 0, "the peer that finished sending reads as zero bytes");
    }

    /// Data that arrived before the session died is delivered first;
    /// the read after it reports the death.
    #[tokio::test]
    async fn the_data_that_arrived_before_the_death_is_delivered_first() {
        let (client, server) = tunnel_pair();
        let (mut client_stream, mut server_stream) = open_and_accept(&client, &server).await;

        client_stream.write_all(b"hello").await.unwrap();
        client_stream.flush().await.unwrap();

        // Wait until the bytes are in the stream's buffer, so the
        // death cannot overtake them.
        let mut peeked = [0u8; 5];
        let buffered =
            tokio::time::timeout(Duration::from_secs(5), server_stream.peek(&mut peeked))
                .await
                .expect("the data must arrive")
                .expect("the peek must not fail");
        assert_eq!(buffered, 5);

        server.bridge_abort.abort();

        let mut buf = [0u8; 5];
        let n = tokio::time::timeout(Duration::from_secs(5), server_stream.read(&mut buf))
            .await
            .expect("the read must not hang")
            .expect("the data must be delivered");
        assert_eq!(n, 5);
        assert_eq!(&buf, b"hello");

        let err = tokio::time::timeout(Duration::from_secs(5), server_stream.read(&mut buf))
            .await
            .expect("the read must not hang")
            .expect_err("the dead session must not read as an end-of-file");
        assert_eq!(err.kind(), ErrorKind::NotConnected);
    }
}
