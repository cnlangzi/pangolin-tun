# The tunnel protocol

The wire contract between a Pangolin gateway and a tunnel client. It is
deliberately small: a tunnel stream carries one instruction, one answer and
then nothing but bytes.

Everything here is ASCII. Every line ends with `\r\n`.

## The shape of a tunnel

```text
                 raw HTTP/1.1 bytes (or WS frame bytes)
                           │
                           ▼
                 yamux::Stream (one per request/conn)
                           │
                           ▼
                 yamux::Session
                           │
                           ▼
              the transport (QUIC stream, or a WS)
```

A **session** is one connection between the two ends. It carries many
**streams**; each stream is one request.

The gateway opens a stream per request; the client accepts the streams the
gateway opened. The two ends are symmetric — yamux and QUIC are symmetric
transports — so both directions exist on both.

## The CONNECT instruction

The gateway writes this at the start of every tunnel stream:

```text
CONNECT <host>:<port>\r\n
```

- The host is a **name**, not an address. The client resolves it in the
  operator's own network, so a backend that is only reachable from the
  client's side works.
- An IPv6 literal arrives bracketed (`[::1]:8080`). The brackets are URL
  syntax, not part of the host — strip them before resolving.
- The port is a decimal number in `1..=65535`.
- A host that contains CR, LF or NUL cannot be encoded safely. The gateway
  emits a deliberately malformed instruction (`CONNECT <invalid-host>\r\n`)
  rather than smuggling a second line into the client's stream, and the
  client refuses it.

The instruction is a single line, so the client reads it before it has
connected to anything.

## The CONNECT reply

The client answers the instruction with exactly one line:

```text
OK\r\n
```

or, when the target could not be reached,

```text
ERR <reason>\r\n
```

`<reason>` is a single line of free text. The gateway turns an `ERR` into a
502 for the client that made the original request.

## The byte stream

After the `OK`, the stream carries nothing but bytes, in both directions,
until both sides are done.

The relay half-closes explicitly: when one direction reaches end-of-file,
only the *write* half of the other side is shut down, and the other
direction keeps running. A response that arrives after the request is
complete therefore still reaches the client.

## The AUTH line

The client authenticates once per session, before the gateway opens any
request stream on it. Over QUIC it writes the line on a **control stream** —
a stream it opens itself, immediately after the handshake:

```text
AUTH <proof> <name> <protocol-version> ts=<ts> nonce=<nonce>[ pid=<pid>][ hostname=<hostname>]\r\n
```

- `<proof>` is the proof of possession — see below. The token itself never
  crosses the wire.
- `<name>` is the client's registered name.
- `<protocol-version>` is a decimal number, currently `4`.
- `ts=<ts>` is the client's Unix time in seconds, as decimal ASCII, at the
  moment the attempt was made.
- `nonce=<nonce>` is 32 lower-case hexadecimal characters — 16 bytes from a
  CSPRNG — fresh for every connection attempt.
- `pid=<pid>` is the client's process id.
- `hostname=<hostname>` is the host the client runs on.

`ts` and `nonce` are **required**, and the reader validates the shape of the
three credential fields: the proof is 64 lower-case hex characters, the nonce
is 32 lower-case hex characters, and `ts` is non-empty ASCII digits. A line
that carries anything else is refused. The fields are kept as the raw
transmitted bytes, so a verifier never re-serialises them.

### The proof of possession

```text
proof = hex_lower( HMAC-SHA256( key = token_bytes, msg = ts_bytes || nonce_bytes ) )
```

- The **key** is the configured token's UTF-8 bytes.
- The **message** is the ASCII of `ts` immediately followed by the ASCII of
  `nonce` — no separator, no trimming and no re-serialisation of either field.
- The tag is rendered as 64 lower-case hexadecimal characters.

Both fields are canonical — `ts` is ASCII digits and `nonce` is exactly 32
lower-case hex characters at the end — so the concatenation parses back
unambiguously without a delimiter, and the two ends cannot disagree about the
layout.

The verifier recomputes the MAC over the bytes it **received** and only
*parses* `ts` afterwards, for its freshness window; it never re-serialises a
parsed value into the MAC. An empty token is never a key: a verifier refuses
it, and a client refuses to connect without one.

How wide that freshness window is, and how long a verifier remembers a nonce
it has already seen, are the **verifier's policy**: the protocol fixes
neither, and this crate carries no constant for them. A verifier that accepts
a proof outside its window, or one it has already accepted, accepts a
replayed handshake.

Worked vector:

```text
token = "secret-token"
ts    = "1700000000"
nonce = "0123456789abcdef0123456789abcdef"
proof = d35ca1ce1c8745944204542917e19c4ee63b8435c3027ce6debfb27641197eb7
```

The proof convinces the gateway that the peer holds the token. It does not
protect the session: on an unencrypted leg a captured `(proof, ts, nonce)` is
replayable inside the gateway's freshness window.

The two diagnostics are **optional** and their order does not matter. A key
the reader does not know is ignored, and a key that appears twice keeps its
**first** value. A `pid` that is not a number is read as absent, and a
hostname is cleaned before it is used: only `[A-Za-z0-9._-]` survives, cut
at 64 characters. A diagnostic never refuses a handshake.

A hostname is left out entirely when the host cannot name itself — the line
carries the pid alone.

The gateway answers on the same stream:

```text
OK <protocol-version>\r\n
```

or

```text
ERR <reason>\r\n
```

The gateway's answer carries **its** protocol version, so the client can
refuse a gateway that speaks a different one even when the client's own line
was accepted.

Over the WebSocket/TCP transport there is no control stream: the proof, the
`ts`, the `nonce`, the protocol version and the diagnostics ride in the
upgrade request. See
[transports.md](transports.md).

## The protocol version

`TUNNEL_PROTOCOL_VERSION` is `4`. It travels in its own handshake on each
transport:

- as the `X-Pangolin-Tunnel-Version` header of the WebSocket upgrade request,
- in the `AUTH` control line over QUIC.

Version 4 is the proof of possession. There is no version-3 path: the bearer
token is gone, and the two ends are upgraded together.

An end that sees a different number refuses the connection with a message
naming **both** versions, so the operator can tell which side is behind:

```text
tunnel protocol version mismatch: this side speaks v4, the peer speaks v1 - upgrade the tun and the gateway together
```

## Bounds

- A control or instruction line is at most 4096 bytes, terminator included.
  A longer line is a protocol error.
- The `OK` / `ERR` reply is read **one byte at a time**. The gateway reads
  the client's reply off the *same* stream that later carries the response,
  so a buffered read would swallow the first response bytes.

## Errors

The wire protocol has no error frame. A failure is either an `ERR` line on
the stream, or the stream (and with it the session) ending.
