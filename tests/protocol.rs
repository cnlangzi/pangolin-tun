//! The wire protocol, exercised through the crate's public API.
//!
//! These tests use nothing but the exported items — they are what an
//! implementer in another language builds against.

use pangolin_tun::{
    AuthLine, TUNNEL_PROTOCOL_VERSION, decode_auth, decode_auth_reply, decode_connect,
    decode_connect_reply, encode_auth, encode_auth_reply, encode_connect, encode_connect_reply,
    proof_for, protocol_version_mismatch, sanitize_hostname, verify_proof,
};

/// The CONNECT instruction is one line, so the client can read it
/// before it has connected to anything.
#[test]
fn the_connect_instruction_roundtrips() {
    let bytes = encode_connect("backend.internal", 8080);
    assert_eq!(bytes, b"CONNECT backend.internal:8080\r\n");
    let (host, port) = decode_connect(&bytes).unwrap();
    assert_eq!(host, "backend.internal");
    assert_eq!(port, 8080);
}

/// The client's answer is `OK` or `ERR <reason>`; the reason survives
/// the round-trip.
#[test]
fn the_connect_reply_roundtrips() {
    assert_eq!(
        decode_connect_reply(&encode_connect_reply(Ok(()))).unwrap(),
        Ok(())
    );
    assert_eq!(
        decode_connect_reply(&encode_connect_reply(Err("no route to host"))).unwrap(),
        Err("no route to host".to_string())
    );
}

/// The AUTH line carries the proof, the client's name, the protocol
/// version and the `(ts, nonce)` pair the proof was computed over.
#[test]
fn the_auth_line_roundtrips() {
    let bytes = encode_auth(&AuthLine {
        proof: proof_for(
            "secret-token",
            "1700000000",
            "0123456789abcdef0123456789abcdef",
        ),
        name: "office".into(),
        version: TUNNEL_PROTOCOL_VERSION,
        ts: "1700000000".into(),
        nonce: "0123456789abcdef0123456789abcdef".into(),
        pid: None,
        hostname: None,
    });
    let line = decode_auth(&bytes).unwrap();
    assert!(verify_proof(
        "secret-token",
        &line.ts,
        &line.nonce,
        &line.proof
    ));
    assert_eq!(line.name, "office");
    assert_eq!(line.version, TUNNEL_PROTOCOL_VERSION);
    assert_eq!(line.ts, "1700000000");
    assert_eq!(line.nonce, "0123456789abcdef0123456789abcdef");
    assert_eq!(line.pid, None);
    assert_eq!(line.hostname, None);
}

/// The proof is `HMAC-SHA256(key = token, msg = ts || nonce)`, in
/// lower-case hex — the layout an implementer in another language
/// builds against.
#[test]
fn the_proof_pins_the_layout() {
    assert_eq!(
        proof_for(
            "secret-token",
            "1700000000",
            "0123456789abcdef0123456789abcdef"
        ),
        "d35ca1ce1c8745944204542917e19c4ee63b8435c3027ce6debfb27641197eb7"
    );
    assert!(verify_proof(
        "secret-token",
        "1700000000",
        "0123456789abcdef0123456789abcdef",
        "d35ca1ce1c8745944204542917e19c4ee63b8435c3027ce6debfb27641197eb7"
    ));
    assert!(!verify_proof(
        "secret-token",
        "1700000001",
        "0123456789abcdef0123456789abcdef",
        "d35ca1ce1c8745944204542917e19c4ee63b8435c3027ce6debfb27641197eb7"
    ));
    assert!(!verify_proof(
        "",
        "1700000000",
        "0123456789abcdef0123456789abcdef",
        "d35ca1ce1c8745944204542917e19c4ee63b8435c3027ce6debfb27641197eb7"
    ));
}

/// The AUTH line carries the tun's diagnostics: the process id and the
/// host the tun runs on.
#[test]
fn the_auth_line_carries_the_diagnostics() {
    let bytes = encode_auth(&AuthLine {
        proof: proof_for(
            "secret-token",
            "1700000000",
            "0123456789abcdef0123456789abcdef",
        ),
        name: "office".into(),
        version: TUNNEL_PROTOCOL_VERSION,
        ts: "1700000000".into(),
        nonce: "0123456789abcdef0123456789abcdef".into(),
        pid: Some(4242),
        hostname: Some("office.example.com".into()),
    });
    let line = decode_auth(&bytes).unwrap();
    assert_eq!(line.pid, Some(4242));
    assert_eq!(line.hostname.as_deref(), Some("office.example.com"));
}

/// The diagnostics are optional: a line without them reads back
/// without them.
#[test]
fn the_auth_line_carries_no_diagnostics_when_there_are_none() {
    let bytes = encode_auth(&AuthLine {
        proof: proof_for(
            "secret-token",
            "1700000000",
            "0123456789abcdef0123456789abcdef",
        ),
        name: "office".into(),
        version: TUNNEL_PROTOCOL_VERSION,
        ts: "1700000000".into(),
        nonce: "0123456789abcdef0123456789abcdef".into(),
        pid: None,
        hostname: None,
    });
    let text = String::from_utf8(bytes).unwrap();
    assert!(!text.contains("pid="), "{text}");
    assert!(!text.contains("hostname="), "{text}");
}

/// A hostname keeps only the characters the protocol allows, and is
/// cut at 64 characters.
#[test]
fn a_hostname_is_cleaned() {
    assert_eq!(
        sanitize_hostname("office-1.example.com"),
        Some("office-1.example.com".to_string())
    );
    assert_eq!(sanitize_hostname("my host"), Some("myhost".to_string()));
    assert_eq!(sanitize_hostname(""), None);
    assert_eq!(sanitize_hostname(&"a".repeat(100)).unwrap().len(), 64);
}

/// The gateway's answer carries the protocol version, so a client can
/// refuse a gateway that speaks a different one.
#[test]
fn the_auth_reply_roundtrips() {
    let bytes = encode_auth_reply(Ok(TUNNEL_PROTOCOL_VERSION));
    assert_eq!(
        decode_auth_reply(&bytes).unwrap(),
        Ok(TUNNEL_PROTOCOL_VERSION)
    );
    assert_eq!(
        decode_auth_reply(&encode_auth_reply(Err("bad token"))).unwrap(),
        Err("bad token".to_string())
    );
}

/// A version mismatch names **both** versions, so the operator can
/// tell which side is behind.
#[test]
fn the_version_mismatch_names_both_versions() {
    let message = protocol_version_mismatch(TUNNEL_PROTOCOL_VERSION, 1);
    assert!(
        message.contains(&format!("v{TUNNEL_PROTOCOL_VERSION}")),
        "{message}"
    );
    assert!(message.contains("v1"), "{message}");
}
