//! Core data model shared by every capture module.
//!
//! Serde uses camelCase so the JSON matches the Host API / UI conventions.

use serde::{Deserialize, Serialize};

/// Transport scheme of a captured connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

/// Application-layer protocol identified for an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http1,
    H2,
    WebSocket,
}

/// Why an HTTPS exchange could not be decrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsFailure {
    /// Machine-readable cause, e.g. `handshake-rejected`, `client-cert-required`.
    pub reason: String,
    /// Human-readable detail for the UI.
    pub detail: String,
}

/// Upstream connection error classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamError {
    DnsFailure,
    ConnectRefused,
    ConnectTimeout,
    TlsFailure,
    WriteFailure,
    ReadFailure,
}

/// Outcome of the response side of an exchange.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum ResponseOutcome {
    /// Request recorded, response not yet observed.
    Pending,
    /// A response message was received.
    Response(Message),
    /// TLS handshake with the client was rejected (pinning, untrusted CA...).
    TlsFailed(TlsFailure),
    /// Upstream connection failed; the exchange never reached a server.
    UpstreamError(UpstreamError),
}

/// One captured request/response pair (or the failure of one).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Exchange {
    pub id: u64,
    pub scheme: Scheme,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    /// Best-effort origin app identification (Android package name), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub request: Message,
    pub response: ResponseOutcome,
    pub started_at_ms: u64,
    pub elapsed_ms: u64,
    #[serde(default)]
    pub flags: Flags,
    /// Recorded WebSocket frames (only for WebSocket upgrades).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ws_frames: Vec<WsFrame>,
}

/// A single HTTP message (request or response) with truncated body preview.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    /// Request method, e.g. `GET`. Empty for responses.
    #[serde(default)]
    pub method: String,
    /// Request path + query for requests; status text for responses.
    #[serde(default)]
    pub path: String,
    /// HTTP status code for responses; 0 for requests.
    #[serde(default)]
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// First bytes of the (decoded) body, capped by `BODY_PREVIEW_LIMIT`.
    #[serde(default, with = "preview_bytes")]
    pub body_preview: Vec<u8>,
    /// Total size of the decoded body.
    pub body_total_len: u64,
    /// True when the full body exceeds the preview and must be lazy-fetched.
    pub body_truncated: bool,
    /// True when the body was decoded from a transfer/content encoding.
    #[serde(default)]
    pub body_decoded: bool,
}

/// Body preview cap pushed over the sidecar JSONL channel.
pub const BODY_PREVIEW_LIMIT: usize = 64 * 1024;
/// Full bodies larger than this are not retained (streamed responses).
pub const BODY_RETAIN_LIMIT: usize = 8 * 1024 * 1024;

impl Message {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Direction of a WebSocket frame relative to the proxied connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

/// One relayed WebSocket frame (metadata + small payload preview).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WsFrame {
    pub direction: WsDirection,
    /// RFC 6455 opcode: 0 continuation, 1 text, 2 binary, 8 close, 9 ping, 10 pong.
    pub opcode: u8,
    pub len: u64,
    /// First bytes of the unmasked payload (data and close frames only).
    #[serde(default, with = "preview_bytes", skip_serializing_if = "Vec::is_empty")]
    pub payload_preview: Vec<u8>,
}

/// Payload preview cap for a single recorded WebSocket frame.
pub const WS_FRAME_PREVIEW_LIMIT: usize = 1024;
/// Maximum number of frames recorded per WebSocket exchange.
pub const WS_FRAME_RECORD_LIMIT: usize = 1000;

/// Markers attached to an exchange.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Flags {
    /// Response body was replaced by a Map Local rule.
    pub map_local: bool,
    /// Exchange was produced by a replay, not by live traffic.
    pub replay: bool,
    /// Body exceeded the retention cap and was streamed through.
    pub streamed: bool,
}

/// Event emitted for every state change of an exchange.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "type")]
pub enum SessionEvent {
    /// A new exchange entered the session store.
    Added { exchange: Exchange },
    /// An existing exchange was updated (response arrived, error...).
    Updated { exchange: Exchange },
    /// Dropped for capacity; `dropped` counts how many were evicted in total.
    Evicted { total_dropped: u64 },
}

/// ser/de helpers: body previews travel as base64 in JSON.
mod preview_bytes {
    use super::{const_base64_decode, const_base64_encode};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &Vec<u8>, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&const_base64_encode(value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        const_base64_decode(&text).map_err(serde::de::Error::custom)
    }
}

/// Minimal standard-base64 implementation (no external dependency, padding aware).
pub fn const_base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Minimal standard-base64 decoder.
pub fn const_base64_decode(text: &str) -> Result<Vec<u8>, String> {
    fn value(byte: u8) -> Result<u32, String> {
        match byte {
            b'A'..=b'Z' => Ok((byte - b'A') as u32),
            b'a'..=b'z' => Ok((byte - b'a') as u32 + 26),
            b'0'..=b'9' => Ok((byte - b'0') as u32 + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(format!("invalid base64 byte {byte:#x}")),
        }
    }
    let cleaned: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace() && *b != b'=').collect();
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    for chunk in cleaned.chunks(4) {
        let mut n = 0u32;
        for (index, byte) in chunk.iter().enumerate() {
            n |= value(*byte).map_err(|e| e.clone())? << (18 - 6 * index);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_roundtrip_matches_known_vectors() {
        assert_eq!(const_base64_encode(b""), "");
        assert_eq!(const_base64_encode(b"f"), "Zg==");
        assert_eq!(const_base64_encode(b"fo"), "Zm8=");
        assert_eq!(const_base64_encode(b"foo"), "Zm9v");
        assert_eq!(const_base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(const_base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(const_base64_encode(b"foobar"), "Zm9vYmFy");
        let samples: Vec<&[u8]> = vec![b"", b"f", b"fo", b"foo", b"\xff\x00\xfa\x01", &[0u8; 4096]];
        for sample in samples {
            assert_eq!(const_base64_decode(&const_base64_encode(sample)).unwrap(), sample);
        }
        assert!(const_base64_decode("!!").is_err());
    }

    #[test]
    fn exchange_serializes_with_camel_case_and_tagged_outcome() {
        let exchange = Exchange {
            id: 7,
            scheme: Scheme::Https,
            protocol: Protocol::Http1,
            host: "api.example.com".into(),
            port: 443,
            app: None,
            request: Message {
                method: "GET".into(),
                path: "/x".into(),
                status: 0,
                headers: vec![("Host".into(), "api.example.com".into())],
                body_preview: vec![],
                body_total_len: 0,
                body_truncated: false,
                body_decoded: false,
            },
            response: ResponseOutcome::TlsFailed(TlsFailure {
                reason: "handshake-rejected".into(),
                detail: "client rejected the generated certificate".into(),
            }),
            started_at_ms: 1,
            elapsed_ms: 2,
            flags: Flags::default(),
            ws_frames: Vec::new(),
        };
        let value = serde_json::to_value(&exchange).unwrap();
        assert_eq!(value["scheme"], "https");
        assert_eq!(value["response"]["kind"], "tlsFailed");
        assert_eq!(value["response"]["reason"], "handshake-rejected");
        assert!(value.get("app").is_none());
        let round: Exchange = serde_json::from_value(value).unwrap();
        assert_eq!(round, exchange);
    }
}
