//! Protocol parsing: HTTP/1.1 for now; h2 and WebSocket join later.

pub mod http1;
pub mod transfer;

/// A parsed HTTP header block (method/path/status handled by callers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderBlock {
    pub headers: Vec<(String, String)>,
    /// Bytes consumed by the head (through the CRLF CRLF terminator).
    pub consumed: usize,
}

impl HeaderBlock {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// How the body of a message is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    /// No body at all (204/304, HEAD responses, successful CONNECT).
    Empty,
    /// Fixed number of bytes.
    ContentLength(u64),
    /// Chunked transfer coding.
    Chunked,
    /// Read until EOF (only valid for responses to old-style requests).
    UntilClose,
}

/// Decodes a response body per its transfer/content encodings. Input is the
/// raw wire body; output is the fully decoded bytes.
pub fn decode_body(content_encoding: Option<&str>, raw: &[u8]) -> Result<Vec<u8>, String> {
    match content_encoding.unwrap_or("identity").trim().to_ascii_lowercase().as_str() {
        "" | "identity" | "none" => Ok(raw.to_vec()),
        "gzip" => transfer::gunzip(raw),
        "x-gzip" => transfer::gunzip(raw),
        "deflate" => transfer::inflate(raw),
        "br" => transfer::brotli_decode(raw),
        other => Err(format!("unsupported content-encoding: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_body_handles_common_encodings() {
        let payload = b"hello compressed world".to_vec();
        let gz = transfer::gzip(&payload);
        assert_eq!(decode_body(Some("gzip"), &gz).unwrap(), payload);
        let br = transfer::brotli_encode(&payload);
        assert_eq!(decode_body(Some("br"), &br).unwrap(), payload);
        assert_eq!(decode_body(None, &payload).unwrap(), payload);
        assert!(decode_body(Some("zstd"), &payload).is_err());
    }
}
