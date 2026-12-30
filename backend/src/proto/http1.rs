//! Incremental HTTP/1.1 head and body parsing over byte buffers.
//!
//! All functions are total: truncated input yields `Ok(None)` and malformed
//! input yields `Err`, never a panic.

use crate::proto::{BodyFraming, HeaderBlock};

const MAX_HEAD_BYTES: usize = 64 * 1024;

/// A parsed HTTP request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    /// Request target: origin-form path or absolute-form URI.
    pub target: String,
    pub version: (u8, u8),
    pub block: HeaderBlock,
}

impl RequestHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.block.header(name)
    }

    /// True when the client asked to close after this message.
    pub fn wants_close(&self) -> bool {
        match self.header("connection").map(|v| v.to_ascii_lowercase()) {
            Some(v) if v.split(',').any(|t| t.trim() == "close") => true,
            _ => self.version < (1, 1),
        }
    }

    /// True when the request upgrades to another protocol (WebSocket etc.).
    pub fn is_upgrade(&self) -> bool {
        self.header("upgrade").is_some()
            && self
                .header("connection")
                .map(|v| v.to_ascii_lowercase().split(',').any(|t| t.trim() == "upgrade"))
                .unwrap_or(false)
    }
}

/// A parsed HTTP response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub version: (u8, u8),
    pub block: HeaderBlock,
}

impl ResponseHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.block.header(name)
    }

    /// True when the client should close after this message.
    pub fn wants_close(&self) -> bool {
        match self.header("connection").map(|v| v.to_ascii_lowercase()) {
            Some(v) if v.split(',').any(|t| t.trim() == "close") => true,
            _ => self.version < (1, 1),
        }
    }
}

/// Parses a request head from the front of `buf`. `Ok(None)` = need more bytes.
pub fn parse_request_head(buf: &[u8]) -> Result<Option<RequestHead>, String> {
    let block = parse_block(buf)?;
    let Some(block) = block else { return Ok(None) };
    let text = std::str::from_utf8(&buf[..block.consumed]).map_err(|_| "head is not UTF-8".to_string())?;
    let mut lines = text.lines();
    let request_line = lines.next().ok_or("empty request")?;
    let mut parts = request_line.split(' ').filter(|p| !p.is_empty());
    let method = parts.next().ok_or("missing method")?.to_string();
    let target = parts.next().ok_or("missing request target")?.to_string();
    let version_text = parts.next().ok_or("missing HTTP version")?;
    if !method.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(format!("invalid method {method:?}"));
    }
    let version = parse_version(version_text)?;
    Ok(Some(RequestHead { method, target, version, block }))
}

/// Parses a response head from the front of `buf`. `Ok(None)` = need more bytes.
pub fn parse_response_head(buf: &[u8]) -> Result<Option<ResponseHead>, String> {
    let block = parse_block(buf)?;
    let Some(block) = block else { return Ok(None) };
    let text = std::str::from_utf8(&buf[..block.consumed]).map_err(|_| "head is not UTF-8".to_string())?;
    let mut lines = text.lines();
    let status_line = lines.next().ok_or("empty response")?;
    let mut parts = status_line.splitn(3, ' ');
    let version_text = parts.next().ok_or("missing HTTP version")?;
    let status_text = parts.next().ok_or("missing status code")?;
    let status = status_text.parse::<u16>().map_err(|_| format!("invalid status {status_text:?}"))?;
    let version = parse_version(version_text)?;
    Ok(Some(ResponseHead { status, version, block }))
}

/// Parses a header block, returning `Ok(None)` while the terminator has not
/// arrived yet.
fn parse_block(buf: &[u8]) -> Result<Option<HeaderBlock>, String> {
    let terminator = find_head_end(buf);
    let Some(end) = terminator else {
        if buf.len() > MAX_HEAD_BYTES {
            return Err("HTTP head exceeds the size limit".to_string());
        }
        return Ok(None);
    };
    let head_bytes = &buf[..end];
    let text = std::str::from_utf8(head_bytes).map_err(|_| "head is not UTF-8".to_string())?;
    let mut headers = Vec::new();
    let mut lines = text.split("\r\n");
    lines.next(); // request/status line
    let mut pending: Option<(String, String)> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Obsolete line folding: append to the previous header value.
            match &mut pending {
                Some((_, value)) => value.push_str(line.trim()),
                None => return Err("folded header line without a preceding header".to_string()),
            }
            continue;
        }
        if let Some(prev) = pending.take() {
            headers.push(prev);
        }
        let (name, value) = line.split_once(':').ok_or_else(|| format!("header line without colon: {line:?}"))?;
        let name = name.trim().to_string();
        if name.is_empty() || name.chars().any(|c| c.is_whitespace()) {
            return Err(format!("invalid header name {name:?}"));
        }
        pending = Some((name, value.trim().to_string()));
    }
    if let Some(prev) = pending.take() {
        headers.push(prev);
    }
    Ok(Some(HeaderBlock { headers, consumed: end + 4 }))
}

/// Decides how the body of a response is delimited, given the request method.
pub fn response_framing(request_method: &str, response: &ResponseHead) -> Result<BodyFraming, String> {
    // 1xx informational responses carry no body.
    if (100..200).contains(&response.status) || response.status == 204 || response.status == 304 {
        return Ok(BodyFraming::Empty);
    }
    if request_method == "HEAD" || request_method == "CONNECT" && response.status / 100 == 2 {
        return Ok(BodyFraming::Empty);
    }
    if let Some(te) = response.header("transfer-encoding") {
        let last = te
            .split(',')
            .map(|t| t.trim().to_ascii_lowercase())
            .last()
            .unwrap_or_default();
        return match last.as_str() {
            "chunked" => Ok(BodyFraming::Chunked),
            "identity" | "" => Ok(BodyFraming::UntilClose),
            other => Err(format!("unsupported transfer-encoding: {other}")),
        };
    }
    if let Some(cl) = response.header("content-length") {
        let length = cl.trim().parse::<u64>().map_err(|_| format!("invalid content-length {cl:?}"))?;
        return Ok(BodyFraming::ContentLength(length));
    }
    Ok(BodyFraming::UntilClose)
}

/// Decides how the body of a request is delimited.
pub fn request_framing(request: &RequestHead) -> Result<BodyFraming, String> {
    if request.is_upgrade() {
        return Ok(BodyFraming::Empty);
    }
    if let Some(te) = request.header("transfer-encoding") {
        let last = te
            .split(',')
            .map(|t| t.trim().to_ascii_lowercase())
            .last()
            .unwrap_or_default();
        return match last.as_str() {
            "chunked" => Ok(BodyFraming::Chunked),
            "identity" | "" => Ok(BodyFraming::Empty),
            other => Err(format!("unsupported transfer-encoding: {other}")),
        };
    }
    if let Some(cl) = request.header("content-length") {
        let length = cl.trim().parse::<u64>().map_err(|_| format!("invalid content-length {cl:?}"))?;
        return Ok(BodyFraming::ContentLength(length));
    }
    Ok(BodyFraming::Empty)
}

fn parse_version(text: &str) -> Result<(u8, u8), String> {
    let rest = text.strip_prefix("HTTP/").ok_or_else(|| format!("bad version {text:?}"))?;
    let (major, minor) = rest.split_once('.').ok_or_else(|| format!("bad version {text:?}"))?;
    let major = major.parse::<u8>().map_err(|_| format!("bad version {text:?}"))?;
    let minor = minor.parse::<u8>().map_err(|_| format!("bad version {text:?}"))?;
    Ok((major, minor))
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    (0..=buf.len() - 4).find(|&i| &buf[i..i + 4] == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_request_head_with_headers() {
        let wire = b"GET /a?b=1 HTTP/1.1\r\nHost: example.com\r\nX-Empty:\r\n\r\nbody";
        let head = parse_request_head(wire).unwrap().unwrap();
        assert_eq!(head.method, "GET");
        assert_eq!(head.target, "/a?b=1");
        assert_eq!(head.version, (1, 1));
        assert_eq!(head.header("host"), Some("example.com"));
        assert_eq!(head.header("X-EMPTY"), Some(""));
        assert_eq!(head.block.consumed, wire.len() - 4);
    }

    #[test]
    fn incomplete_request_returns_none() {
        assert!(parse_request_head(b"GET / HTTP/1.1\r\nHo").unwrap().is_none());
        assert!(parse_request_head(b"").unwrap().is_none());
    }

    #[test]
    fn malformed_requests_return_err_not_panic() {
        assert!(parse_request_head(b"\xff\xfe garbage\r\n\r\n").is_err());
        assert!(parse_request_head(b"GET\r\n\r\n").is_err());
        assert!(parse_request_head(b"BADMETHOD! / HTTP/1.1\r\nA: b\r\n\r\n").is_err());
        assert!(parse_request_head(b"GET / HTTP/1.1\r\nNoCol on\r\n\r\n").is_err());
        let huge = vec![b'A'; MAX_HEAD_BYTES + 1];
        assert!(parse_request_head(&huge).is_err());
    }

    #[test]
    fn folded_header_lines_are_merged() {
        let wire = b"POST /x HTTP/1.1\r\nX-Long: part1\r\n part2\r\nHost: h\r\n\r\n";
        let head = parse_request_head(wire).unwrap().unwrap();
        assert_eq!(head.header("X-Long"), Some("part1part2"));
    }

    #[test]
    fn parses_response_head_and_status() {
        let wire = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n";
        let head = parse_response_head(wire).unwrap().unwrap();
        assert_eq!(head.status, 404);
        assert_eq!(head.header("content-type"), Some("text/plain"));
    }

    #[test]
    fn framing_rules_cover_special_statuses_and_methods() {
        let make = |status: u16, headers: &[(&str, &str)]| ResponseHead {
            status,
            version: (1, 1),
            block: HeaderBlock {
                headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
                consumed: 0,
            },
        };
        let head = make(204, &[]);
        assert_eq!(response_framing("GET", &head).unwrap(), BodyFraming::Empty);
        let head = make(200, &[("Content-Length", "10")]);
        assert_eq!(response_framing("HEAD", &head).unwrap(), BodyFraming::Empty);
        assert_eq!(response_framing("GET", &head).unwrap(), BodyFraming::ContentLength(10));
        let head = make(200, &[("Transfer-Encoding", "gzip, chunked")]);
        assert_eq!(response_framing("GET", &head).unwrap(), BodyFraming::Chunked);
        let head = make(200, &[]);
        assert_eq!(response_framing("GET", &head).unwrap(), BodyFraming::UntilClose);
        let head = make(200, &[("Content-Length", "abc")]);
        assert!(response_framing("GET", &head).is_err());
    }

    #[test]
    fn request_framing_detects_body_and_upgrade() {
        let wire = b"POST /up HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let head = parse_request_head(wire).unwrap().unwrap();
        assert!(head.is_upgrade());
        assert_eq!(request_framing(&head).unwrap(), BodyFraming::Empty);
        let wire = b"POST /p HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello";
        let head = parse_request_head(wire).unwrap().unwrap();
        assert!(!head.is_upgrade());
        assert_eq!(request_framing(&head).unwrap(), BodyFraming::ContentLength(5));
    }

    #[test]
    fn wants_close_reflects_connection_header_and_version() {
        let wire = b"GET / HTTP/1.1\r\nConnection: keep-alive, close\r\n\r\n";
        assert!(parse_request_head(wire).unwrap().unwrap().wants_close());
        let wire = b"GET / HTTP/1.0\r\n\r\n";
        assert!(parse_request_head(wire).unwrap().unwrap().wants_close());
        let wire = b"GET / HTTP/1.1\r\n\r\n";
        assert!(!parse_request_head(wire).unwrap().unwrap().wants_close());
    }
}
