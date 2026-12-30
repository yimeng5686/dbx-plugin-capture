//! HAR 1.2 export: converts recorded exchanges into a HAR document without
//! external date libraries (civil-from-days conversion for RFC 3339 stamps).

use crate::model::{Exchange, ResponseOutcome, Scheme};

/// Builds a full HAR 1.2 document from the current session snapshot.
pub(crate) fn build_har(exchanges: &[Exchange]) -> serde_json::Value {
    let entries: Vec<serde_json::Value> = exchanges.iter().map(har_entry).collect();
    serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "dbx-capture", "version": env!("PLUGIN_MANIFEST_VERSION") },
            "entries": entries,
        }
    })
}

fn har_entry(exchange: &Exchange) -> serde_json::Value {
    let scheme_text = match exchange.scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    let url = format!(
        "{}://{}{}",
        scheme_text,
        authority(&exchange.host, exchange.port),
        exchange.request.path
    );
    let protocol = match exchange.protocol {
        crate::model::Protocol::Http1 => "http/1.1",
        crate::model::Protocol::H2 => "h2",
        crate::model::Protocol::WebSocket => "websocket",
    };
    let (status, status_text, failure) = match &exchange.response {
        ResponseOutcome::Response(message) => (message.status, message.path.clone(), None),
        ResponseOutcome::Pending => (0, String::new(), None),
        ResponseOutcome::TlsFailed(failure) => (0, String::new(), Some(format!("tls-failed: {}", failure.detail))),
        ResponseOutcome::UpstreamError(error) => (0, String::new(), Some(format!("upstream-error: {error:?}"))),
    };
    let request_headers: Vec<serde_json::Value> = exchange
        .request
        .headers
        .iter()
        .map(|(name, value)| serde_json::json!({ "name": name, "value": value }))
        .collect();
    let response_headers: Vec<serde_json::Value> = match &exchange.response {
        ResponseOutcome::Response(message) => message
            .headers
            .iter()
            .map(|(name, value)| serde_json::json!({ "name": name, "value": value }))
            .collect(),
        _ => vec![],
    };
    let content = match &exchange.response {
        ResponseOutcome::Response(message) => {
            let mime = message
                .header("content-type")
                .unwrap_or("application/octet-stream")
                .to_string();
            let text = String::from_utf8(message.body_preview.clone()).ok();
            let mut object = serde_json::json!({
                "size": message.body_total_len,
                "mimeType": mime,
            });
            if let Some(text) = text {
                object["text"] = serde_json::Value::String(text);
            } else if !message.body_preview.is_empty() {
                object["text"] = serde_json::Value::String(crate::model::const_base64_encode(&message.body_preview));
                object["encoding"] = serde_json::Value::String("base64".into());
            }
            object
        }
        _ => serde_json::json!({ "size": 0 }),
    };
    let mut entry = serde_json::json!({
        "startedDateTime": rfc3339_millis(exchange.started_at_ms),
        "time": exchange.elapsed_ms,
        "_dbxId": exchange.id,
        "_dbxProtocol": protocol,
        "_dbxFlags": {
            "mapLocal": exchange.flags.map_local,
            "replay": exchange.flags.replay,
            "streamed": exchange.flags.streamed,
        },
        "request": {
            "method": exchange.request.method,
            "url": url,
            "httpVersion": protocol,
            "headers": request_headers,
            "queryString": [],
            "headersSize": -1,
            "bodySize": exchange.request.body_total_len as i64,
        },
        "response": {
            "status": status,
            "statusText": status_text,
            "httpVersion": protocol,
            "headers": response_headers,
            "content": content,
            "redirectURL": "",
            "headersSize": -1,
            "bodySize": content["size"].as_i64().unwrap_or(0),
        },
        "cache": {},
    });
    if let Some(failure) = failure {
        entry["_dbxFailure"] = serde_json::Value::String(failure);
    }
    entry
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else if port == 0 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// Unix milliseconds → RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
/// Uses Howard Hinnant's civil-from-days algorithm; valid for the full range
/// of realistic timestamps.
pub(crate) fn rfc3339_millis(ms: u64) -> String {
    let seconds = (ms / 1000) as i64;
    let millis = ms % 1000;
    let days = seconds.div_euclid(86_400);
    let secs_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Days since 1970-01-01 → (year, month, day) in the proleptic Gregorian calendar.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_matches_known_instants() {
        assert_eq!(rfc3339_millis(0), "1970-01-01T00:00:00.000Z");
        // 2026-12-29 00:00:00 UTC = 1798502400s
        assert_eq!(rfc3339_millis(1_798_502_400_000), "2026-12-29T00:00:00.000Z");
        // Leap-day: 2024-02-29 12:34:56.789 UTC
        assert_eq!(rfc3339_millis(1_709_210_096_789), "2024-02-29T12:34:56.789Z");
    }

    #[test]
    fn har_entry_covers_success_and_failure() {
        use crate::model::{Flags, Message, Protocol, TlsFailure};
        let ok = Exchange {
            id: 1,
            scheme: Scheme::Https,
            protocol: Protocol::Http1,
            host: "api.example.com".into(),
            port: 443,
            app: None,
            request: Message {
                method: "GET".into(),
                path: "/hello".into(),
                status: 0,
                headers: vec![("Host".into(), "api.example.com".into())],
                body_preview: vec![],
                body_total_len: 0,
                body_truncated: false,
                body_decoded: false,
            },
            response: ResponseOutcome::Response(Message {
                method: String::new(),
                path: "OK".into(),
                status: 200,
                headers: vec![("Content-Type".into(), "application/json".into())],
                body_preview: b"{\"a\":1}".to_vec(),
                body_total_len: 7,
                body_truncated: false,
                body_decoded: false,
            }),
            started_at_ms: 1_798_502_400_000,
            elapsed_ms: 42,
            flags: Flags::default(),
            ws_frames: Vec::new(),
        };
        let entry = har_entry(&ok);
        assert_eq!(entry["request"]["url"], "https://api.example.com:443/hello");
        assert_eq!(entry["response"]["status"], 200);
        assert_eq!(entry["response"]["content"]["text"], "{\"a\":1}");
        assert_eq!(entry["startedDateTime"], "2026-12-29T00:00:00.000Z");

        let pinned = Exchange {
            id: 2,
            scheme: Scheme::Https,
            protocol: Protocol::Http1,
            host: "pinned.app".into(),
            port: 443,
            app: None,
            request: ok.request.clone(),
            response: ResponseOutcome::TlsFailed(TlsFailure {
                reason: "handshake-rejected".into(),
                detail: "client rejected".into(),
            }),
            started_at_ms: 0,
            elapsed_ms: 5,
            flags: Flags::default(),
            ws_frames: Vec::new(),
        };
        let entry = har_entry(&pinned);
        assert_eq!(entry["response"]["status"], 0);
        assert!(entry["_dbxFailure"].as_str().unwrap().contains("tls-failed"));
    }
}
