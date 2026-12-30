//! HTTP/2 interception: h2 server side toward the client (ALPN-negotiated),
//! HTTP/1.1 toward the upstream (deliberate downgrade — every modern server
//! falls back transparently and the capture logic stays single-protocol).
//! Per-stream recording mirrors the HTTP/1.1 path.

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::model::{Flags, Protocol, ResponseOutcome, Scheme, BODY_RETAIN_LIMIT};
use crate::proto::http1::{response_framing, RequestHead};
use crate::proto::{decode_body, BodyFraming, HeaderBlock};
use crate::proxy::{
    build_forward_head, build_message, connect_upstream_tls, finish_upstream_error, new_exchange, read_body,
    read_response_head, status_text, unix_ms, MAX_BUFFERED_BODY,
};
use crate::session::SessionStore;
use crate::tls::TlsEngine;

/// Serves one ALPN-h2 client connection, recording every stream as an
/// `Exchange` with `protocol = h2`.
pub(crate) async fn serve_h2_connection<C>(
    client: C,
    host: String,
    port: u16,
    store: Arc<SessionStore>,
    tls: Arc<TlsEngine>,
) where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let mut connection = match h2::server::handshake(client).await {
        Ok(connection) => connection,
        Err(_) => return,
    };
    while let Some(request) = connection.accept().await {
        match request {
            Ok((request, respond)) => {
                tokio::spawn(handle_h2_stream(
                    request,
                    respond,
                    host.clone(),
                    port,
                    Arc::clone(&store),
                    Arc::clone(&tls),
                ));
            }
            Err(_) => return,
        }
    }
}

async fn handle_h2_stream(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    host: String,
    port: u16,
    store: Arc<SessionStore>,
    tls: Arc<TlsEngine>,
) {
    let started = Instant::now();
    let started_ms = unix_ms();
    let method = request.method().as_str().to_string();
    let path = request
        .uri()
        .path_and_query()
        .map(|pq| pq.to_string())
        .unwrap_or_else(|| "/".to_string());
    let headers: Vec<(String, String)> = request
        .headers()
        .iter()
        .map(|(name, value)| (name.as_str().to_string(), value.to_str().unwrap_or_default().to_string()))
        .collect();

    // Drain the request body (buffered recording; capped like HTTP/1.1).
    let mut body = request.into_body();
    let mut request_body: Vec<u8> = Vec::new();
    let mut request_overflow = false;
    while let Some(chunk) = body.data().await {
        match chunk {
            Ok(bytes) => {
                let _ = body.flow_control().release_capacity(bytes.len());
                if request_body.len() as u64 + bytes.len() as u64 > MAX_BUFFERED_BODY {
                    request_overflow = true;
                    break;
                }
                request_body.extend_from_slice(&bytes);
            }
            Err(_) => break,
        }
    }

    let head = RequestHead {
        method: method.clone(),
        target: path.clone(),
        version: (2, 0),
        block: HeaderBlock { headers: headers.clone(), consumed: 0 },
    };
    let mut exchange = new_exchange(Scheme::Https, &host, port, &head, &request_body, started_ms);
    exchange.protocol = Protocol::H2;
    if request_overflow {
        exchange.flags.streamed = true;
    }
    let exchange_id = store.begin(exchange.clone());

    if request_overflow {
        send_h2_error(&mut respond, 413, "request body exceeds the capture limit");
        finish_upstream_error(&store, exchange, exchange_id, &request_body, started, crate::model::UpstreamError::WriteFailure);
        return;
    }

    let mut upstream = match connect_upstream_tls(&host, port, &tls).await {
        Ok(upstream) => upstream,
        Err(error) => {
            finish_upstream_error(&store, exchange, exchange_id, &request_body, started, error);
            send_h2_error(&mut respond, 502, "upstream connect failed");
            return;
        }
    };

    let authority = crate::proxy::authority_string(&host, port);
    let forward_head = build_forward_head(&method, &path, &headers, request_body.len(), &authority, false);
    if upstream.write_all(forward_head.as_bytes()).await.is_err()
        || (!request_body.is_empty() && upstream.write_all(&request_body).await.is_err())
    {
        finish_upstream_error(&store, exchange, exchange_id, &request_body, started, crate::model::UpstreamError::WriteFailure);
        send_h2_error(&mut respond, 502, "upstream write failed");
        return;
    }

    let mut upstream_buffered = Vec::new();
    let response_head = match read_response_head(&mut upstream, &mut upstream_buffered).await {
        Ok(Some(Ok(head))) => head,
        _ => {
            finish_upstream_error(&store, exchange, exchange_id, &request_body, started, crate::model::UpstreamError::ReadFailure);
            send_h2_error(&mut respond, 502, "upstream closed or unparseable response");
            return;
        }
    };
    let framing = match response_framing(&method, &response_head) {
        Ok(framing) => framing,
        Err(_) => {
            finish_upstream_error(&store, exchange, exchange_id, &request_body, started, crate::model::UpstreamError::ReadFailure);
            send_h2_error(&mut respond, 502, "unsupported response framing");
            return;
        }
    };
    let raw_body = match read_body(&mut upstream, framing, &mut upstream_buffered).await {
        Ok(body) => body,
        Err(_) => {
            finish_upstream_error(&store, exchange, exchange_id, &request_body, started, crate::model::UpstreamError::ReadFailure);
            send_h2_error(&mut respond, 502, "upstream body read failed");
            return;
        }
    };

    // Map Local interception (response-body replacement).
    let map_local_rule = store.match_map_local(&host, &path);
    let (forward_body, map_local) = match &map_local_rule {
        Some(rule) => match std::fs::read(&rule.file_path) {
            Ok(bytes) => (bytes, true),
            Err(_) => (raw_body.clone(), false),
        },
        None => (raw_body.clone(), false),
    };

    // Record with the decoded body for display; forward raw bytes.
    let encoding = response_head
        .header("content-encoding")
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let was_encoded = !encoding.is_empty() && encoding != "identity";
    let (decoded_body, decode_ok) = if was_encoded {
        match decode_body(Some(&encoding), &raw_body) {
            Ok(bytes) => (bytes, true),
            Err(_) => (raw_body.clone(), false),
        }
    } else {
        (raw_body.clone(), false)
    };
    let retained = decoded_body.len() <= BODY_RETAIN_LIMIT;
    let response_message = build_message(
        "",
        status_text(response_head.status),
        response_head.status,
        &response_head.block.headers,
        &decoded_body,
        was_encoded && decode_ok,
    );
    exchange.id = exchange_id;
    exchange.response = ResponseOutcome::Response(response_message);
    exchange.elapsed_ms = started.elapsed().as_millis() as u64;
    exchange.flags.map_local = map_local;
    exchange.flags.streamed = !retained;
    store.update(
        exchange,
        Some(request_body.clone()),
        if retained { Some(decoded_body) } else { None },
    );

    // Respond over h2. Connection-scoped headers are not valid in h2.
    let mut builder = http::Response::builder().status(response_head.status);
    for (name, value) in &response_head.block.headers {
        if name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("upgrade")
        {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if framing != BodyFraming::Empty && map_local {
        builder = builder.header("content-length", forward_body.len().to_string());
    }
    let response = match builder.body(()) {
        Ok(response) => response,
        Err(_) => return,
    };
    match respond.send_response(response, false) {
        Ok(mut send) => {
            let payload = if framing != BodyFraming::Empty && !forward_body.is_empty() {
                Bytes::from(forward_body)
            } else {
                Bytes::new()
            };
            let _ = send.send_data(payload, true);
        }
        Err(_) => {}
    }
}

/// Sends a plain-text h2 error response (used when interception fails).
fn send_h2_error(respond: &mut h2::server::SendResponse<Bytes>, status: u16, message: &str) {
    let body = Bytes::from(format!("dbx-capture: {message}"));
    let builder = http::Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .header("content-length", body.len().to_string());
    if let Ok(response) = builder.body(()) {
        if let Ok(mut send) = respond.send_response(response, false) {
            let _ = send.send_data(body, true);
        }
    }
}
