//! Replay: re-executes a recorded request as a fresh HTTP/1.1 round and
//! records it as a new exchange with the `replay` flag.

use std::sync::Arc;

use tokio::io::AsyncWriteExt;

use crate::model::{Flags, Protocol, ResponseOutcome, Scheme, BODY_RETAIN_LIMIT};
use crate::proto::http1::response_framing;
use crate::proto::HeaderBlock;
use crate::proxy::{
    authority_string, build_forward_head, connect_upstream_tls, new_exchange, read_body, read_response_head,
};
use crate::session::SessionStore;
use crate::tls::TlsEngine;

/// Replays exchange `id`. Returns the id of the newly recorded exchange.
pub(crate) async fn replay_exchange(
    store: Arc<SessionStore>,
    tls: Arc<TlsEngine>,
    id: u64,
) -> Result<u64, String> {
    let exchange = store
        .get(id)
        .ok_or_else(|| format!("session {id} no longer exists (evicted)"))?;
    if exchange.protocol == Protocol::WebSocket {
        return Err("replaying WebSocket sessions is not supported".to_string());
    }
    let request = &exchange.request;
    let method = request.method.clone();
    let path = request.path.clone();
    let headers = request.headers.clone();
    let host = exchange.host.clone();
    let port = exchange.port;
    let scheme = exchange.scheme;
    // Body: prefer the retained full body; fall back to the preview bytes.
    let body = store.body(id, "request").unwrap_or_else(|| request.body_preview.clone());

    let started = std::time::Instant::now();
    let mut new_exchange = new_exchange(
        scheme,
        &host,
        port,
        &crate::proto::http1::RequestHead {
            method: method.clone(),
            target: path.clone(),
            version: (1, 1),
            block: HeaderBlock { headers: headers.clone(), consumed: 0 },
        },
        &body,
        crate::proxy::unix_ms(),
    );
    new_exchange.flags = Flags { replay: true, ..Default::default() };
    let new_id = store.begin(new_exchange.clone());

    // Connect upstream (plain TCP or TLS with public roots).
    let outcome = execute_round(&tls, scheme, &host, port, &method, &path, &headers, &body).await;
    match outcome {
        Ok((status, status_text_value, response_headers, raw_body)) => {
            // Decode for display, forward nothing (replay is a capture tool).
            let encoding = response_headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
                .map(|(_, value)| value.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let was_encoded = !encoding.is_empty() && encoding != "identity";
            let (decoded_body, decode_ok) = if was_encoded {
                match crate::proto::decode_body(Some(&encoding), &raw_body) {
                    Ok(bytes) => (bytes, true),
                    Err(_) => (raw_body.clone(), false),
                }
            } else {
                (raw_body.clone(), false)
            };
            let retained = decoded_body.len() <= BODY_RETAIN_LIMIT;
            let mut recorded = new_exchange;
            recorded.id = new_id;
            recorded.response = ResponseOutcome::Response(crate::model::Message {
                method: String::new(),
                path: status_text_value,
                status,
                headers: response_headers,
                body_preview: decoded_body[..decoded_body.len().min(crate::model::BODY_PREVIEW_LIMIT)].to_vec(),
                body_total_len: decoded_body.len() as u64,
                body_truncated: decoded_body.len() > crate::model::BODY_PREVIEW_LIMIT,
                body_decoded: was_encoded && decode_ok,
            });
            recorded.elapsed_ms = started.elapsed().as_millis() as u64;
            store.update(
                recorded,
                Some(body),
                if retained { Some(decoded_body) } else { None },
            );
            Ok(new_id)
        }
        Err(error) => {
            let mut recorded = new_exchange;
            recorded.id = new_id;
            recorded.response = ResponseOutcome::UpstreamError(error);
            recorded.elapsed_ms = started.elapsed().as_millis() as u64;
            store.update(recorded, Some(body), None);
            Err("replay failed; the exchange was recorded with the upstream error".to_string())
        }
    }
}

/// Executes one buffered HTTP/1.1 request/response round upstream.
async fn execute_round(
    tls: &Arc<TlsEngine>,
    scheme: Scheme,
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>), crate::model::UpstreamError> {
    use crate::model::UpstreamError;
    match scheme {
        Scheme::Http => {
            let effective_port = if port == 0 { 80 } else { port };
            let mut stream = tokio::net::TcpStream::connect((host, effective_port))
                .await
                .map_err(|_| UpstreamError::ConnectRefused)?;
            stream.set_nodelay(true).ok();
            run_round(&mut stream, method, path, headers, body, host, port).await
        }
        Scheme::Https => {
            let mut stream = connect_upstream_tls(host, port, tls)
                .await
                .map_err(|error| error)?;
            run_round(&mut stream, method, path, headers, body, host, port).await
        }
    }
}

async fn run_round<S>(
    stream: &mut S,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    host: &str,
    port: u16,
) -> Result<(u16, String, Vec<(String, String)>, Vec<u8>), crate::model::UpstreamError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use crate::model::UpstreamError;
    let authority = authority_string(host, port);
    let head = build_forward_head(method, path, headers, body.len(), &authority, false);
    stream.write_all(head.as_bytes()).await.map_err(|_| UpstreamError::WriteFailure)?;
    if !body.is_empty() {
        stream.write_all(body).await.map_err(|_| UpstreamError::WriteFailure)?;
    }
    let mut buffered = Vec::new();
    let response_head = read_response_head(stream, &mut buffered)
        .await
        .map_err(|_| UpstreamError::ReadFailure)?
        .ok_or(UpstreamError::ReadFailure)?
        .map_err(|_| UpstreamError::ReadFailure)?;
    let framing = response_framing(method, &response_head).map_err(|_| UpstreamError::ReadFailure)?;
    let raw_body = read_body(stream, framing, &mut buffered).await.map_err(|_| UpstreamError::ReadFailure)?;
    let status_text_value = crate::proxy::status_text(response_head.status).to_string();
    Ok((response_head.status, status_text_value, response_head.block.headers, raw_body))
}
