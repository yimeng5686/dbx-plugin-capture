//! MITM capture proxy: accepts HTTP proxy traffic, tunnels CONNECT requests
//! with dynamic TLS interception, forwards plain HTTP, and records everything
//! into the session store.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::model::{
    Exchange, Flags, Message, Protocol, ResponseOutcome, Scheme, TlsFailure, UpstreamError, BODY_PREVIEW_LIMIT,
    BODY_RETAIN_LIMIT,
};
use crate::proto::http1::{request_framing, response_framing, RequestHead, ResponseHead};
use crate::proto::{decode_body, BodyFraming};
use crate::session::SessionStore;
use crate::tls::TlsEngine;

/// Hard cap for any single buffered body (beyond this the proxy aborts the
/// connection instead of growing unbounded).
pub(crate) const MAX_BUFFERED_BODY: u64 = 128 * 1024 * 1024;
/// Read timeout for the client side of a proxy connection.
const CLIENT_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);
/// Abnormal (non-proxy) connection counter surfaced through capture/status.
static ABNORMAL_CONNECTIONS: AtomicU64 = AtomicU64::new(0);

pub fn abnormal_connection_count() -> u64 {
    ABNORMAL_CONNECTIONS.load(Ordering::Relaxed)
}

pub struct ProxyServer {
    listener: TcpListener,
    store: Arc<SessionStore>,
    tls: Arc<TlsEngine>,
    shutdown: watch::Receiver<bool>,
}

impl ProxyServer {
    /// Binds on `addr`. Call [`run`](Self::run) to start accepting.
    pub async fn bind(
        addr: SocketAddr,
        store: Arc<SessionStore>,
        tls: Arc<TlsEngine>,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self { listener, store, tls, shutdown })
    }

    /// The address actually bound (useful after port 0).
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept loop; returns when the shutdown flag flips.
    pub async fn run(self) {
        let mut shutdown = self.shutdown;
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return;
                    }
                }
                accepted = self.listener.accept() => {
                    let Ok((stream, peer)) = accepted else { return };
                    let store = Arc::clone(&self.store);
                    let tls = Arc::clone(&self.tls);
                    let shutdown_rx = shutdown.clone();
                    tokio::spawn(async move {
                        let _ = handle_connection(stream, peer, store, tls, shutdown_rx).await;
                    });
                }
            }
        }
    }
}

async fn handle_connection(
    stream: TcpStream,
    peer: SocketAddr,
    store: Arc<SessionStore>,
    tls: Arc<TlsEngine>,
    shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    stream.set_nodelay(true).ok();
    let peer_ip = peer.ip().to_string();
    match negotiate_plain_head(stream, &peer_ip).await {
        Ok(Flow::Plain(mut pair)) => {
            // Keep-alive loop over plain proxy requests (HTTP + HTTPS abs-form).
            let mut shutdown = shutdown;
            while !*shutdown.borrow() {
                match serve_plain_proxy_round(&mut pair, &store).await {
                    Ok(true) => continue,
                    Ok(false) | Err(_) => break,
                }
            }
            Ok(())
        }
        Ok(Flow::Tunnel(tunnel)) => {
            serve_tunnel(tunnel, &store, &tls).await;
            Ok(())
        }
        Ok(Flow::NonProxyTraffic) => Ok(()),
        Err(err) => Err(err),
    }
}

enum Flow {
    /// Plain proxy traffic ready for a keep-alive request loop.
    Plain(IoPair),
    /// A CONNECT tunnel awaiting interception.
    Tunnel(Tunnel),
    /// Bytes that do not look like proxy HTTP (scans, non-HTTP protocols...).
    NonProxyTraffic,
}

struct IoPair {
    client: TcpStream,
    buffered: Vec<u8>,
    /// The first request head already parsed during negotiation (plain flow).
    pending: Option<RequestHead>,
}

struct Tunnel {
    client: TcpStream,
    authority: String,
    buffered: Vec<u8>,
}

/// Reads the first request head and decides the connection flow.
async fn negotiate_plain_head(mut stream: TcpStream, peer: &str) -> io::Result<Flow> {
    let mut buffered = Vec::new();
    let head = read_message_head(&mut stream, &mut buffered, false).await?;
    let head = match head {
        Some(head) => head,
        None => return Ok(Flow::NonProxyTraffic), // EOF without a head
    };
    let head = match head {
        Ok(head) => head,
        Err(_) => {
            note_abnormal(peer);
            return Ok(Flow::NonProxyTraffic);
        }
    };
    if head.method == "CONNECT" {
        let authority = head.target.clone();
        stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        return Ok(Flow::Tunnel(Tunnel { client: stream, authority, buffered }));
    }
    Ok(Flow::Plain(IoPair { client: stream, buffered, pending: Some(head) }))
}

/// Tunnel serving: TLS-terminate the client, forward decrypted HTTP to the
/// upstream server over TLS, record every exchange.
async fn serve_tunnel(tunnel: Tunnel, store: &Arc<SessionStore>, tls: &Arc<TlsEngine>) {
    // Fixed leaf resolver: the tunnel authority is already known, so the TLS
    // handshake must not depend on the client sending SNI (rustls clients omit
    // SNI for bare-IP connections).
    struct FixedLeafResolver(Arc<rustls::sign::CertifiedKey>);
    impl std::fmt::Debug for FixedLeafResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FixedLeafResolver")
        }
    }
    impl rustls::server::ResolvesServerCert for FixedLeafResolver {
        fn resolve(&self, _hello: rustls::server::ClientHello) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    let (host, port) = split_authority(&tunnel.authority);
    // CONNECT authorities almost always carry an explicit port, but a bare
    // host must not produce a port-0 connect.
    let port = if port == 0 { 443 } else { port };
    let started = Instant::now();
    let leaf = match tls.authority().leaf_for(&host) {
        Ok(leaf) => leaf,
        Err(_) => return,
    };
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedLeafResolver(leaf)));
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let mut client_tls = match acceptor.accept(tunnel.client).await {
        Ok(accepted) => accepted,
        Err(_) => {
            record_tls_failure(
                store,
                Scheme::Https,
                &host,
                port,
                started,
                "handshake-rejected",
                "client rejected the interception certificate (possible SSL pinning or untrusted CA)",
            );
            return;
        }
    };
    // HTTP/2 clients get a full h2 stream-multiplexed interception path.
    if client_tls.get_ref().1.alpn_protocol() == Some(b"h2") {
        crate::proxy_h2::serve_h2_connection(client_tls, host.clone(), port, Arc::clone(store), Arc::clone(tls)).await;
        return;
    }
    let mut upstream_tls = match connect_upstream_tls(&host, port, tls).await {
        Ok(upstream) => upstream,
        Err(error) => {
            record_upstream_error(store, Scheme::Https, &host, port, started, &error);
            return;
        }
    };
    let mut buffered = tunnel.buffered;
    loop {
        match serve_decrypted_round(&mut client_tls, &mut upstream_tls, &buffered.clone(), &host, port, store).await {
            Ok((true, next_buffer)) => buffered = next_buffer,
            Ok((false, _)) | Err(_) => break,
        }
    }
}

/// Plain proxy: one request/response round; the client may keep-alive.
async fn serve_plain_proxy_round(pair: &mut IoPair, store: &Arc<SessionStore>) -> io::Result<bool> {
    let started = Instant::now();
    let started_ms = unix_ms();
    let head = match pair.pending.take() {
        Some(head) => Some(Ok(head)),
        None => {
            match tokio::time::timeout(CLIENT_IDLE_TIMEOUT, read_message_head(&mut pair.client, &mut pair.buffered, false))
                .await
            {
                Ok(Ok(head)) => head,
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(false), // idle timeout: close politely
            }
        }
    };
    let head = match head {
        Some(Ok(head)) => head,
        Some(Err(_)) => return Ok(false), // not parseable: end this connection
        None => return Ok(false),         // client closed
    };

    // Absolute-form gives the target inline; origin-form uses the Host header.
    // A missing port falls back to the scheme default (plain proxy: 80/443).
    let (host, port, forward_path) =
        resolve_plain_target(&head.target, head.header("host").unwrap_or_default())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing authority"))?;
    // Plain proxy only speaks plain HTTP upstream; https:// absolute targets
    // without a CONNECT tunnel are rare (HTTP/1.0 style) and are forwarded
    // opaquely without capture.
    if head.target.starts_with("https://") {
        return forward_opaque(&mut pair.client, &host, port).await;
    }

    let framing = request_framing(&head).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let request_body = read_body(&mut pair.client, framing, &mut pair.buffered).await?;

    let scheme = Scheme::Http;
    let mut exchange = new_exchange(scheme, &host, port, &head, &request_body, started_ms);
    // Record the normalized origin-form path, not the absolute-form target.
    exchange.request.path = forward_path.clone();
    let exchange_id = store.begin(exchange.clone());

    let mut upstream = match TcpStream::connect((host.as_str(), port)).await {
        Ok(stream) => stream,
        Err(error) => {
            // Surface the real OS error; it goes to the host log via stderr.
            eprintln!("[dbx-capture] upstream connect {host}:{port} failed: {error}");
            finish_upstream_error(store, exchange, exchange_id, &request_body, started, classify_connect_error(&error));
            let _ = write_simple_error(&mut pair.client, 502, "upstream connect failed").await;
            return Ok(false);
        }
    };
    upstream.set_nodelay(true).ok();
    let keep = exchange_round(
        &mut pair.client,
        &mut upstream,
        &head,
        &forward_path,
        &request_body,
        exchange,
        exchange_id,
        started,
        store,
    )
    .await;
    keep
}

/// One request/response round over an already-decrypted tunnel: both sides
/// are TLS streams; the authority is known from the CONNECT target.
async fn serve_decrypted_round<C, U>(
    client: &mut C,
    upstream: &mut U,
    buffered: &[u8],
    host: &str,
    port: u16,
    store: &Arc<SessionStore>,
) -> io::Result<(bool, Vec<u8>)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let started = Instant::now();
    let started_ms = unix_ms();
    let mut buffer = buffered.to_vec();
    let head = match tokio::time::timeout(CLIENT_IDLE_TIMEOUT, read_message_head(&mut *client, &mut buffer, false)).await {
        Ok(Ok(head)) => head,
        Ok(Err(err)) => return Err(err),
        Err(_) => return Ok((false, buffer)), // idle timeout
    };
    let head = match head {
        Some(Ok(head)) => head,
        Some(Err(_)) => return Ok((false, buffer)),
        None => return Ok((false, buffer)), // client closed
    };
    let framing = request_framing(&head).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let request_body = read_body(&mut *client, framing, &mut buffer).await?;

    let mut exchange = new_exchange(Scheme::Https, host, port, &head, &request_body, started_ms);
    let exchange_id = store.begin(exchange.clone());
    let keep = exchange_round(
        client,
        upstream,
        &head,
        &head.target,
        &request_body,
        exchange,
        exchange_id,
        started,
        store,
    )
    .await?;
    Ok((keep, buffer))
}

/// Shared request-forward / response-capture / response-forward logic.
async fn exchange_round<C, U>(
    client: &mut C,
    upstream: &mut U,
    head: &RequestHead,
    forward_path: &str,
    request_body: &[u8],
    mut exchange: Exchange,
    exchange_id: u64,
    started: Instant,
    store: &Arc<SessionStore>,
) -> io::Result<bool>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    // Rewrite and forward the request head with forced-close semantics so a
    // single buffered request/response pair per upstream connection suffices.
    // Protocol upgrades (WebSocket) must keep their Connection header and
    // stay on the connection after the switch.
    let upgrade = head.is_upgrade();
    let forward_head = build_forward_head(
        &head.method,
        forward_path,
        &head.block.headers,
        request_body.len(),
        &authority_string(&exchange.host, exchange.port),
        upgrade,
    );
    upstream.write_all(forward_head.as_bytes()).await?;
    if !request_body.is_empty() {
        upstream.write_all(request_body).await?;
    }

    // Response side.
    let mut upstream_buffered = Vec::new();
    let response_head = match read_response_head(&mut *upstream, &mut upstream_buffered).await {
        Ok(Some(Ok(head))) => head,
        _ => {
            finish_upstream_error(store, exchange, exchange_id, request_body, started, UpstreamError::ReadFailure);
            let _ = write_simple_error(client, 502, "upstream closed or unparseable response").await;
            return Ok(false);
        }
    };

    let framing = match response_framing(&head.method, &response_head) {
        Ok(framing) => framing,
        Err(_) => {
            finish_upstream_error(store, exchange, exchange_id, request_body, started, UpstreamError::ReadFailure);
            let _ = write_simple_error(client, 502, "unsupported response framing").await;
            return Ok(false);
        }
    };
    let raw_body = read_body(&mut *upstream, framing, &mut upstream_buffered).await?;

    // WebSocket upgrade: record the 101, forward it unchanged, then relay
    // frames transparently while recording direction/opcodes/previews.
    if response_head.status == 101 && head.is_upgrade() {
        exchange.protocol = Protocol::WebSocket;
        let response_message = build_message("", "Switching Protocols", 101, &response_head.block.headers, &[], false);
        exchange.id = exchange_id;
        exchange.response = ResponseOutcome::Response(response_message);
        exchange.elapsed_ms = started.elapsed().as_millis() as u64;
        store.update(exchange, Some(request_body.to_vec()), None);
        let mut forward = format!("HTTP/1.1 101 Switching Protocols\r\n");
        for (name, value) in &response_head.block.headers {
            forward.push_str(&format!("{name}: {value}\r\n"));
        }
        forward.push_str("\r\n");
        client.write_all(forward.as_bytes()).await?;
        crate::ws::relay_websocket(client, upstream, Arc::clone(store), exchange_id).await?;
        return Ok(false);
    }
    let raw_len = raw_body.len() as u64;

    // Map Local interception (response-body replacement).
    let map_local_rule = store.match_map_local(&exchange.host, &head.target);
    let (forward_body, map_local) = match &map_local_rule {
        Some(rule) => match std::fs::read(&rule.file_path) {
            Ok(bytes) => (bytes, true),
            Err(_) => (raw_body.clone(), false), // fall back to the original body
        },
        None => (raw_body.clone(), false),
    };

    // Record the exchange with the decoded body for display; forward raw bytes.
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
    exchange.flags.streamed = raw_len > BODY_RETAIN_LIMIT as u64 || !retained;
    store.update(
        exchange,
        Some(request_body.to_vec()),
        if retained { Some(decoded_body) } else { None },
    );

    // Forward the response to the client, fixing framing for keep-alive safety.
    let mut forward = format!("HTTP/1.1 {} {}\r\n", response_head.status, status_text(response_head.status));
    for (name, value) in &response_head.block.headers {
        if name.eq_ignore_ascii_case("transfer-encoding") || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        forward.push_str(&format!("{name}: {value}\r\n"));
    }
    if framing != BodyFraming::Empty {
        forward.push_str(&format!("Content-Length: {}\r\n", forward_body.len()));
    }
    let client_close = response_head.wants_close() || head.wants_close();
    if client_close {
        forward.push_str("Connection: close\r\n");
    }
    forward.push_str("\r\n");
    client.write_all(forward.as_bytes()).await?;
    if framing != BodyFraming::Empty && !forward_body.is_empty() {
        client.write_all(&forward_body).await?;
    }
    Ok(!client_close)
}

/// Builds the rewritten HTTP/1.1 request head sent upstream: keeps all
/// headers except proxy hop-by-hop ones (connection rewritten unless it is a
/// protocol upgrade), guarantees a Host header and Content-Length for bodies.
pub(crate) fn build_forward_head(
    method: &str,
    target: &str,
    headers: &[(String, String)],
    request_body_len: usize,
    authority: &str,
    upgrade: bool,
) -> String {
    let mut forward = format!("{method} {target} HTTP/1.1\r\n");
    let mut has_host = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("proxy-connection") || (!upgrade && name.eq_ignore_ascii_case("connection")) {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        forward.push_str(&format!("{name}: {value}\r\n"));
    }
    if !has_host {
        forward.push_str(&format!("Host: {authority}\r\n"));
    }
    if request_body_len > 0 {
        forward.push_str(&format!("Content-Length: {request_body_len}\r\n"));
    }
    if !upgrade {
        forward.push_str("Connection: close\r\n");
    }
    forward.push_str("\r\n");
    forward
}

/// Opaque pass-through for `https://` absolute-form requests without CONNECT:
/// no interception, no capture (documented MVP limitation).
async fn forward_opaque(client: &mut TcpStream, host: &str, port: u16) -> io::Result<bool> {
    match TcpStream::connect((host, port)).await {
        Ok(mut upstream) => {
            let _ = tokio::io::copy_bidirectional(client, &mut upstream).await;
            Ok(false)
        }
        Err(_) => {
            let _ = write_simple_error(client, 502, "upstream connect failed").await;
            Ok(false)
        }
    }
}

pub(crate) fn new_exchange(scheme: Scheme, host: &str, port: u16, head: &RequestHead, request_body: &[u8], started_ms: u64) -> Exchange {
    Exchange {
        id: 0,
        scheme,
        protocol: Protocol::Http1,
        host: host.to_string(),
        port,
        app: None,
        request: build_message(&head.method, &head.target, 0, &head.block.headers, request_body, false),
        response: ResponseOutcome::Pending,
        started_at_ms: started_ms,
        elapsed_ms: 0,
        flags: Flags::default(),
        ws_frames: Vec::new(),
    }
}

pub(crate) fn finish_upstream_error(
    store: &Arc<SessionStore>,
    mut exchange: Exchange,
    id: u64,
    request_body: &[u8],
    started: Instant,
    error: UpstreamError,
) {
    exchange.id = id;
    exchange.response = ResponseOutcome::UpstreamError(error);
    exchange.elapsed_ms = started.elapsed().as_millis() as u64;
    store.update(exchange, Some(request_body.to_vec()), None);
}

async fn write_simple_error<S: AsyncWrite + Unpin>(stream: &mut S, status: u16, message: &str) -> io::Result<()> {
    let body = format!("dbx-capture: {message}");
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        status_text(status),
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    Ok(())
}

/// Reads bytes until a full head is available; surplus stays in `buffer`.
/// `Ok(None)` = clean EOF before any bytes; `Some(Err(()))` = unparseable.
/// `response` selects response-head parsing (upstream) vs request-head parsing.
async fn read_message_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    response: bool,
) -> io::Result<Option<Result<RequestHead, ()>>> {
    read_message_head_inner(stream, buffer, response).await.map(|option| {
        option.map(|parsed| {
            parsed.map(|message| match message {
                MessageHead::Request(request) => request,
                MessageHead::Response(_) => unreachable!("request branch"),
            })
        })
    })
}

/// Reads a response head; converts the internal enum to a `ResponseHead`.
pub(crate) async fn read_response_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
) -> io::Result<Option<Result<ResponseHead, ()>>> {
    read_message_head_inner(stream, buffer, true).await.map(|option| {
        option.map(|parsed| {
            parsed.map(|message| match message {
                MessageHead::Response(response) => response,
                MessageHead::Request(_) => unreachable!("response branch"),
            })
        })
    })
}

enum MessageHead {
    Request(RequestHead),
    Response(ResponseHead),
}

async fn read_message_head_inner<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut Vec<u8>,
    response: bool,
) -> io::Result<Option<Result<MessageHead, ()>>> {
    loop {
        if let Some(end) = find_head_end(buffer) {
            let surplus = buffer[end + 4..].to_vec();
            buffer.truncate(end + 4);
            let parsed = if response {
                match crate::proto::http1::parse_response_head(buffer) {
                    Ok(Some(head)) => Ok(MessageHead::Response(head)),
                    _ => Err(()),
                }
            } else {
                match crate::proto::http1::parse_request_head(buffer) {
                    Ok(Some(head)) => Ok(MessageHead::Request(head)),
                    _ => Err(()),
                }
            };
            buffer.clear();
            buffer.extend_from_slice(&surplus);
            return Ok(Some(parsed));
        }
        if buffer.len() > 128 * 1024 {
            return Ok(Some(Err(())));
        }
        let mut chunk = [0u8; 8192];
        match stream.read(&mut chunk).await {
            Ok(0) => {
                return Ok(if buffer.is_empty() { None } else { Some(Err(())) });
            }
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(err) => return Err(err),
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    (0..=buf.len() - 4).find(|&i| &buf[i..i + 4] == b"\r\n\r\n")
}

/// Reads a body per framing, capped. `buffer` may already hold body bytes
/// (surplus after the head); leftover bytes beyond the body stay in `buffer`.
/// Empty framing yields an empty Vec.
pub(crate) async fn read_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    framing: BodyFraming,
    buffer: &mut Vec<u8>,
) -> io::Result<Vec<u8>> {
    let mut out = std::mem::take(buffer);
    match framing {
        BodyFraming::Empty => {
            // Everything buffered belongs to the next message on the wire.
            out.clear();
            *buffer = out;
            return Ok(Vec::new());
        }
        BodyFraming::ContentLength(n) => {
            if n > MAX_BUFFERED_BODY {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "body too large"));
            }
            let n = n as usize;
            if out.len() > n {
                let rest = out.split_off(n);
                *buffer = rest;
            } else if out.len() < n {
                let already = out.len();
                out.resize(n, 0);
                stream.read_exact(&mut out[already..]).await?;
            }
        }
        BodyFraming::Chunked => loop {
            if let Ok((decoded, consumed)) = crate::proto::transfer::decode_chunked(&out) {
                let rest = out[consumed..].to_vec();
                *buffer = rest;
                return Ok(decoded);
            }
            let mut chunk = [0u8; 8192];
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated chunked body"));
            }
            out.extend_from_slice(&chunk[..n]);
            if out.len() as u64 > MAX_BUFFERED_BODY {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunked body too large"));
            }
        },
        BodyFraming::UntilClose => {
            let mut chunk = [0u8; 8192];
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
                if out.len() as u64 > MAX_BUFFERED_BODY {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "body too large"));
                }
            }
        }
    }
    Ok(out)
}

pub(crate) fn build_message(
    method: &str,
    path: &str,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
    body_decoded: bool,
) -> Message {
    let preview_len = body.len().min(BODY_PREVIEW_LIMIT);
    Message {
        method: method.to_string(),
        path: path.to_string(),
        status,
        headers: headers.to_vec(),
        body_preview: body[..preview_len].to_vec(),
        body_total_len: body.len() as u64,
        body_truncated: body.len() > BODY_PREVIEW_LIMIT,
        body_decoded,
    }
}

fn note_abnormal(_peer: &str) {
    ABNORMAL_CONNECTIONS.fetch_add(1, Ordering::Relaxed);
}

fn record_tls_failure(
    store: &SessionStore,
    scheme: Scheme,
    host: &str,
    port: u16,
    started: Instant,
    reason: &str,
    detail: &str,
) {
    let exchange = Exchange {
        id: 0,
        scheme,
        protocol: Protocol::Http1,
        host: host.to_string(),
        port,
        app: None,
        request: empty_request(host),
        response: ResponseOutcome::TlsFailed(TlsFailure {
            reason: reason.to_string(),
            detail: detail.to_string(),
        }),
        started_at_ms: unix_ms(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        flags: Flags::default(),
        ws_frames: Vec::new(),
    };
    store.begin(exchange);
}

fn record_upstream_error(
    store: &SessionStore,
    scheme: Scheme,
    host: &str,
    port: u16,
    started: Instant,
    error: &UpstreamError,
) {
    let exchange = Exchange {
        id: 0,
        scheme,
        protocol: Protocol::Http1,
        host: host.to_string(),
        port,
        app: None,
        request: empty_request(host),
        response: ResponseOutcome::UpstreamError(error.clone()),
        started_at_ms: unix_ms(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        flags: Flags::default(),
        ws_frames: Vec::new(),
    };
    store.begin(exchange);
}

fn empty_request(host: &str) -> Message {
    Message {
        method: String::new(),
        path: format!("(tunnel to {host})"),
        status: 0,
        headers: vec![],
        body_preview: vec![],
        body_total_len: 0,
        body_truncated: false,
        body_decoded: false,
    }
}

fn classify_connect_error(error: &io::Error) -> UpstreamError {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => UpstreamError::ConnectRefused,
        io::ErrorKind::TimedOut => UpstreamError::ConnectTimeout,
        _ => {
            let text = error.to_string();
            if text.contains("resolve") || text.contains("lookup") {
                UpstreamError::DnsFailure
            } else {
                UpstreamError::ConnectRefused
            }
        }
    }
}

pub(crate) async fn connect_upstream_tls(
    host: &str,
    port: u16,
    tls: &Arc<TlsEngine>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, UpstreamError> {
    let stream = TcpStream::connect((host, port)).await.map_err(|e| classify_connect_error(&e))?;
    stream.set_nodelay(true).ok();
    let server_name =
        rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|_| UpstreamError::DnsFailure)?;
    tls.connector()
        .connect(server_name, stream)
        .await
        .map_err(|_| UpstreamError::TlsFailure)
}

fn strip_scheme_authority(target: &str) -> String {
    let rest = match target.split_once("://") {
        Some((_, rest)) => rest,
        None => return target.to_string(),
    };
    match rest.find('/') {
        Some(index) => rest[index..].to_string(),
        None => "/".to_string(),
    }
}

/// Resolves the plain-proxy target: absolute-form target or origin-form Host
/// header into `(host, port, forward_path)`. A missing port falls back to the
/// scheme default (80 for http, 443 for https) — real-world URLs almost never
/// carry an explicit port and connecting with port 0 fails instantly.
pub(crate) fn resolve_plain_target(target: &str, host_header: &str) -> Option<(String, u16, String)> {
    if target.starts_with("http://") || target.starts_with("https://") {
        let rest = target.split_once("://").map(|(_, rest)| rest).unwrap_or(target);
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.is_empty() {
            return None;
        }
        let (host, port) = split_authority(authority);
        let default_port: u16 = if target.starts_with("https://") { 443 } else { 80 };
        let port = if port == 0 { default_port } else { port };
        Some((host, port, strip_scheme_authority(target)))
    } else {
        let host_header = host_header.trim();
        if host_header.is_empty() {
            return None;
        }
        let (host, port) = split_authority(host_header);
        let port = if port == 0 { 80 } else { port };
        Some((host, port, target.to_string()))
    }
}

/// `host:port` → `(host, port)`; port 0 means "use the scheme default".
pub fn split_authority(authority: &str) -> (String, u16) {
    let authority = authority.trim();
    if authority.starts_with('[') {
        if let Some(end) = authority.find(']') {
            let host = authority[1..end].to_string();
            let port = authority[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(0);
            return (host, port);
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            (host.to_string(), port.parse().unwrap_or(0))
        }
        _ => (authority.to_string(), 0),
    }
}

pub(crate) fn authority_string(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else if port == 0 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        101 => "Switching Protocols",
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

pub(crate) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_plain_target_applies_scheme_default_ports() {
        // Absolute-form without an explicit port — the common real-world shape.
        let (host, port, path) = resolve_plain_target("http://www.baidu.com/s?wd=x", "").expect("http target");
        assert_eq!((host.as_str(), port, path.as_str()), ("www.baidu.com", 80, "/s?wd=x"));
        let (host, port, path) = resolve_plain_target("https://example.com/", "").expect("https target");
        assert_eq!((host.as_str(), port, path.as_str()), ("example.com", 443, "/"));
        // Explicit ports are kept.
        let (host, port, _) = resolve_plain_target("http://127.0.0.1:45123/hello", "").expect("explicit port");
        assert_eq!((host.as_str(), port), ("127.0.0.1", 45123));
        // Origin-form uses the Host header.
        let (host, port, path) = resolve_plain_target("/api/data", "api.example.com:8443").expect("origin form");
        assert_eq!((host.as_str(), port, path.as_str()), ("api.example.com", 8443, "/api/data"));
        let (host, port, _) = resolve_plain_target("/", "only-host.example").expect("origin form no port");
        assert_eq!((host.as_str(), port), ("only-host.example", 80));
        // IPv6 literal hosts.
        let (_, port, _) = resolve_plain_target("http://[::1]:8080/x", "").expect("ipv6 literal");
        assert_eq!(port, 8080);
        // No authority at all is rejected.
        assert!(resolve_plain_target("http://", "").is_none());
        assert!(resolve_plain_target("/", "").is_none());
    }
}
