//! End-to-end integration tests: a real HTTPS upstream server, the MITM proxy
//! and a client trusting the plugin CA, asserting the full capture chain.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::certs::CertAuthority;
use crate::model::{Protocol, ResponseOutcome, Scheme, WsDirection};
use crate::proxy::ProxyServer;
use crate::session::SessionStore;
use crate::tls::TlsEngine;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("dbx-capture-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Reads one HTTP/1.1 request (head + Content-Length body) from `stream`.
async fn read_http_request<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut buf: Vec<u8> = Vec::new();
    let head_end = loop {
        if let Some(position) = find_double_crlf(&buf) {
            break position;
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head_text = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let content_length = head_text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    let mut total = head_end + 4 + content_length;
    while buf.len() < total {
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let _ = total;
    total = buf.len();
    Some(buf[..total].to_vec())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    (0..=buf.len() - 4).find(|&i| &buf[i..i + 4] == b"\r\n\r\n")
}

/// Starts an HTTPS upstream answering `GET /hello` with a JSON body.
async fn spawn_upstream(authority: &Arc<CertAuthority>) -> (u16, std::net::SocketAddr) {
    struct FixedResolver(Arc<rustls::sign::CertifiedKey>);
    impl std::fmt::Debug for FixedResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("FixedResolver")
        }
    }
    impl rustls::server::ResolvesServerCert for FixedResolver {
        fn resolve(&self, _hello: rustls::server::ClientHello) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("upstream bind");
    let addr = listener.local_addr().unwrap();
    let leaf = authority.leaf_for("127.0.0.1").expect("leaf for 127.0.0.1");
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedResolver(leaf)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else { return };
                if read_http_request(&mut tls).await.is_none() {
                    return;
                }
                let body = br#"{"hello":"world"}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.write_all(body).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    let port = addr.port();
    (port, addr)
}

/// A client TLS config trusting only the plugin CA.
fn client_config_trusting(trust_pem: &str) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut trust_pem.as_bytes()) {
        roots.add(cert.expect("client root")).expect("add root");
    }
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Same as [`client_config_trusting`] but advertises ALPN protocols.
fn client_config_trusting_alpn(trust_pem: &str, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut config = client_config_trusting(trust_pem);
    Arc::get_mut(&mut config).expect("fresh config").alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config
}

#[tokio::test]
async fn https_tunnel_is_intercepted_and_recorded() {
    let dir = temp_dir("tunnel");
    let authority = Arc::new(CertAuthority::load_or_create(&dir).expect("authority"));
    let tls = Arc::new(TlsEngine::new(Arc::clone(&authority), &[authority.ca_cert_pem()]).expect("tls engine"));
    let (upstream_port, _upstream_addr) = spawn_upstream(&authority).await;

    let store = Arc::new(SessionStore::new(100));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let proxy = ProxyServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&store),
        Arc::clone(&tls),
        shutdown_rx,
    )
    .await
    .expect("proxy bind");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(proxy.run());

    // Client → proxy: CONNECT, then TLS with our CA, then HTTP request.
    let mut client = TcpStream::connect(proxy_addr).await.expect("connect to proxy");
    let connect = format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: localhost:{upstream_port}\r\n\r\n");
    client.write_all(connect.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = client.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("200 Connection established"));

    let client_config = client_config_trusting(&authority.ca_cert_pem());
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let mut tls_client = connector.connect(server_name, client).await.expect("client TLS handshake");

    tls_client
        .write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let _ = tls_client.read_to_end(&mut response).await; // EOF without close_notify is fine here
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("200 OK"), "response: {text}");
    assert!(text.contains("{\"hello\":\"world\"}"), "response: {text}");

    // The proxy must have recorded the exchange.
    for _ in 0..50 {
        let sessions = store.list();
        if sessions.iter().any(|exchange| {
            exchange.host == "127.0.0.1"
                && exchange.scheme == Scheme::Https
                && matches!(&exchange.response, ResponseOutcome::Response(message) if message.status == 200)
        }) {
            let exchange = sessions
                .iter()
                .find(|exchange| exchange.host == "127.0.0.1")
                .expect("recorded exchange");
            let ResponseOutcome::Response(message) = &exchange.response else {
                panic!("expected a response");
            };
            assert_eq!(message.body_preview, br#"{"hello":"world"}"#.to_vec());
            assert_eq!(message.body_total_len, 17);
            let _ = shutdown_tx.send(true);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = shutdown_tx.send(true);
    panic!("exchange for localhost was not recorded");
}

#[tokio::test]
async fn plain_proxy_round_is_recorded() {
    // Plain HTTP upstream (no TLS).
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let upstream_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else { return };
        let _ = read_http_request(&mut stream).await;
        let body = b"plain text body";
        let _ = stream
            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len()).as_bytes())
            .await;
        let _ = stream.write_all(body).await;
    });

    let dir = temp_dir("plain");
    let authority = Arc::new(CertAuthority::load_or_create(&dir).expect("authority"));
    let tls = Arc::new(TlsEngine::new(Arc::clone(&authority), &[authority.ca_cert_pem()]).expect("tls engine"));
    let store = Arc::new(SessionStore::new(100));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let proxy = ProxyServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&store), tls, shutdown_rx)
        .await
        .expect("proxy bind");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(proxy.run());

    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let request =
        format!("GET http://{}:{}/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", upstream_addr.ip(), upstream_addr.port());
    client.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    let text = String::from_utf8_lossy(&response);
    assert!(text.contains("plain text body"), "response: {text}");

    for _ in 0..50 {
        let found = store.list().iter().any(|exchange| {
            exchange.host == "127.0.0.1"
                && matches!(&exchange.response, ResponseOutcome::Response(message) if message.status == 200)
        });
        if found {
            let _ = shutdown_tx.send(true);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = shutdown_tx.send(true);
    panic!("plain exchange was not recorded");
}

#[tokio::test]
async fn pinned_client_produces_tls_failed_session() {
    let dir = temp_dir("pin");
    let authority = Arc::new(CertAuthority::load_or_create(&dir).expect("authority"));
    let tls = Arc::new(TlsEngine::new(Arc::clone(&authority), &[authority.ca_cert_pem()]).expect("tls engine"));
    let (upstream_port, _) = spawn_upstream(&authority).await;

    let store = Arc::new(SessionStore::new(100));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let proxy = ProxyServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&store), tls, shutdown_rx)
        .await
        .expect("proxy bind");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(proxy.run());

    // Client that does NOT trust the interception CA → handshake must fail.
    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let connect = format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    client.write_all(connect.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let _ = client.read(&mut buf).await.unwrap();

    // Trust public roots only → our leaf is untrusted → rejected.
    let client_config = client_config_trusting("");
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let handshake = connector.connect(server_name, client).await;
    assert!(handshake.is_err(), "pinning client must reject the interception certificate");

    for _ in 0..50 {
        let sessions = store.list();
        if sessions
            .iter()
            .any(|exchange| matches!(&exchange.response, ResponseOutcome::TlsFailed(failure) if failure.reason == "handshake-rejected"))
        {
            let _ = shutdown_tx.send(true);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = shutdown_tx.send(true);
    panic!("tls_failed session was not recorded");
}

#[tokio::test]
async fn websocket_upgrade_is_relayed_and_recorded() {
    let dir = temp_dir("ws");
    let authority = Arc::new(CertAuthority::load_or_create(&dir).expect("authority"));
    let tls = Arc::new(TlsEngine::new(Arc::clone(&authority), &[authority.ca_cert_pem()]).expect("tls engine"));

    // TLS echo WebSocket upstream: replies 101 then echoes every frame back.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("ws upstream bind");
    let upstream_port = listener.local_addr().unwrap().port();
    let leaf = authority.leaf_for("127.0.0.1").expect("leaf");
    struct EchoResolver(Arc<rustls::sign::CertifiedKey>);
    impl std::fmt::Debug for EchoResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("EchoResolver")
        }
    }
    impl rustls::server::ResolvesServerCert for EchoResolver {
        fn resolve(&self, _hello: rustls::server::ClientHello) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(EchoResolver(leaf)));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else { return };
                let _ = crate::proxy_integration_tests::read_http_request(&mut tls).await;
                let _ = tls
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
                    .await;
                let (mut reader, mut writer) = tokio::io::split(tls);
                loop {
                    match crate::ws::relay_frame(&mut reader, &mut writer, WsDirection::ServerToClient, false).await {
                        Ok(Some(_)) => continue,
                        _ => return,
                    }
                }
            });
        }
    });

    let store = Arc::new(SessionStore::new(100));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let proxy = ProxyServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&store),
        Arc::clone(&tls),
        shutdown_rx,
    )
    .await
    .expect("proxy bind");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(proxy.run());

    // Client: CONNECT → TLS → WebSocket upgrade → masked echo → close.
    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let connect = format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    client.write_all(connect.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = client.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("200 Connection established"));

    let client_config = client_config_trusting(&authority.ca_cert_pem());
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let mut tls_client = connector.connect(server_name, client).await.expect("client TLS");

    tls_client
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    let mut response = Vec::new();
    // Read exactly the 101 head.
    loop {
        let mut chunk = [0u8; 256];
        let n = tls_client.read(&mut chunk).await.unwrap();
        response.extend_from_slice(&chunk[..n]);
        if find_double_crlf(&response).is_some() {
            break;
        }
    }
    let head = String::from_utf8_lossy(&response);
    assert!(head.contains("101 Switching Protocols"), "upgrade response: {head}");

    // Send a masked text frame; the echo returns the same bytes.
    let key = [0x11, 0x22, 0x33, 0x44];
    let payload = b"hello ws";
    let mut frame = vec![0x81u8, 0x80 | payload.len() as u8];
    frame.extend_from_slice(&key);
    frame.extend(payload.iter().zip(key.iter().cycle()).map(|(p, k)| p ^ k));
    tls_client.write_all(&frame).await.unwrap();
    let mut echo = [0u8; 64];
    let n = tls_client.read(&mut echo).await.unwrap();
    assert_eq!(&echo[..n], &frame, "echo must match the sent frame");

    // Close: masked close frame.
    let close = vec![0x88u8, 0x80, 4, 0, 0, 0, 0];
    tls_client.write_all(&close).await.unwrap();
    let _ = tls_client.shutdown().await;

    // Assert the recorded exchange: protocol websocket, 101, frames both ways.
    for _ in 0..50 {
        let sessions = store.list();
        if let Some(exchange) = sessions
            .iter()
            .find(|exchange| exchange.protocol == Protocol::WebSocket && exchange.ws_frames.len() >= 2)
        {
            let ResponseOutcome::Response(message) = &exchange.response else {
                panic!("expected 101 response");
            };
            assert_eq!(message.status, 101);
            assert_eq!(exchange.request.path, "/ws");
            let c2s = exchange
                .ws_frames
                .iter()
                .find(|frame| frame.direction == WsDirection::ClientToServer && frame.opcode == 1)
                .expect("recorded client text frame");
            assert_eq!(c2s.payload_preview, b"hello ws");
            assert!(
                exchange.ws_frames.iter().any(|frame| frame.direction == WsDirection::ServerToClient),
                "server echo frame recorded"
            );
            let _ = shutdown_tx.send(true);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = shutdown_tx.send(true);
    panic!("websocket exchange was not recorded with frames");
}

#[tokio::test]
async fn h2_stream_is_intercepted_and_recorded() {
    let dir = temp_dir("h2");
    let authority = Arc::new(CertAuthority::load_or_create(&dir).expect("authority"));
    let tls = Arc::new(TlsEngine::new(Arc::clone(&authority), &[authority.ca_cert_pem()]).expect("tls engine"));
    let (upstream_port, _) = spawn_upstream(&authority).await;

    let store = Arc::new(SessionStore::new(100));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let proxy = ProxyServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&store),
        Arc::clone(&tls),
        shutdown_rx,
    )
    .await
    .expect("proxy bind");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(proxy.run());

    // Client: CONNECT → TLS with ALPN h2 → h2 request/response.
    let mut client = TcpStream::connect(proxy_addr).await.expect("connect");
    let connect = format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: localhost\r\n\r\n");
    client.write_all(connect.as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = client.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).contains("200 Connection established"));

    let client_config = client_config_trusting_alpn(&authority.ca_cert_pem(), &[b"h2"]);
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let tls_client = connector.connect(server_name, client).await.expect("client TLS");
    assert_eq!(tls_client.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (mut send_request, connection) = h2::client::handshake(tls_client).await.expect("h2 handshake");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("GET")
        .uri(format!("https://127.0.0.1:{upstream_port}/hello"))
        .body(())
        .expect("request");
    let (response, _stream) = send_request.send_request(request, true).expect("send h2 request");
    let response = response.await.expect("h2 response");
    assert_eq!(response.status(), 200);

    let mut collected = Vec::new();
    let mut body = response.into_body();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.expect("body chunk");
        let _ = body.flow_control().release_capacity(chunk.len());
        collected.extend_from_slice(&chunk);
    }
    assert_eq!(collected, br#"{"hello":"world"}"#.to_vec());

    // The exchange must be recorded as protocol h2.
    for _ in 0..50 {
        let sessions = store.list();
        if let Some(exchange) = sessions
            .iter()
            .find(|exchange| exchange.protocol == Protocol::H2 && exchange.host == "127.0.0.1")
        {
            let ResponseOutcome::Response(message) = &exchange.response else {
                panic!("expected a response");
            };
            assert_eq!(message.status, 200);
            assert_eq!(exchange.request.path, "/hello");
            assert_eq!(message.body_preview, br#"{"hello":"world"}"#.to_vec());
            let _ = shutdown_tx.send(true);
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = shutdown_tx.send(true);
    panic!("h2 exchange was not recorded");
}

#[tokio::test]
async fn flood_of_ten_thousand_requests_stays_bounded() {
    let dir = temp_dir("flood");
    let authority = Arc::new(CertAuthority::load_or_create(&dir).expect("authority"));
    let tls = Arc::new(TlsEngine::new(Arc::clone(&authority), &[authority.ca_cert_pem()]).expect("tls engine"));
    let (upstream_port, _) = spawn_upstream(&authority).await;

    let store = Arc::new(SessionStore::new(500));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let proxy = ProxyServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&store), tls, shutdown_rx)
        .await
        .expect("proxy bind");
    let proxy_addr = proxy.local_addr().unwrap();
    tokio::spawn(proxy.run());

    let client_config = client_config_trusting(&authority.ca_cert_pem());
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap();

    let total = 10_000u32;
    // Fire the flood in waves so we stress throughput without exhausting
    // ephemeral ports instantly on Windows (which would test the OS, not us).
    let wave_size = 500usize;
    let mut completed = 0usize;
    for wave in 0..(total as usize).div_ceil(wave_size) {
        let mut handles = Vec::new();
        for i in (wave * wave_size)..((wave + 1) * wave_size).min(total as usize) {
            let _ = i;
            let connector = connector.clone();
            let server_name = server_name.clone();
            let proxy_addr = proxy_addr;
            handles.push(tokio::spawn(async move {
                if let Ok(mut client) = TcpStream::connect(proxy_addr).await {
                    let connect = format!("CONNECT 127.0.0.1:{upstream_port} HTTP/1.1\r\nHost: localhost\r\n\r\n");
                    client.write_all(connect.as_bytes()).await.ok();
                    let mut buf = [0u8; 512];
                    let n = client.read(&mut buf).await.ok()?;
                    if !String::from_utf8_lossy(&buf[..n]).contains("200 Connection established") {
                        return None;
                    }
                    let mut tls = connector.connect(server_name, client).await.ok()?;
                    tls.write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.ok();
                    let mut response = Vec::new();
                    let _ = tls.read_to_end(&mut response).await;
                    return Some(response.len());
                }
                None
            }));
        }
        for handle in handles {
            if handle.await.unwrap().is_some() {
                completed += 1;
            }
        }
    }
    // At minimum the system must not panic and the store must be bounded.
    assert!(
        store.list().len() <= 500,
        "ring buffer must stay within capacity"
    );
    // At least half the flood should complete through the proxy.
    assert!(
        completed >= total as usize / 2,
        "flood completion too low: {completed}/{total}"
    );
    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}





