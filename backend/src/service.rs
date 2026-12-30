//! Capture service lifecycle: owns the tokio runtime hosting the proxy,
//! the session store and the TLS engine; exposes start/stop/status.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::proxy::{abnormal_connection_count, ProxyServer};
use crate::session::SessionStore;
use crate::tls::TlsEngine;

/// Directory holding the persisted interception CA on Windows-first setups.
/// `DBX_CAPTURE_CA_DIR` overrides it (tests and portable setups).
pub fn ca_directory() -> PathBuf {
    if let Ok(dir) = std::env::var("DBX_CAPTURE_CA_DIR") {
        let dir = PathBuf::from(dir);
        if std::fs::create_dir_all(&dir).is_ok() {
            return dir;
        }
    }
    if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
        let dir = PathBuf::from(appdata).join("dbx-capture").join("ca");
        if std::fs::create_dir_all(&dir).is_ok() {
            return dir;
        }
    }
    let dir = std::env::temp_dir().join("dbx-capture").join("ca");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

struct RuntimeState {
    runtime: tokio::runtime::Runtime,
    shutdown: tokio::sync::watch::Sender<bool>,
    listen_addr: SocketAddr,
}

/// Shared service state behind the sidecar handler.
pub struct CaptureService {
    pub store: Arc<SessionStore>,
    pub tls: Arc<TlsEngine>,
    runtime: Mutex<Option<RuntimeState>>,
}

impl CaptureService {
    /// Builds the service, loading or creating the interception CA once.
    pub fn new() -> Result<Self, String> {
        let store = Arc::new(SessionStore::new(2000));
        let authority = Arc::new(crate::certs::CertAuthority::load_or_create(&ca_directory())?);
        let tls = Arc::new(TlsEngine::new(authority, &[])?);
        Ok(Self { store, tls, runtime: Mutex::new(None) })
    }

    /// Starts the MITM proxy on `127.0.0.1:port` (or an ephemeral port).
    /// Returns the address actually listening.
    pub fn start(&self, listen_port: u16) -> Result<SocketAddr, String> {
        let mut guard = self.runtime.lock().expect("service runtime lock");
        if let Some(state) = guard.as_ref() {
            return Ok(state.listen_addr);
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("cannot start capture runtime: {e}"))?;
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let store = Arc::clone(&self.store);
        let tls = Arc::clone(&self.tls);
        let addr: SocketAddr = format!("127.0.0.1:{listen_port}")
            .parse()
            .map_err(|e: std::net::AddrParseError| e.to_string())?;
        let proxy = runtime.block_on(async move { ProxyServer::bind(addr, store, tls, shutdown_rx).await })
            .map_err(|e| format!("cannot bind capture proxy: {e}"))?;
        let listen_addr = proxy.local_addr().map_err(|e| e.to_string())?;
        runtime.spawn(proxy.run());
        *guard = Some(RuntimeState { runtime, shutdown: shutdown_tx, listen_addr });
        Ok(listen_addr)
    }

    /// Stops the proxy (idempotent).
    pub fn stop(&self) {
        let guard = self.runtime.lock().expect("service runtime lock");
        if let Some(state) = guard.as_ref() {
            let _ = state.shutdown.send(true);
            // Give connections a beat to unwind before tearing the runtime down.
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(guard);
        *self.runtime.lock().expect("service runtime lock") = None;
    }

    /// Whether the proxy currently listens.
    pub fn is_running(&self) -> bool {
        self.runtime.lock().expect("service runtime lock").is_some()
    }

    /// The listening address, if running.
    pub fn listen_addr(&self) -> Option<SocketAddr> {
        self.runtime.lock().expect("service runtime lock").as_ref().map(|s| s.listen_addr)
    }

    /// Runs `future` to completion on the proxy runtime; replay and other
    /// async helpers use this from sync handler threads.
    pub fn block_on<F: std::future::Future>(&self, future: F) -> io::Result<F::Output> {
        let guard = self.runtime.lock().expect("service runtime lock");
        match guard.as_ref() {
            Some(state) => Ok(state.runtime.block_on(future)),
            None => Err(io::Error::other("capture proxy is not running")),
        }
    }

    /// Snapshot for `capture/status`.
    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "running": self.is_running(),
            "listenAddr": self.listen_addr().map(|a| a.to_string()),
            "sessions": self.store.list().len(),
            "totalDropped": self.store.total_dropped(),
            "abnormalConnections": abnormal_connection_count(),
            "droppedEvents": self.store.dropped_event_count(),
        })
    }
}
