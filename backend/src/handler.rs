//! Sidecar protocol layer: routes Host API methods to the capture service,
//! pumps session events to the UI with backpressure, and wires replay, Map
//! Local, HAR export and CA export.

use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use dbx_plugin_sdk::{PluginEmitter, PluginError, PluginHandler, RequestContext};
use serde_json::{json, Value};

use crate::replay::replay_exchange;
use crate::service::CaptureService;

/// State shared by the handler: service + event pump handle + device bridge.
pub struct CaptureState {
    pub service: CaptureService,
    /// Started once, when the first capture/start arrives; needs the emitter.
    pump: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Lazily created when the first device method runs, keyed by the adb path
    /// override in effect (`None` = auto-detect). Rebuilt when the override
    /// changes; an active device session is restored through the old runner first.
    device: Mutex<Option<(Option<String>, crate::device::DeviceBridge<crate::device::SystemAdb>)>>,
}

impl CaptureState {
    pub fn new() -> Result<Self, String> {
        Ok(Self { service: CaptureService::new()?, pump: Mutex::new(None), device: Mutex::new(None) })
    }

    /// Device bridge accessor. `adb_override` (the `params.adbPath` value, if
    /// any) takes precedence over auto-detection; an empty string means
    /// "clear the override and go back to auto-detection".
    fn with_device<T>(
        &self,
        adb_override: Option<&str>,
        f: impl FnOnce(&crate::device::DeviceBridge<crate::device::SystemAdb>) -> Result<T, crate::device::DeviceError>,
    ) -> Result<T, crate::device::DeviceError> {
        let desired: Option<String> = adb_override
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(String::from);
        let mut guard = self.device.lock().expect("device bridge lock");
        if let Some((used, bridge)) = guard.as_ref() {
            if *used == desired {
                return f(bridge);
            }
            // The override changed: restore any wired device through the old
            // runner first so proxy/reverse state is never stranded.
            if bridge.has_active_session() {
                let _ = bridge.disconnect(None);
            }
        }
        let adb = match &desired {
            Some(path) => crate::device::SystemAdb::from_path(path)?,
            None => crate::device::SystemAdb::detect()?,
        };
        *guard = Some((desired, crate::device::DeviceBridge::new(adb)));
        let bridge = &guard.as_ref().expect("bridge just inserted").1;
        f(bridge)
    }

    /// Spawns the event pump thread (idempotent): forwards bounded session
    /// events as `capture/session` notifications; drops excess silently (the
    /// UI resynchronizes via `sessions/list`).
    fn ensure_event_pump(&self, emitter: PluginEmitter) {
        let mut pump = self.pump.lock().expect("event pump lock");
        if pump.is_some() {
            return;
        }
        let (sender, receiver) = mpsc::sync_channel::<crate::model::SessionEvent>(1024);
        self.service.store.set_event_sink(sender);
        let handle = std::thread::Builder::new()
            .name("dbx-capture-event-pump".into())
            .spawn(move || {
                for event in receiver {
                    let event_type = match &event {
                        crate::model::SessionEvent::Added { .. } => "added",
                        crate::model::SessionEvent::Updated { .. } => "updated",
                        crate::model::SessionEvent::Evicted { .. } => "evicted",
                    };
                    let params = match serde_json::to_value(&event) {
                        Ok(mut value) => {
                            value["type"] = json!(event_type);
                            value
                        }
                        Err(_) => continue,
                    };
                    if emitter.event("capture/session", params).is_err() {
                        return; // host closed the stream
                    }
                }
            })
            .expect("event pump thread");
        *pump = Some(handle);
    }
}

pub struct CaptureHandler {
    pub state: Arc<CaptureState>,
}

/// Extracts the optional `params.adbPath` user override.
fn adb_override(params: &Value) -> Option<&str> {
    params.get("adbPath").and_then(Value::as_str)
}

impl PluginHandler for CaptureHandler {
    fn handle(
        &self,
        _context: RequestContext,
        method: &str,
        params: Value,
        emitter: &PluginEmitter,
    ) -> Result<Value, PluginError> {
        self.handle_inner(method, params, Some(emitter))
            .map_err(|message| PluginError::new(-32000, message))
    }
}

impl CaptureHandler {
    /// Method dispatch; `emitter` is `None` in tests (event pump is skipped).
    pub(crate) fn handle_inner(
        &self,
        method: &str,
        params: Value,
        emitter: Option<&PluginEmitter>,
    ) -> Result<Value, String> {
        let state = &self.state;
        match method {
            "capture/start" => {
                if let Some(emitter) = emitter {
                    state.ensure_event_pump(emitter.clone());
                }
                let port = params.get("listenPort").and_then(Value::as_u64).unwrap_or(0) as u16;
                let addr = state.service.start(port)?;
                Ok(json!({ "listenAddr": addr.to_string() }))
            }
            "capture/stop" => {
                state.service.stop();
                Ok(json!({ "stopped": true }))
            }
            "capture/status" => Ok(state.service.status()),

            "sessions/list" => Ok(json!({ "sessions": state.service.store.list() })),
            "sessions/get" => {
                let id = params
                    .get("id")
                    .and_then(Value::as_u64)
                    .ok_or("params.id (number) is required")?;
                let exchange = state
                    .service
                    .store
                    .get(id)
                    .ok_or_else(|| format!("session {id} not found"))?;
                let request_body = state.service.store.body(id, "request");
                let response_body = state.service.store.body(id, "response");
                let encode = |body: &Option<Vec<u8>>| {
                    body.as_ref().map(|bytes| crate::model::const_base64_encode(bytes))
                };
                Ok(json!({
                    "exchange": exchange,
                    "requestBodyBase64": encode(&request_body),
                    "responseBodyBase64": encode(&response_body),
                }))
            }
            "sessions/clear" => {
                state.service.store.clear();
                Ok(json!({ "cleared": true }))
            }

            "replay/send" => {
                let id = params
                    .get("id")
                    .and_then(Value::as_u64)
                    .ok_or("params.id (number) is required")?;
                let executed = state
                    .service
                    .block_on(replay_exchange(
                        Arc::clone(&state.service.store),
                        Arc::clone(&state.service.tls),
                        id,
                    ))
                    .map_err(|e| e.to_string())?;
                let new_id = executed?;
                Ok(json!({ "exchangeId": new_id }))
            }

            "mapLocal/list" => Ok(json!({ "rules": state.service.store.map_local() })),
            "mapLocal/set" => {
                let rule: crate::session::MapLocalRule = serde_json::from_value(params.get("rule").cloned().unwrap_or(Value::Null))
                    .map_err(|e| format!("params.rule is invalid: {e}"))?;
                state.service.store.map_local_set(rule);
                Ok(json!({ "saved": true }))
            }
            "mapLocal/remove" => {
                let id = params
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or("params.id (string) is required")?;
                state.service.store.map_local_remove(id);
                Ok(json!({ "removed": true }))
            }

            "har/export" => {
                let sessions = state.service.store.list();
                Ok(json!({ "har": crate::har::build_har(&sessions) }))
            }

            "ca/exportPem" => Ok(json!({ "pem": state.service.tls.authority().ca_cert_pem() })),

            // Device Bridge. All device methods accept an optional `adbPath`
            // (user-specified executable); empty/absent falls back to detection.
            "device/list" => {
                let devices =
                    state.with_device(adb_override(&params), |bridge| bridge.list_devices()).map_err(|e| e.to_string())?;
                Ok(json!({ "devices": devices }))
            }
            "device/connect" => {
                let serial = params.get("serial").and_then(Value::as_str).ok_or("params.serial is required")?;
                let port = state
                    .service
                    .listen_addr()
                    .ok_or("capture is not running; call capture/start first")?
                    .port();
                state
                    .with_device(adb_override(&params), |bridge| bridge.connect(serial, port))
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "connected": true, "proxyPort": port }))
            }
            "device/disconnect" => {
                let serial = params.get("serial").and_then(Value::as_str);
                let cleaned = state
                    .with_device(adb_override(&params), |bridge| bridge.disconnect(serial))
                    .map_err(|e| e.to_string())?;
                Ok(json!({ "disconnected": true, "cleaned": cleaned }))
            }
            "device/installCa" => {
                let serial = params.get("serial").and_then(Value::as_str).ok_or("params.serial is required")?;
                let mode = match params.get("mode").and_then(Value::as_str).unwrap_or("user") {
                    "system" => crate::device::CaInstallMode::SystemStore,
                    _ => crate::device::CaInstallMode::UserCredential,
                };
                let pem = params
                    .get("pem")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| state.service.tls.authority().ca_cert_pem().to_string());
                // NeedsUserAction is the expected outcome of the user flow.
                match state.with_device(adb_override(&params), |bridge| bridge.install_ca(serial, &pem, mode)) {
                    Ok(()) => Ok(json!({ "installed": true })),
                    Err(crate::device::DeviceError::NeedsUserAction { instruction }) => {
                        Ok(json!({ "installed": false, "userActionRequired": true, "detail": instruction }))
                    }
                    Err(error) => Err(error.to_string()),
                }
            }

            "device/pickAdb" => {
                // Opens the native file dialog; blocks this request until the
                // user picks a file or cancels. `path: null` = canceled.
                #[cfg(windows)]
                {
                    Ok(json!({ "path": crate::device::pick_adb_executable() }))
                }
                #[cfg(not(windows))]
                {
                    Err("the adb file picker is only supported on Windows".into())
                }
            }

            _ => Err(format!("unknown method: {method}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::time::Duration;

    /// Full protocol round: start, live traffic, list/get, replay, HAR, CA.
    #[test]
    fn protocol_layer_end_to_end() {
        let dir = std::env::temp_dir().join(format!("dbx-capture-handler-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("DBX_CAPTURE_CA_DIR", &dir);
        let _guard = scopeguard_dir(dir);

        let state = Arc::new(CaptureState::new().expect("capture state"));
        let handler = CaptureHandler { state: Arc::clone(&state) };
        let call = |method: &str, params: Value| {
            handler
                .handle_inner(method, params, None)
                .unwrap_or_else(|e| panic!("{method} failed: {e}"))
        };

        // Plain upstream echo server.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("upstream bind");
        let upstream_addr = listener.local_addr().unwrap();
        std::thread::spawn(move || loop {
            let Ok((mut stream, _)) = listener.accept() else { return };
            // Consume the request head, then answer and close.
            let mut buf = [0u8; 4096];
            let mut seen = 0usize;
            loop {
                let Ok(n) = stream.read(&mut buf) else { break };
                if n == 0 {
                    break;
                }
                seen += n;
                if buf[..seen].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let body = b"upstream says hi";
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            let _ = stream.write_all(body);
            let _ = stream.shutdown(std::net::Shutdown::Both);
        });

        let start = call("capture/start", json!({}));
        let addr = start["listenAddr"].as_str().expect("listen addr").to_string();
        assert!(call("capture/status", json!({}))["running"].as_bool().unwrap());

        // Client request through the proxy (absolute-form plain HTTP).
        let mut client = std::net::TcpStream::connect(&addr).expect("connect proxy");
        client
            .write_all(
                format!(
                    "GET http://{}:{}/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                    upstream_addr.ip(),
                    upstream_addr.port()
                )
                .as_bytes(),
            )
            .unwrap();
        let mut response = Vec::new();
        let _ = client.read_to_end(&mut response);
        assert!(String::from_utf8_lossy(&response).contains("upstream says hi"));

        // sessions/list must show the exchange (async recording settles fast).
        let mut id = 0u64;
        for _ in 0..50 {
            let list = call("sessions/list", json!({}));
            let sessions = list["sessions"].as_array().expect("sessions");
            if let Some(first) = sessions.first() {
                id = first["id"].as_u64().unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_ne!(id, 0, "exchange was recorded");

        // sessions/get: response body arrives as base64.
        let got = call("sessions/get", json!({ "id": id }));
        assert_eq!(
            got["responseBodyBase64"].as_str().unwrap(),
            crate::model::const_base64_encode(b"upstream says hi")
        );

        // replay/send records a new exchange that completes.
        let replayed = call("replay/send", json!({ "id": id }));
        let new_id = replayed["exchangeId"].as_u64().unwrap();
        assert_ne!(new_id, id);
        for _ in 0..50 {
            let got = call("sessions/get", json!({ "id": new_id }));
            if got["exchange"]["response"]["kind"] == "response" {
                assert_eq!(got["exchange"]["response"]["status"], 200);
                assert_eq!(got["exchange"]["flags"]["replay"], true);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        // HAR export covers both entries with a valid structure.
        let har = call("har/export", json!({}));
        let entries = har["har"]["log"]["entries"].as_array().expect("entries");
        assert!(entries.len() >= 2, "har entries: {}", entries.len());
        assert!(entries[0]["startedDateTime"].as_str().unwrap().ends_with('Z'));

        // CA export.
        let pem = call("ca/exportPem", json!({}));
        assert!(pem["pem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));

        // Map Local CRUD.
        call(
            "mapLocal/set",
            json!({"rule": {"id": "r1", "hostPattern": ".example.com", "pathPattern": "/api/", "filePath": "mock.json", "enabled": true}}),
        );
        assert_eq!(call("mapLocal/list", json!({}))["rules"].as_array().unwrap().len(), 1);
        call("mapLocal/remove", json!({ "id": "r1" }));
        assert_eq!(call("mapLocal/list", json!({}))["rules"].as_array().unwrap().len(), 0);

        // Stop flips status and releases the listener.
        call("capture/stop", json!({}));
        assert!(!call("capture/status", json!({}))["running"].as_bool().unwrap());
    }

    /// Removes the temp CA dir when the test ends.
    fn scopeguard_dir(dir: std::path::PathBuf) -> impl Drop {
        struct Guard(std::path::PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                std::env::remove_var("DBX_CAPTURE_CA_DIR");
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        Guard(dir)
    }

    /// A user-specified adb path that does not exist must fail loudly, not
    /// silently fall back to auto-detection.
    #[test]
    fn device_list_rejects_invalid_custom_adb_path() {
        let dir = std::env::temp_dir().join(format!("dbx-capture-handler-adb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("DBX_CAPTURE_CA_DIR", &dir);
        let _guard = scopeguard_dir(dir);

        let handler = CaptureHandler { state: Arc::new(CaptureState::new().expect("capture state")) };
        let error = handler
            .handle_inner("device/list", json!({ "adbPath": "Z:\\definitely\\missing\\adb.exe" }), None)
            .unwrap_err();
        assert!(error.contains("adb path is invalid"), "got: {error}");
        assert!(error.contains("adb.exe"), "error names the path: {error}");
    }
}
