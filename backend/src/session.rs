//! Session store: bounded ring of exchanges, body retention for lazy fetch,
//! Map Local rules and event notification.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::model::{Exchange, ResponseOutcome, SessionEvent};

/// One Map Local rule: serve a local file instead of the upstream response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MapLocalRule {
    pub id: String,
    /// Case-insensitive suffix match on the request host (empty = any host).
    pub host_pattern: String,
    /// Prefix match on the request path (empty = any path).
    pub path_pattern: String,
    pub file_path: PathBuf,
    pub enabled: bool,
}

/// Bodies retained for lazy detail fetch (beyond the pushed preview).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct StoredBodies {
    request: Option<Vec<u8>>,
    response: Option<Vec<u8>>,
}

struct Inner {
    ring: VecDeque<Exchange>,
    bodies: HashMap<u64, StoredBodies>,
    next_id: u64,
    total_dropped: u64,
    map_local_rules: Vec<MapLocalRule>,
}

/// Thread-safe session store shared between the proxy runtime and handlers.
pub struct SessionStore {
    inner: Mutex<Inner>,
    capacity: usize,
    events: Mutex<Option<SyncSender<SessionEvent>>>,
    /// Events discarded because the UI consumer fell behind (backpressure).
    dropped_events: AtomicU64,
}

impl SessionStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(Inner {
                ring: VecDeque::new(),
                bodies: HashMap::new(),
                next_id: 1,
                total_dropped: 0,
                map_local_rules: Vec::new(),
            }),
            capacity: capacity.max(1),
            events: Mutex::new(None),
            dropped_events: AtomicU64::new(0),
        }
    }

    /// Installs the event sink (called once at startup). The channel must be
    /// bounded; overflowing events are dropped and counted, never blocking the
    /// capture hot path.
    pub fn set_event_sink(&self, sender: SyncSender<SessionEvent>) {
        *self.events.lock().expect("event sink lock") = Some(sender);
    }

    /// How many events were dropped due to backpressure so far.
    pub fn dropped_event_count(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    /// Registers a new exchange (response may still be pending), assigning its id.
    pub fn begin(&self, mut exchange: Exchange) -> u64 {
        let mut inner = self.inner.lock().expect("session store lock");
        exchange.id = inner.next_id;
        inner.next_id += 1;
        let id = exchange.id;
        let mut bodies = StoredBodies::default();
        if exchange.request.body_truncated {
            bodies.request = None; // streamed: full body was not retained
        }
        if let ResponseOutcome::Response(_) = &exchange.response {
            if exchange.response.as_response().map(|m| m.body_truncated).unwrap_or(false) {
                bodies.response = None;
            }
        }
        if !bodies.request.is_none() || !bodies.response.is_none() {
            inner.bodies.insert(id, bodies);
        }
        let event = self.push_locked(&mut inner, exchange);
        self.emit(event);
        id
    }

    /// Replaces an exchange (same id) and emits `Updated`.
    pub fn update(&self, exchange: Exchange, request_body: Option<Vec<u8>>, response_body: Option<Vec<u8>>) {
        let mut inner = self.inner.lock().expect("session store lock");
        let id = exchange.id;
        let found = inner.ring.iter().position(|e| e.id == id);
        if let Some(position) = found {
            let stored = StoredBodies { request: request_body, response: response_body };
            let has_bodies = stored.request.is_some() || stored.response.is_some();
            if has_bodies {
                inner.bodies.insert(id, stored);
            } else {
                inner.bodies.remove(&id);
            }
            inner.ring[position] = exchange;
            let exchange = inner.ring[position].clone();
            self.emit(SessionEvent::Updated { exchange });
        }
    }

    /// Snapshot of all exchanges, oldest first (bodies excluded).
    pub fn list(&self) -> Vec<Exchange> {
        self.inner.lock().expect("session store lock").ring.iter().cloned().collect()
    }

    /// Full exchange by id, if still retained.
    pub fn get(&self, id: u64) -> Option<Exchange> {
        self.inner.lock().expect("session store lock").ring.iter().find(|e| e.id == id).cloned()
    }

    /// Lazily fetched full body (`which` = "request" | "response").
    pub fn body(&self, id: u64, which: &str) -> Option<Vec<u8>> {
        let inner = self.inner.lock().expect("session store lock");
        let bodies = inner.bodies.get(&id)?;
        match which {
            "request" => bodies.request.clone(),
            "response" => bodies.response.clone(),
            _ => None,
        }
    }

    /// Clears all sessions.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().expect("session store lock");
        inner.ring.clear();
        inner.bodies.clear();
    }

    /// Map Local rule CRUD.
    pub fn map_local(&self) -> Vec<MapLocalRule> {
        self.inner.lock().expect("session store lock").map_local_rules.clone()
    }

    pub fn map_local_set(&self, rule: MapLocalRule) {
        let mut inner = self.inner.lock().expect("session store lock");
        if let Some(slot) = inner.map_local_rules.iter_mut().find(|r| r.id == rule.id) {
            *slot = rule;
        } else {
            inner.map_local_rules.push(rule);
        }
    }

    pub fn map_local_remove(&self, id: &str) {
        self.inner.lock().expect("session store lock").map_local_rules.retain(|r| r.id != id);
    }

    /// First enabled rule matching host + path, or `None`.
    pub fn match_map_local(&self, host: &str, path: &str) -> Option<MapLocalRule> {
        let inner = self.inner.lock().expect("session store lock");
        inner
            .map_local_rules
            .iter()
            .find(|r| r.enabled && host_matches(&r.host_pattern, host) && path.starts_with(r.path_pattern.as_str()))
            .cloned()
    }

    pub fn total_dropped(&self) -> u64 {
        self.inner.lock().expect("session store lock").total_dropped
    }

    /// Pushes into the ring (evicting as needed) and returns the Added event.
    fn push_locked(&self, inner: &mut Inner, exchange: Exchange) -> SessionEvent {
        while inner.ring.len() >= self.capacity {
            if let Some(oldest) = inner.ring.pop_front() {
                inner.bodies.remove(&oldest.id);
                inner.total_dropped += 1;
            }
        }
        inner.ring.push_back(exchange.clone());
        SessionEvent::Added { exchange }
    }

    fn emit(&self, event: SessionEvent) {
        let sender = self.events.lock().expect("event sink lock").clone();
        if let Some(sender) = sender {
            match sender.try_send(event) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    self.dropped_events.fetch_add(1, Ordering::Relaxed);
                }
                Err(TrySendError::Disconnected(_)) => {}
            }
        }
    }
}

/// Host pattern matching: exact match, or leading-dot suffix match
/// (`".example.com"` matches `api.example.com` and `example.com`).
fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if pattern.is_empty() {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('.') {
        host == suffix || host.ends_with(&format!(".{suffix}"))
    } else {
        host == pattern
    }
}

impl ResponseOutcome {
    fn as_response(&self) -> Option<&crate::model::Message> {
        match self {
            ResponseOutcome::Response(message) => Some(message),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Flags, Message, Protocol, ResponseOutcome, Scheme, SessionEvent, BODY_RETAIN_LIMIT};
    use std::sync::mpsc;

    fn exchange(id: u64, host: &str, path: &str, body_len: usize, truncated: bool) -> Exchange {
        Exchange {
            id,
            scheme: Scheme::Https,
            protocol: Protocol::Http1,
            host: host.to_string(),
            port: 443,
            app: None,
            request: Message {
                method: "GET".into(),
                path: path.to_string(),
                status: 0,
                headers: vec![],
                body_preview: vec![],
                body_total_len: body_len as u64,
                body_truncated: truncated,
                body_decoded: false,
            },
            response: ResponseOutcome::Pending,
            started_at_ms: 0,
            elapsed_ms: 0,
            flags: Flags::default(),
            ws_frames: Vec::new(),
        }
    }

    #[test]
    fn ring_capacity_evicts_oldest_and_counts() {
        let store = SessionStore::new(3);
        for _ in 0..5 {
            store.begin(exchange(0, "a.com", "/", 0, false));
        }
        let list = store.list();
        assert_eq!(list.len(), 3);
        let ids: Vec<u64> = list.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![3, 4, 5], "oldest evicted");
        assert_eq!(store.total_dropped(), 2);
    }

    #[test]
    fn begin_assigns_ids_and_events_flow() {
        let (sender, receiver) = mpsc::sync_channel::<SessionEvent>(64);
        let store = SessionStore::new(10);
        store.set_event_sink(sender);
        let id = store.begin(exchange(0, "b.com", "/x", 0, false));
        let event = receiver.recv_timeout(std::time::Duration::from_secs(1)).unwrap();
        match event {
            SessionEvent::Added { exchange } => {
                assert_eq!(exchange.id, id);
                assert_eq!(exchange.host, "b.com");
            }
            other => panic!("unexpected event {other:?}"),
        }
        let mut updated = store.get(id).unwrap();
        updated.response = ResponseOutcome::Response(Message {
            method: String::new(),
            path: "OK".into(),
            status: 200,
            headers: vec![],
            body_preview: vec![],
            body_total_len: 0,
            body_truncated: false,
            body_decoded: false,
        });
        store.update(updated, None, Some(vec![1, 2, 3]));
        let event = receiver.recv_timeout(std::time::Duration::from_secs(1)).unwrap();
        assert!(matches!(event, SessionEvent::Updated { .. }));
        assert_eq!(store.body(id, "response"), Some(vec![1, 2, 3]));
    }

    #[test]
    fn update_replaces_and_body_lazy_fetch_works() {
        let store = SessionStore::new(4);
        let id = store.begin(exchange(0, "c.com", "/", 0, false));
        assert!(store.body(id, "request").is_none());
        store.update(store.get(id).unwrap(), Some(b"req".to_vec()), Some(b"res".to_vec()));
        assert_eq!(store.body(id, "request"), Some(b"req".to_vec()));
        assert_eq!(store.body(id, "response"), Some(b"res".to_vec()));
        store.clear();
        assert!(store.get(id).is_none());
    }

    #[test]
    fn streamed_bodies_are_not_retained() {
        let store = SessionStore::new(4);
        let mut streamed = exchange(0, "d.com", "/big", BODY_RETAIN_LIMIT * 2, true);
        streamed.flags.streamed = true;
        let id = store.begin(streamed);
        assert_eq!(store.body(id, "request"), None);
    }

    #[test]
    fn map_local_rules_match_host_and_path() {
        let store = SessionStore::new(4);
        store.map_local_set(MapLocalRule {
            id: "r1".into(),
            host_pattern: ".example.com".into(),
            path_pattern: "/api/".into(),
            file_path: PathBuf::from("mock.json"),
            enabled: true,
        });
        assert!(store.match_map_local("api.example.com", "/api/v1/users").is_some());
        assert!(store.match_map_local("api.example.com", "/other").is_none());
        assert!(store.match_map_local("other.net", "/api/x").is_none());
        assert!(store.match_map_local("example.com", "/api/x").is_some());
        store.map_local_remove("r1");
        assert!(store.match_map_local("api.example.com", "/api/x").is_none());
    }
}
