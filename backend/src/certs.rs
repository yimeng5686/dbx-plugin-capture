//! Certificate authority management: generate or load the plugin CA, then
//! issue per-host leaf certificates on demand with an LRU cache.
//!
//! The CA PEM files live in the plugin storage directory so the same CA
//! survives restarts and can be installed once on devices.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rcgen::{CertificateParams, DnType, Ia5String, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::server::ResolvesServerCert;

/// CA file names inside the plugin storage directory.
const CA_CERT_FILE: &str = "dbx-capture-ca.pem";
const CA_KEY_FILE: &str = "dbx-capture-ca-key.pem";
const CA_COMMON_NAME: &str = "DBX Capture Root CA";
const LEAF_CACHE_CAPACITY: usize = 512;

pub struct CertAuthority {
    /// In-memory CA object used as the issuer for leaf signing.
    ca_cert: rcgen::Certificate,
    ca_key: rcgen::KeyPair,
    /// Original CA certificate PEM as persisted on disk (served to users and
    /// devices; the rebuilt signing object above may differ in encoding).
    ca_pem: String,
    cache: Mutex<LruCache<String, Arc<CertifiedKey>>>,
    /// Directory holding `dbx-capture-ca.pem` / `dbx-capture-ca-key.pem`.
    storage_dir: PathBuf,
}

impl CertAuthority {
    /// Loads the existing CA from `dir`, or creates a fresh one. The returned
    /// authority is ready to issue leaf certificates for any host.
    pub fn load_or_create(dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create CA dir {}: {e}", dir.display()))?;
        let cert_path = dir.join(CA_CERT_FILE);
        let key_path = dir.join(CA_KEY_FILE);
        let (ca_cert, ca_key, ca_pem) = if cert_path.is_file() && key_path.is_file() {
            let cert_pem = std::fs::read_to_string(&cert_path).map_err(|e| e.to_string())?;
            let key_pem = std::fs::read_to_string(&key_path).map_err(|e| e.to_string())?;
            let key = KeyPair::from_pem(&key_pem).map_err(|e| format!("CA key is invalid: {e}"))?;
            let params = CertificateParams::from_ca_cert_pem(&cert_pem)
                .map_err(|e| format!("CA certificate is invalid: {e}"))?;
            // Rebuild a signing object. Subject DN, SKI (pre-specified) and the
            // key match the persisted CA, so leaves chain against the installed
            // certificate even if the rebuilt DER encoding differs.
            let cert = params.self_signed(&key).map_err(|e| format!("CA reload failed: {e}"))?;
            (cert, key, cert_pem)
        } else {
            let key = KeyPair::generate().map_err(|e| format!("CA keygen failed: {e}"))?;
            let mut params = CertificateParams::new(vec![CA_COMMON_NAME.to_string()])
                .map_err(|e| format!("CA params rejected: {e}"))?;
            params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            params
                .distinguished_name
                .push(DnType::CommonName, CA_COMMON_NAME);
            let cert = params
                .self_signed(&key)
                .map_err(|e| format!("CA self-sign failed: {e}"))?;
            let pem = cert.pem();
            std::fs::write(&cert_path, &pem).map_err(|e| e.to_string())?;
            std::fs::write(&key_path, key.serialize_pem()).map_err(|e| e.to_string())?;
            (cert, key, pem)
        };
        Ok(Self {
            ca_cert,
            ca_key,
            ca_pem,
            cache: Mutex::new(LruCache::new(LEAF_CACHE_CAPACITY)),
            storage_dir: dir.to_path_buf(),
        })
    }

    /// PEM of the CA certificate (for device/desktop trust installation).
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_pem
    }

    /// Directory that stores the CA files.
    pub fn storage_dir(&self) -> &Path {
        &self.storage_dir
    }

    /// Issues (or fetches from cache) a leaf certificate `CertifiedKey` for
    /// `host`. Handles bare IPs by emitting an IP SAN.
    pub fn leaf_for(&self, host: &str) -> Result<Arc<CertifiedKey>, String> {
        let host = normalize_host(host);
        if let Some(cached) = self.cache.lock().map_err(|_| "cert cache poisoned".to_string())?.get(&host) {
            return Ok(cached);
        }
        let certified = self.issue_leaf(&host)?;
        self.cache
            .lock()
            .map_err(|_| "cert cache poisoned".to_string())?
            .put(host, Arc::clone(&certified));
        Ok(certified)
    }

    /// A resolver handing out cached leaf certificates for a TLS server config.
    pub fn cert_resolver(self: &Arc<Self>) -> Arc<CaptureCertResolver> {
        Arc::new(CaptureCertResolver { authority: Arc::clone(self) })
    }

    fn issue_leaf(&self, host: &str) -> Result<Arc<CertifiedKey>, String> {
        let san = san_for(host)?;
        let mut params = CertificateParams::new(vec![]).map_err(|e| format!("leaf params rejected: {e}"))?;
        params.subject_alt_names = vec![san];
        params
            .distinguished_name
            .push(DnType::CommonName, host);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        params.use_authority_key_identifier_extension = true;
        let leaf_key = KeyPair::generate().map_err(|e| format!("leaf keygen failed: {e}"))?;
        let cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .map_err(|e| format!("leaf signing failed: {e}"))?;
        let key_der = PrivatePkcs8KeyDer::from(leaf_key.serialize_der());
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(key_der))
            .map_err(|e| format!("leaf key unsupported by rustls: {e}"))?;
        Ok(Arc::new(CertifiedKey::new(
            vec![cert.der().to_vec().into()],
            signing_key,
        )))
    }
}

/// `ResolvesServerCert` implementation that issues leaf certificates on the fly.
pub struct CaptureCertResolver {
    authority: Arc<CertAuthority>,
}

impl std::fmt::Debug for CaptureCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureCertResolver").finish_non_exhaustive()
    }
}

impl ResolvesServerCert for CaptureCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello) -> Option<Arc<CertifiedKey>> {
        let host = client_hello.server_name()?;
        self.authority.leaf_for(&host.to_string()).ok()
    }
}

/// Maps a host into an rcgen SAN entry, supporting bare IPv4/IPv6 addresses.
fn san_for(host: &str) -> Result<rcgen::SanType, String> {
    // Bracketed IPv6 literals (as they appear in CONNECT targets) first.
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        if let Ok(ip) = inner.parse::<std::net::Ipv6Addr>() {
            return Ok(rcgen::SanType::IpAddress(std::net::IpAddr::V6(ip)));
        }
        return Err(format!("invalid bracketed IPv6 literal {host:?}"));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(rcgen::SanType::IpAddress(ip));
    }
    let dns = ServerName::try_from(host.to_string()).map_err(|_| format!("invalid server name {host:?}"))?;
    match dns {
        ServerName::DnsName(name) => Ok(rcgen::SanType::DnsName(
            Ia5String::try_from(name.as_ref().to_string()).map_err(|e| format!("invalid DNS name: {e}"))?,
        )),
        _ => Err(format!("unsupported server name for {host:?}")),
    }
}

/// Strips a trailing `:port` if present.
fn normalize_host(host: &str) -> String {
    match host.rsplit_once(':') {
        // IPv6 literals keep their colons; only strip when the tail is numeric.
        Some((head, tail)) if !tail.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) => head.to_string(),
        _ => host.to_string(),
    }
}

/// Tiny LRU cache (capacity-bounded, insertion-recency tracked).
struct LruCache<K, V> {
    capacity: usize,
    order: Vec<K>,
    map: HashMap<K, V>,
}

impl<K: Clone + Eq + std::hash::Hash, V: Clone> LruCache<K, V> {
    fn new(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), order: Vec::new(), map: HashMap::new() }
    }

    fn get(&mut self, key: &K) -> Option<V> {
        if self.map.contains_key(key) {
            if let Some(position) = self.order.iter().position(|k| k == key) {
                let recent = self.order.remove(position);
                self.order.push(recent);
            }
            self.map.get(key).cloned()
        } else {
            None
        }
    }

    fn put(&mut self, key: K, value: V) {
        if let Some(position) = self.order.iter().position(|k| *k == key) {
            self.order.remove(position);
        }
        while self.order.len() >= self.capacity {
            let oldest = self.order.remove(0);
            self.map.remove(&oldest);
        }
        self.order.push(key.clone());
        self.map.insert(key, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("dbx-capture-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn creates_ca_and_persists_it_across_reload() {
        let dir = temp_dir("create");
        let first = CertAuthority::load_or_create(&dir).expect("first load");
        assert!(dir.join(CA_CERT_FILE).is_file());
        assert!(dir.join(CA_KEY_FILE).is_file());
        let pem = first.ca_cert_pem().to_string();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        let on_disk = std::fs::read_to_string(dir.join(CA_CERT_FILE)).unwrap();
        assert_eq!(pem, on_disk, "served PEM must match the persisted file");
        let second = CertAuthority::load_or_create(&dir).expect("reload");
        assert_eq!(second.ca_cert_pem(), pem, "CA file must not change across reload");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn issues_leaf_certificates_for_dns_and_ip_hosts() {
        let dir = temp_dir("leaf");
        let authority = CertAuthority::load_or_create(&dir).expect("authority");
        for host in ["api.example.com", "127.0.0.1", "[::1]:443", "example.com:8443"] {
            let leaf = authority.leaf_for(host).unwrap_or_else(|e| panic!("leaf for {host}: {e}"));
            let chain = leaf.end_entity_cert().expect("leaf chain must parse");
            assert!(!chain.as_ref().is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn leaf_cache_hits_do_not_reissue() {
        let dir = temp_dir("cache");
        let authority = CertAuthority::load_or_create(&dir).expect("authority");
        let first = authority.leaf_for("cached.example.com").unwrap();
        let second = authority.leaf_for("cached.example.com").unwrap();
        assert!(Arc::ptr_eq(&first, &second), "cached leaf must be the same instance");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lru_cache_evicts_oldest_entries() {
        let mut cache: LruCache<&'static str, i32> = LruCache::new(2);
        cache.put("a", 1);
        cache.put("b", 2);
        assert_eq!(cache.get(&"a"), Some(1)); // a becomes most recent
        cache.put("c", 3); // evicts b
        assert_eq!(cache.get(&"b"), None);
        assert_eq!(cache.get(&"a"), Some(1));
        assert_eq!(cache.get(&"c"), Some(3));
    }

    #[test]
    fn normalize_host_strips_ports_but_keeps_ipv6() {
        assert_eq!(normalize_host("example.com:443"), "example.com");
        assert_eq!(normalize_host("example.com"), "example.com");
        assert_eq!(normalize_host("[::1]:443"), "[::1]");
    }
}
