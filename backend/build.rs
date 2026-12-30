//! Build script: embeds the plugin version from `../manifest.json` so the
//! sidecar's reported identity always matches the packaged manifest — the
//! host rejects a backend whose `plugin/initialize` version disagrees with
//! `manifest.json`, so the manifest is the single source of truth.
use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join("manifest.json");
    let version = std::fs::read_to_string(&manifest)
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| value["version"].as_str().map(str::to_string))
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    println!("cargo:rustc-env=PLUGIN_MANIFEST_VERSION={version}");
    println!("cargo:rerun-if-changed={}", manifest.display());
}
