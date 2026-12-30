//! dbx-capture sidecar: MITM capture proxy + dbx sidecar protocol bridge.

mod certs;
mod device;
mod handler;
mod har;
mod model;
mod proto;
mod proxy;
mod proxy_h2;
mod replay;
mod service;
mod session;
mod tls;
mod ws;

#[cfg(test)]
mod proxy_integration_tests;

use std::sync::Arc;

fn main() -> std::io::Result<()> {
    // Version comes from manifest.json via build.rs so the host's identity
    // check (backend vs manifest) can never drift apart.
    let metadata =
        dbx_plugin_sdk::PluginMetadata::new("io.github.yimeng5686.capture", env!("PLUGIN_MANIFEST_VERSION"))
            .with_capability("capture");
    let state = match handler::CaptureState::new() {
        Ok(state) => Arc::new(state),
        Err(error) => {
            eprintln!("[dbx-capture] cannot initialize capture service: {error}");
            return Err(std::io::Error::other(error));
        }
    };
    dbx_plugin_sdk::PluginServer::new(metadata, handler::CaptureHandler { state }).serve()
}
