//! SerenLink inside a SignalK server, as a WASM plugin
//! (`docs/specs/2026-12-25-signalk-plugin-design.md`).
//!
//! `intake` (`delta`, `policy`, `signals`) turns SignalK's deltas into samples and time anchors;
//! `files` and `identity` keep the engine's log and the device's key; `net` is TLS 1.3 and
//! WebSocket over the host's sockets; `shell` joins them to `sl_core::device::Device`. Only
//! `host::SignalK` and `exports` need WASM: everything else is built and tested natively.
//!
//! SignalK calls the plugin on its main thread, so nothing here waits: a call does what can be
//! done now.
pub mod delta;
#[cfg(target_family = "wasm")]
mod exports;
pub mod files;
pub mod host;
pub mod hybrid;
pub mod identity;
pub mod intake;
pub mod net;
pub mod policy;
pub mod settings;
pub mod shell;
pub mod signals;
pub mod sink;
