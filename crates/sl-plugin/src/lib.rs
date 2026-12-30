//! SerenLink inside a SignalK server, as a WASM plugin
//! (`docs/specs/2026-12-25-signalk-plugin-design.md`).
//!
//! `intake` (`delta`, `policy`, `signals`) turns SignalK's deltas into samples and time anchors,
//! and hands them to whoever implements `intake::Out`. `settings` is what the owner sets.
//!
//! `files` is the engine's storage in the plugin's folder, and `identity` keeps the device's key, its
//! id and the count of its boots beside it. `spare` holds back the room that both need on a full
//! disk. `sink` holds a trust store while it is downloaded.
//!
//! `net` is the connection, TCP to WebSocket in one state machine, over the sockets that `host` asks
//! SignalK for. `hybrid` is its post-quantum key exchange.
//!
//! `shell` puts the engine, `intake` and `net` together. Its `Slot` holds the shell between
//! SignalK's calls: a call that panics leaves none, and the next one opens a new boot from disk.
//!
//! `exports` is what SignalK calls. It and `host::SignalK` need WASM: everything else is built and
//! tested natively.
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
mod spare;
