//! SerenLink inside a SignalK server, as a WASM plugin
//! (`docs/specs/2026-12-25-signalk-plugin-design.md`).
//!
//! `intake` (`delta`, `policy`, `signals`) turns SignalK's deltas into samples and time anchors,
//! and hands them to whoever implements `intake::Out`. `settings` is what the owner sets.
//!
//! SignalK calls the plugin on its main thread, so nothing here waits: a call does what can be
//! done now.
pub mod delta;
pub mod intake;
pub mod policy;
pub mod settings;
pub mod signals;
