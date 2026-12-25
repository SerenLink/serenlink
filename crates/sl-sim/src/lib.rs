//! Fleet simulator for SerenLink: boats built from the real edge engine, talking to a
//! reference server, or to the gateway, over an in-memory link.
pub mod boat;
pub mod gateway;
pub mod refserver;
pub mod server;
pub mod suite;
pub mod world;

/// The channel binding of a simulated connection: derived, so that no
/// random stream changes, and different for every connection.
pub fn binding(device: u32, connection: u64) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"sl-sim-binding");
    h.update(device.to_le_bytes());
    h.update(connection.to_le_bytes());
    h.finalize().into()
}

/// The server's wall clock when the first boat of a `World` boots:
/// 2026-01-01T00:00:00Z.
pub const SIM_EPOCH_MS: u64 = 1_767_225_600_000;

/// A binding for tests that open one connection by hand.
pub const TEST_BINDING: [u8; 32] = [0xB1; 32];
