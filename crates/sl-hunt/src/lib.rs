//! Fault finding for SerenLink's delivery path: seeded scenarios of operations and faults, run
//! against the real device engine and the reference server or the gateway (`sl-server-core` on its
//! in-memory store), with an oracle checked after every operation, and the two servers compared op
//! by op. `HUNTING.md` says how to use it, and `findings/` what it found.
pub mod device;
pub mod differential;
pub mod driver;
pub mod link;
pub mod op;
pub mod oracle;
pub mod shrink;

pub use driver::check;
