//! Whether a device that has just proved itself may have a session now. Asked after the Auth
//! verifies and before anything is committed, so only the key's holder can spend a device's
//! allowance. The shell supplies one that knows its reconnect limits and the waits the core
//! asked for; the reference configuration admits everyone.
use crate::types::DeviceKey;

pub trait Admission: Send {
    /// `false` refuses the session. `now_ms` is the core's clock, which an implementation may
    /// ignore for a clock of its own.
    fn admit(&mut self, device: &DeviceKey, now_ms: u64) -> bool;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AdmitAll;

impl Admission for AdmitAll {
    fn admit(&mut self, _device: &DeviceKey, _now_ms: u64) -> bool {
        true
    }
}
