//! What the simulator's tests and the hunt need of a server, so that each runs against the
//! reference server and against the gateway alike.
use std::borrow::Cow;

use sl_proto::artifact::ArtifactKind;
use sl_proto::ids::Class;
use sl_proto::wire::{DeviceState, Envelope, PROTOCOL_VERSION};
use sl_server_core::store::{Archived, ArtifactReport, FrameRow, Registration};
use sl_server_core::types::{Alert, Deferred, DeviceKey, Reply, SessionId, StoredBlock};

/// A fault only a server with a commit pipeline has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Hold every commit for the next `ops` ticks.
    CommitDelay { ops: u32 },
    /// Apply every held commit now, and stop holding them.
    CommitRelease,
    /// The next commit of this device fails, or (`None`) the next transaction.
    CommitFail { device: Option<DeviceKey> },
    /// The process dies; commits on their way land or not.
    Crash { keep_in_flight: bool },
}

pub trait ProtocolServer {
    fn register(&mut self, device: DeviceKey, reg: Registration);
    /// Change a device's state; its session ends.
    fn set_state(&mut self, device: &DeviceKey, state: DeviceState);
    /// The wall clock the server stamps Welcomes with.
    fn set_clock(&mut self, now_ms: u64);
    /// A connection is up. `binding` is the connection's channel binding.
    fn connect(&mut self, binding: [u8; 32]) -> SessionId;
    fn disconnect(&mut self, sid: SessionId);
    fn on_message(&mut self, sid: SessionId, msg: Envelope) -> Reply;
    /// Back up everything committed and tell the active sessions.
    fn advance_backup(&mut self) -> Vec<(SessionId, Envelope)>;
    /// Lose everything since the last backup. Every session drops.
    fn restore_from_backup(&mut self);
    /// Each stored block of a class once, in the order it first arrived.
    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]>;
    fn stored_hashes(&self, device: &DeviceKey, class: Class) -> Vec<[u8; 32]> {
        self.stored(device, class).iter().map(|b| b.hash).collect()
    }
    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize;
    /// Every frame of a class taken past the mark, stored or quarantined, in commit order.
    fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow>;
    /// The operator lets a class's quarantined frames go; what that sends to the device's session.
    fn release_quarantined(
        &mut self,
        device: &DeviceKey,
        class: Class,
    ) -> Vec<(SessionId, Envelope)>;
    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64;
    /// The device's current epoch: `None` before its first, after it was retired, and for a
    /// device never registered. Marks belong to it, so a change of epoch is the one way
    /// `committed_next` may fall without a restore, even when no Welcome named the new one.
    fn epoch(&self, device: &DeviceKey) -> Option<[u8; 16]>;
    /// Every alert raised, in order.
    fn alerts(&self) -> &[Alert];
    /// Messages and reports from a later protocol that were skipped (spec 5.2).
    fn skipped(&self) -> u64;
    /// Every frame taken past its class's mark, in order.
    fn arrivals(&self) -> &[(DeviceKey, Class)];
    /// Frames archived after frame number `after`, in commit order: what a decoder reads.
    /// Only a server with an archive has any; the reference server keeps none.
    fn archive_since(&self, _after: u64) -> Vec<Archived> {
        Vec::new()
    }
    /// Apply a fault. False where it means nothing, as for the reference server.
    fn inject(&mut self, _fault: Fault) -> bool {
        false
    }
    /// One op of the scenario has passed.
    fn tick(&mut self) {}
    /// Faults stop: finish every outstanding request.
    fn quiesce(&mut self) {}
    /// Messages and closes that became due outside `on_message`, in order: on every server,
    /// the Offers a `set_fleet` or `set_device_artifact` causes.
    fn take_deferred(&mut self) -> Vec<Deferred> {
        Vec::new()
    }
    /// Publish an artifact. Its signature is not checked: a device must refuse a forged one.
    fn publish(&mut self, signed: &[u8], body: &[u8]);
    /// Make `version` of `kind`, published for `hardware_id`, the default of its devices, or
    /// (`None`) drop the default. Panics for a version not published.
    fn set_fleet(&mut self, kind: ArtifactKind, hardware_id: &str, version: Option<u32>);
    /// Pin a kind for one device; `None` clears the pin. Panics for a version not published for
    /// its hardware.
    fn set_device_artifact(&mut self, device: &DeviceKey, kind: ArtifactKind, version: Option<u32>);
    /// What the device last reported of each kind, in kind order.
    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport>;
}

pub trait NewServer: ProtocolServer + Sized {
    fn with_grant(hostname: &str, grant: [u64; 3]) -> Self {
        Self::with_versions(hostname, grant, vec![PROTOCOL_VERSION], 0)
    }
    /// One that speaks `protocol_versions`, and gives a device whose highest shared version is
    /// below `min_full_version` an update-only session.
    fn with_versions(
        hostname: &str,
        grant: [u64; 3],
        protocol_versions: Vec<u32>,
        min_full_version: u32,
    ) -> Self;
    /// One that keeps `quota` bytes of quarantined frames per device and class: a small one is
    /// filled by a few frames, so a test meets a full quarantine.
    fn with_quarantine_quota(hostname: &str, grant: [u64; 3], quota: u64) -> Self;
    /// Whether `set_clock` decides the time a Welcome carries. Not for a server that keeps
    /// its own clock.
    fn settable_clock() -> bool {
        true
    }
}

/// Run each named generic test, `fn name<S: NewServer>()`, on every server: the reference
/// server (`on_refserver::name`) and the gateway on `MemStore` (`on_gateway::name`).
#[macro_export]
macro_rules! every_server {
    ($($name:ident),* $(,)?) => {
        mod on_refserver {
            $(
                #[test]
                fn $name() {
                    super::$name::<$crate::refserver::RefServer>();
                }
            )*
        }
        mod on_gateway {
            $(
                #[test]
                fn $name() {
                    super::$name::<$crate::gateway::SimGateway>();
                }
            )*
        }
    };
}
