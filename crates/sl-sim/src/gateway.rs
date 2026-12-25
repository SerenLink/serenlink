//! The gateway as the simulator and the hunt run it: the core and an in-memory store, with
//! every request completed at once, the limits the reference server lacks turned off, the
//! reference server's sequence of nonces and epochs, and a backup that is a snapshot.
use std::borrow::Cow;

use sl_proto::artifact::ArtifactKind;
use sl_proto::ids::Class;
use sl_proto::wire::{DeviceState, Envelope};
use sl_server_core::entropy::CounterEntropy;
use sl_server_core::machine::Config;
use sl_server_core::mem_store::MemStore;
use sl_server_core::store::{Archived, ArtifactReport, FrameRow, Registration, TestStore};
use sl_server_core::sync_gateway::{CommitFault, SyncGateway, Witness};
use sl_server_core::types::{Alert, Deferred, DeviceKey, Reply, SessionId, StoredBlock};

use crate::server::{Fault, NewServer, ProtocolServer};

pub type SimGateway = SyncGateway<MemStore>;

/// A store that a test can make: what a server on it needs to be a `NewServer`.
pub trait NewStore: TestStore {
    /// One with nothing in it, shared with nobody.
    fn new_store() -> Self;
}

impl NewStore for MemStore {
    fn new_store() -> Self {
        MemStore::new()
    }
}

impl<S: NewStore> NewServer for SyncGateway<S> {
    fn with_versions(
        hostname: &str,
        grant: [u64; 3],
        protocol_versions: Vec<u32>,
        min_full_version: u32,
    ) -> Self {
        SyncGateway::new(
            S::new_store(),
            Config {
                protocol_versions,
                min_full_version,
                ..Config::reference(hostname, grant)
            },
            Box::new(CounterEntropy::default()),
            Witness::Snapshot,
        )
    }

    fn with_quarantine_quota(hostname: &str, grant: [u64; 3], quota: u64) -> Self {
        let mut config = Config::reference(hostname, grant);
        config.limits.quarantine_quota = quota;
        SyncGateway::new(
            S::new_store(),
            config,
            Box::new(CounterEntropy::default()),
            Witness::Snapshot,
        )
    }
}

impl<S: TestStore> ProtocolServer for SyncGateway<S> {
    fn register(&mut self, device: DeviceKey, reg: Registration) {
        SyncGateway::register(self, device, reg).expect("the store registers a device");
    }

    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) {
        SyncGateway::set_state(self, device, state).expect("the store changes a state");
    }

    fn set_clock(&mut self, now_ms: u64) {
        SyncGateway::set_clock(self, now_ms)
    }

    fn connect(&mut self, binding: [u8; 32]) -> SessionId {
        SyncGateway::connect(self, binding)
    }

    fn disconnect(&mut self, sid: SessionId) {
        SyncGateway::disconnect(self, sid)
    }

    fn on_message(&mut self, sid: SessionId, msg: Envelope) -> Reply {
        SyncGateway::on_message(self, sid, msg)
    }

    fn advance_backup(&mut self) -> Vec<(SessionId, Envelope)> {
        SyncGateway::advance_backup(self)
    }

    fn restore_from_backup(&mut self) {
        SyncGateway::restore_from_backup(self)
    }

    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]> {
        self.store().stored(device, class)
    }

    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        self.store().quarantined(device, class)
    }

    fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow> {
        self.store().frames(device, class)
    }

    fn release_quarantined(
        &mut self,
        device: &DeviceKey,
        class: Class,
    ) -> Vec<(SessionId, Envelope)> {
        SyncGateway::release_quarantined(self, device, class)
    }

    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        self.store().committed_next(device, class)
    }

    fn epoch(&self, device: &DeviceKey) -> Option<[u8; 16]> {
        self.store().epoch(device)
    }

    fn alerts(&self) -> &[Alert] {
        SyncGateway::alerts(self)
    }

    fn skipped(&self) -> u64 {
        SyncGateway::skipped(self)
    }

    fn arrivals(&self) -> &[(DeviceKey, Class)] {
        SyncGateway::arrivals(self)
    }

    fn archive_since(&self, after: u64) -> Vec<Archived> {
        self.store().archive_since(after)
    }

    fn inject(&mut self, fault: Fault) -> bool {
        match fault {
            Fault::CommitDelay { ops } => self.delay_commits(ops),
            Fault::CommitRelease => self.release(),
            Fault::CommitFail { device } => {
                self.fail_next_commit(device.map_or(CommitFault::Group, CommitFault::Device))
            }
            Fault::Crash { keep_in_flight } => self.crash(keep_in_flight),
        }
        true
    }

    fn tick(&mut self) {
        SyncGateway::tick(self)
    }

    fn quiesce(&mut self) {
        SyncGateway::quiesce(self)
    }

    fn take_deferred(&mut self) -> Vec<Deferred> {
        SyncGateway::take_deferred(self)
    }

    fn publish(&mut self, signed: &[u8], body: &[u8]) {
        SyncGateway::publish(self, signed, body).expect("the store publishes an artifact");
    }

    fn set_fleet(&mut self, kind: ArtifactKind, hardware_id: &str, version: Option<u32>) {
        SyncGateway::set_fleet(self, kind, hardware_id, version)
            .expect("the store sets a fleet default of a published version");
    }

    fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) {
        SyncGateway::set_device_artifact(self, device, kind, version)
            .expect("the store sets a device's artifact to a published version");
    }

    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
        self.store().reports(device)
    }
}
