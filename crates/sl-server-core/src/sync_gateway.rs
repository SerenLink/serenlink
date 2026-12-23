//! The core with an executor that carries out every request at once, before the next message
//! is read: what `sl-sim`'s tests and the hunt run (a test seam). It can also hold
//! commits back, fail them and crash, so the hunt reaches what an asynchronous executor does.
use std::collections::BTreeMap;

use sl_proto::artifact::ArtifactKind;
use sl_proto::ids::Class;
use sl_proto::wire::{DeviceState, Envelope};

use crate::entropy::Entropy;
use crate::machine::{Config, Core, Output};
use crate::store::{
    CommitId, CommitKind, CommitRequest, CommitResult, Outcome, Registration, Store, StoreError,
    TestStore,
};
use crate::types::{Alert, Deferred, DeviceKey, Lsn, Reply, SessionId};

/// What tells the core that commits are backed up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Witness {
    /// Nothing is ever backed up; devices trim nothing.
    Never,
    /// Everything is backed up as it commits. Tests only.
    AtCommit,
    /// `advance_backup` takes the store's snapshot and reports everything before it as
    /// archived, as the reference server's backup does.
    Snapshot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitFault {
    /// The device's savepoint fails in the next group that holds a request of it.
    Device(DeviceKey),
    /// The next group's transaction fails.
    Group,
}

enum Routed {
    Send(SessionId, Envelope),
    Close(SessionId),
}

pub struct SyncGateway<S: Store> {
    core: Core,
    store: S,
    witness: Witness,
    next_session: SessionId,
    alerts: Vec<Alert>,
    arrivals: Vec<(DeviceKey, Class)>,
    backoffs: Vec<(DeviceKey, u64)>,
    deferred: Vec<Deferred>,
    /// Groups held back by `delay_commits`, in the order they were emitted. Each stays a
    /// transaction of its own, as it would be on an asynchronous executor.
    held: Vec<Vec<CommitRequest>>,
    delay_ticks: u32,
    fail: Option<CommitFault>,
    /// Every backup mark the store failed to write, in order.
    backup_errors: Vec<StoreError>,
    /// Every report the store failed to keep, in order. Reports are advisory: nothing waits
    /// on them.
    report_errors: Vec<StoreError>,
}

impl<S: Store> SyncGateway<S> {
    pub fn new(store: S, config: Config, entropy: Box<dyn Entropy>, witness: Witness) -> Self {
        Self {
            core: Core::new(config, entropy),
            store,
            witness,
            next_session: 1,
            alerts: Vec::new(),
            arrivals: Vec::new(),
            backoffs: Vec::new(),
            deferred: Vec::new(),
            held: Vec::new(),
            delay_ticks: 0,
            fail: None,
            backup_errors: Vec::new(),
            report_errors: Vec::new(),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Every alert raised, in order.
    pub fn alerts(&self) -> &[Alert] {
        &self.alerts
    }

    /// Messages and reports from a later protocol that were skipped.
    pub fn skipped(&self) -> u64 {
        self.core.skipped()
    }

    /// Every frame committed past its class's mark, in commit order.
    pub fn arrivals(&self) -> &[(DeviceKey, Class)] {
        &self.arrivals
    }

    /// Every wait the core asked the shell to enforce, as `(device, until_ms)`.
    pub fn backoffs(&self) -> &[(DeviceKey, u64)] {
        &self.backoffs
    }

    /// Every failure to write backup marks, in order. A backup during which one fails is
    /// abandoned: `advance_backup` announces nothing and takes no snapshot.
    pub fn backup_errors(&self) -> &[StoreError] {
        &self.backup_errors
    }

    /// Every report the store failed to keep, in order.
    pub fn report_errors(&self) -> &[StoreError] {
        &self.report_errors
    }

    pub fn register(&mut self, device: DeviceKey, reg: Registration) -> Result<(), StoreError> {
        self.store.register(device, reg)?;
        self.core.forget_unknown(&device);
        Ok(())
    }

    pub fn set_state(&mut self, device: &DeviceKey, state: DeviceState) -> Result<(), StoreError> {
        self.store.set_state(device, state)?;
        self.core.on_state_changed(device, state);
        self.route(None);
        Ok(())
    }

    pub fn set_clock(&mut self, now_ms: u64) {
        self.core.on_tick(now_ms);
        self.route(None);
    }

    /// A connection is up; `binding` is its channel binding.
    pub fn connect(&mut self, binding: [u8; 32]) -> SessionId {
        let sid = self.next_session;
        self.next_session += 1;
        self.core.on_connect(sid, binding);
        sid
    }

    pub fn disconnect(&mut self, sid: SessionId) {
        self.core.on_disconnect(sid);
        self.route(None);
    }

    pub fn on_message(&mut self, sid: SessionId, msg: Envelope) -> Reply {
        self.core.on_message(sid, msg);
        self.route(Some(sid))
    }

    /// Hold every commit until `ticks` more ticks have passed.
    pub fn delay_commits(&mut self, ticks: u32) {
        self.delay_ticks = self.delay_ticks.max(ticks);
    }

    pub fn fail_next_commit(&mut self, fault: CommitFault) {
        self.fail = Some(fault);
    }

    /// One step of the outside world has passed.
    pub fn tick(&mut self) {
        if self.delay_ticks == 0 {
            return;
        }
        self.delay_ticks -= 1;
        if self.delay_ticks == 0 {
            self.release();
        }
    }

    /// Apply the held commits now. What they produce goes to `take_deferred`.
    pub fn release(&mut self) {
        self.delay_ticks = 0;
        for group in std::mem::take(&mut self.held) {
            self.apply(group);
        }
        self.route(None);
    }

    /// Faults stop: held commits are applied and no fault is armed.
    pub fn quiesce(&mut self) {
        self.fail = None;
        self.release();
    }

    /// The process dies. Commits on their way to the database land (`keep_in_flight`) or not;
    /// everything in memory is lost, and devices are loaded again at their next Hello.
    pub fn crash(&mut self, keep_in_flight: bool) {
        for group in std::mem::take(&mut self.held) {
            if keep_in_flight && let Ok(results) = self.store.commit(&group) {
                self.count_arrivals(&group, &results);
            }
        }
        self.delay_ticks = 0;
        self.fail = None;
        self.deferred.clear();
        self.core.restart();
    }

    pub fn take_deferred(&mut self) -> Vec<Deferred> {
        std::mem::take(&mut self.deferred)
    }

    /// Carry out the core's outputs; what belongs to `current` makes up the reply.
    fn route(&mut self, current: Option<SessionId>) -> Reply {
        let mut reply = Reply::default();
        for routed in self.drive() {
            match routed {
                Routed::Send(sid, msg) if Some(sid) == current => reply.out.push(msg),
                Routed::Close(sid) if Some(sid) == current => reply.close = true,
                Routed::Send(sid, msg) => self.defer(sid, Some(msg)),
                Routed::Close(sid) => self.defer(sid, None),
            }
        }
        if let Some(sid) = current {
            // What was already waiting for this session goes out first.
            let (mut earlier, closed) = self.take_deferred_for(sid);
            earlier.append(&mut reply.out);
            reply.out = earlier;
            reply.close |= closed;
        }
        reply
    }

    /// Take everything waiting for `sid` out of `deferred`, in order, leaving the rest.
    fn take_deferred_for(&mut self, sid: SessionId) -> (Vec<Envelope>, bool) {
        let (mine, rest): (Vec<Deferred>, Vec<Deferred>) = std::mem::take(&mut self.deferred)
            .into_iter()
            .partition(|d| d.sid == sid);
        self.deferred = rest;
        let closed = mine.iter().any(|d| d.close);
        (mine.into_iter().flat_map(|d| d.out).collect(), closed)
    }

    fn defer(&mut self, sid: SessionId, msg: Option<Envelope>) {
        let close = msg.is_none();
        if let Some(last) = self.deferred.last_mut()
            && last.sid == sid
            && !last.close
        {
            last.out.extend(msg);
            last.close = close;
            return;
        }
        self.deferred.push(Deferred {
            sid,
            out: msg.into_iter().collect(),
            close,
        });
    }

    /// Run the core until it asks for nothing more; return its messages and closes in order.
    fn drive(&mut self) -> Vec<Routed> {
        let mut routed = Vec::new();
        loop {
            let outputs = self.core.take_outputs();
            if outputs.is_empty() {
                return routed;
            }
            let mut group = Vec::new();
            for output in outputs {
                match output {
                    Output::Send(sid, msg) => routed.push(Routed::Send(sid, msg)),
                    Output::Close(sid) | Output::Refuse(sid) => routed.push(Routed::Close(sid)),
                    Output::Evict(_) => {}
                    Output::Alert(alert) => self.alerts.push(alert),
                    Output::Load {
                        device,
                        epochs_since_ms,
                    } => {
                        let record = self.store.load_device(&device, epochs_since_ms);
                        self.core.on_loaded(device, record);
                    }
                    Output::Commit(request) => group.push(request),
                    Output::RecordBackup {
                        device,
                        epoch,
                        backed_up_next,
                    } => {
                        if let Err(e) = self.store.record_backup(&device, &epoch, backed_up_next) {
                            self.backup_errors.push(e);
                        }
                    }
                    Output::Backoff { device, until_ms } => self.backoffs.push((device, until_ms)),
                    Output::ReadChunk {
                        sid,
                        sha256,
                        offset,
                        len,
                        ..
                    } => {
                        let chunk = self.store.read_chunk(&sha256, offset, len);
                        self.core.on_chunk_read(sid, chunk);
                    }
                    Output::RecordReport(report) => {
                        if let Err(e) = self.store.record_report(&report) {
                            self.report_errors.push(e);
                        }
                    }
                }
            }
            if !group.is_empty() {
                self.execute(group);
            }
        }
    }

    fn execute(&mut self, group: Vec<CommitRequest>) {
        if self.delay_ticks > 0 {
            self.held.push(group);
        } else {
            self.apply(group);
        }
    }

    fn apply(&mut self, group: Vec<CommitRequest>) {
        let fault = match self.fail {
            Some(CommitFault::Group) => self.fail.take(),
            Some(CommitFault::Device(device)) if group.iter().any(|r| r.device == device) => {
                self.fail.take()
            }
            _ => None,
        };
        let results: Vec<CommitResult> = match fault {
            Some(CommitFault::Group) => group
                .iter()
                .map(|r| CommitResult {
                    id: r.id,
                    outcome: Outcome::Failed,
                })
                .collect(),
            _ => {
                let applied = match fault {
                    Some(CommitFault::Device(device)) => {
                        let rest: Vec<CommitRequest> = group
                            .iter()
                            .filter(|r| r.device != device)
                            .cloned()
                            .collect();
                        self.store.commit(&rest)
                    }
                    _ => self.store.commit(&group),
                };
                let mut by_id: BTreeMap<CommitId, Outcome> = applied
                    .map(|results| results.into_iter().map(|r| (r.id, r.outcome)).collect())
                    .unwrap_or_default();
                group
                    .iter()
                    .map(|r| CommitResult {
                        id: r.id,
                        outcome: by_id.remove(&r.id).unwrap_or(Outcome::Failed),
                    })
                    .collect()
            }
        };
        let archived = self.count_arrivals(&group, &results);
        for result in results {
            self.core.on_committed(result);
        }
        if self.witness == Witness::AtCommit
            && let Some(lsn) = archived
        {
            self.core.on_archived(lsn);
        }
    }

    /// Record the group's committed frames; returns the newest position one committed at.
    fn count_arrivals(&mut self, group: &[CommitRequest], results: &[CommitResult]) -> Option<Lsn> {
        let mut newest = None;
        for (request, result) in group.iter().zip(results) {
            if let (CommitKind::Frame { row, .. }, Outcome::Committed { lsn }) =
                (&request.kind, result.outcome)
            {
                self.arrivals.push((request.device, row.class));
                newest = newest.max(Some(lsn));
            }
        }
        newest
    }
}

impl<S: TestStore> SyncGateway<S> {
    pub fn publish(&mut self, signed: &[u8], body: &[u8]) -> Result<(), StoreError> {
        self.store.publish(signed, body)
    }

    /// Set the fleet default in the store, then tell the core what the store now holds.
    /// Offers it causes go to `take_deferred`.
    pub fn set_fleet(
        &mut self,
        kind: ArtifactKind,
        hardware_id: &str,
        version: Option<u32>,
    ) -> Result<(), StoreError> {
        self.store.set_fleet(kind, hardware_id, version)?;
        let default = self.store.fleet()?.remove(&(kind, hardware_id.into()));
        self.core.on_fleet(kind, hardware_id, default);
        self.route(None);
        Ok(())
    }

    /// Set the device's pin in the store, then hand the core the device's
    /// whole set as the store now holds it. Offers it causes go to `take_deferred`.
    pub fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) -> Result<(), StoreError> {
        self.store.set_device_artifact(device, kind, version)?;
        let artifacts = self
            .store
            .load_device(device, 0)?
            .map(|rec| rec.artifacts)
            .unwrap_or_default();
        self.core.on_device_artifacts(device, artifacts);
        self.route(None);
        Ok(())
    }

    /// Drop every quarantined frame the store keeps of the class, then tell the core what is
    /// left. Returns the Credits that had been withheld, behind what was already waiting for
    /// their sessions.
    pub fn release_quarantined(
        &mut self,
        device: &DeviceKey,
        class: Class,
    ) -> Vec<(SessionId, Envelope)> {
        self.store.release_quarantined(device, class);
        // A device the store cannot read now is loaded, with its count, at its next Hello.
        if let Ok(Some(record)) = self.store.load_device(device, u64::MAX) {
            self.core
                .on_quarantine_released(device, record.quarantined_bytes);
        }
        let routed = self.drive();
        self.collect(routed)
    }

    /// The messages in `routed`, each session's behind what already waited for it; closes wait
    /// in `deferred`.
    fn collect(&mut self, routed: Vec<Routed>) -> Vec<(SessionId, Envelope)> {
        let mut out = Vec::new();
        let mut drained = Vec::new();
        for routed in routed {
            match routed {
                Routed::Send(sid, msg) => {
                    if !drained.contains(&sid) {
                        drained.push(sid);
                        let (earlier, closed) = self.take_deferred_for(sid);
                        out.extend(earlier.into_iter().map(|m| (sid, m)));
                        if closed {
                            self.defer(sid, None);
                        }
                    }
                    out.push((sid, msg));
                }
                Routed::Close(sid) => self.defer(sid, None),
            }
        }
        out
    }

    /// The server finishes a backup: under `Snapshot`, everything committed is archived and
    /// active sessions hear it. Returns those Acks.
    ///
    /// The backup marks are written (`RecordBackup`, carried out inside `drive`) before the
    /// snapshot is taken, so the snapshot holds them: a restore to it never lowers a
    /// `backed_up_next` a device has been sent and may have trimmed to.
    ///
    /// If a mark cannot be written, the backup is abandoned: no Ack goes out, no snapshot is
    /// taken (the previous one stays the restore point), and the error is kept in
    /// `backup_errors`. The core has already taken the marks as archived, so the process is
    /// restarted exactly as `crash(true)` restarts it: held commits land, since only the
    /// process stopped and they were already on their way to the database; messages waiting
    /// in `deferred` are dropped with the sessions they were for; no fault stays armed. Devices
    /// are loaded again, from the marks the store holds, at their next Hello.
    ///
    /// This withholding is the test witness's, where the store's snapshot is the restore point.
    /// In production the backup marks are advisory and a failed write withholds nothing.
    ///
    /// Messages already waiting in `deferred` for a session are returned ahead of its Acks.
    pub fn advance_backup(&mut self) -> Vec<(SessionId, Envelope)> {
        let mut acks = Vec::new();
        if self.witness == Witness::Snapshot {
            let failures = self.backup_errors.len();
            self.core.on_archived(self.store.current_lsn());
            let routed = self.drive();
            if self.backup_errors.len() > failures {
                self.crash(true);
                return Vec::new();
            }
            acks = self.collect(routed);
        }
        self.store.snapshot();
        acks
    }

    /// Lose everything since the last backup, as a point-in-time restore does. Every session
    /// drops, and so does everything the process held. The core keeps its entropy, so no epoch
    /// it draws afterwards is one the device has held.
    ///
    /// Under `AtCommit` everything is backed up as it commits, so the newest backup is the
    /// store as it stands and nothing committed is lost: devices were told it was backed up.
    pub fn restore_from_backup(&mut self) {
        if self.witness != Witness::AtCommit {
            self.store.restore();
        }
        self.held.clear();
        self.delay_ticks = 0;
        self.fail = None;
        self.deferred.clear();
        self.core.restart();
    }
}
