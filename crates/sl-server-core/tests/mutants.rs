//! Tests written to kill the mutants `cargo mutants -p sl-server-core` left alive.
//!
//! The first half breaks a store in one way at a time and sees the contract (`check_store`)
//! catch it. Each fault is one that only the check it is named after looks for, so if that
//! check did nothing, the contract would pass the broken store.
mod common;

use std::borrow::Cow;
use std::collections::BTreeSet;

use common::*;
use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::{Signer, auth_message};
use sl_proto::block::{Block, MAX_BLOCK_BYTES, block_hash};
use sl_proto::ids::Class;
use sl_proto::v2::identity::{Challenged, verify_identity};
use sl_proto::value::Value;
use sl_proto::wire::{Auth, Body, DeviceState, Envelope};
use sl_server_core::check::{Body as BlockBody, MAX_RECORDS, Verdict, check_batch, read_body};
use sl_server_core::contract::check_store;
use sl_server_core::entropy::CounterEntropy;
use sl_server_core::limits::{DamageLedger, Limits};
use sl_server_core::machine::{Config, Core, Output};
use sl_server_core::mem_store::MemStore;
use sl_server_core::store::{
    Archived, ArtifactReport, BatchRow, BatchStatus, CommitKind, CommitRequest, CommitResult,
    DeviceRecord, EpochReason, Fleet, Outcome, Registration, Store, StoreError, TestStore,
};
use sl_server_core::sync_gateway::{CommitFault, SyncGateway, Witness};
use sl_server_core::test_identity;
use sl_server_core::types::{DeviceKey, Epoch, Lsn, Reply, StoredBlock};

/// One way a store can break its contract.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    UnknownLoadsAsKnown,
    KeyLost,
    HardwareLost,
    CertificateLost,
    /// One default per kind, whatever the hardware.
    HardwareIgnored,
    NoCommitPosition,
    /// Not a fault: a commit position later than the commit's, which a store may report.
    LateCommitPosition,
    AnyCurrentEpochTakesBatches,
    BatchBehindTheMarkTaken,
    BatchesStandAlone,
    PositionsDoNotGrow,
    NeverRetired,
    QuarantinedBytesLost,
    NoP2Stored,
    NoBackupMarks,
    NoRestore,
    /// A restore that also takes back a registry change made after the snapshot.
    RegistryRolledBack,
    /// A restore that leaves the batch archive as it was.
    ArchiveNotRestored,
    RevocationLost,
    StateChangeUnchecked,
    EveryEpochLoaded,
    UnknownDevicesCommit,
    HeldEpochIssuedAgain,
}

/// `MemStore` with one fault.
struct Broken {
    inner: MemStore,
    fault: Fault,
    held: BTreeSet<(DeviceKey, Epoch)>,
    /// DEVICE's state when the snapshot was taken.
    snapshot_state: Option<DeviceState>,
    /// The archive as it stood when a restore left it alone.
    unrestored_archive: Option<Vec<Archived>>,
}

impl Broken {
    fn new(fault: Fault) -> Self {
        Self {
            inner: MemStore::new(),
            fault,
            held: BTreeSet::new(),
            snapshot_state: None,
            unrestored_archive: None,
        }
    }

    fn current(&mut self, device: &DeviceKey) -> Option<DeviceRecord> {
        self.inner.load_device(device, 0).expect("load")
    }

    /// The requests as this store misreads them.
    fn rewritten(&mut self, group: &[CommitRequest]) -> Vec<CommitRequest> {
        let mut out = Vec::new();
        for request in group {
            let mut request = request.clone();
            let current = self.current(&request.device);
            let renews = group.iter().any(|r| {
                r.device == request.device && matches!(r.kind, CommitKind::NewEpoch { .. })
            });
            match (&mut request.kind, self.fault, current) {
                (
                    CommitKind::Batch { epoch, .. },
                    Fault::AnyCurrentEpochTakesBatches,
                    Some(rec),
                ) if !renews => {
                    if let Some(now) = rec.epoch {
                        *epoch = now;
                    }
                }
                (
                    CommitKind::Batch { from_next, row, .. },
                    Fault::BatchBehindTheMarkTaken,
                    Some(rec),
                ) if !renews => {
                    let mark = rec.classes[row.class.index()].committed_next;
                    if *from_next < mark {
                        *from_next = mark;
                    }
                }
                (CommitKind::SetState { from, state }, Fault::RevocationLost, _)
                    if *state == DeviceState::Revoked =>
                {
                    *state = *from;
                }
                (CommitKind::SetState { from, .. }, Fault::StateChangeUnchecked, Some(rec)) => {
                    *from = rec.state
                }
                _ => {}
            }
            out.push(request);
        }
        out
    }
}

impl Store for Broken {
    fn register(&mut self, device: DeviceKey, mut reg: Registration) -> Result<(), StoreError> {
        match self.fault {
            Fault::KeyLost => reg.public_key = [0; 32],
            Fault::HardwareLost => reg.hardware_id.clear(),
            Fault::CertificateLost => reg.certificate.clear(),
            _ => {}
        }
        self.inner.register(device, reg)
    }

    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) -> Result<(), StoreError> {
        self.inner.set_state(device, state)
    }

    fn load_device(
        &mut self,
        device: &DeviceKey,
        epochs_since_ms: u64,
    ) -> Result<Option<DeviceRecord>, StoreError> {
        let since = if self.fault == Fault::EveryEpochLoaded {
            0
        } else {
            epochs_since_ms
        };
        let Some(mut rec) = self.inner.load_device(device, since)? else {
            if self.fault == Fault::UnknownLoadsAsKnown {
                return Ok(Some(record(DeviceState::Active)));
            }
            return Ok(None);
        };
        match self.fault {
            Fault::NoCommitPosition => rec.classes.iter_mut().for_each(|c| c.commit_lsn = Lsn(0)),
            Fault::LateCommitPosition => rec
                .classes
                .iter_mut()
                .filter(|c| c.committed_next > 0)
                .for_each(|c| c.commit_lsn.0 += 1000),
            Fault::NeverRetired => rec.retired = false,
            Fault::QuarantinedBytesLost => rec.quarantined_bytes = [0; 3],
            _ => {}
        }
        Ok(Some(rec))
    }

    fn commit(&mut self, group: &[CommitRequest]) -> Result<Vec<CommitResult>, StoreError> {
        let group = self.rewritten(group);
        let unknown: Vec<bool> = group
            .iter()
            .map(|r| self.current(&r.device).is_none())
            .collect();
        let mut results = self.inner.commit(&group)?;
        if self.fault == Fault::BatchesStandAlone {
            let devices: BTreeSet<DeviceKey> = group.iter().map(|r| r.device).collect();
            for device in devices {
                let mine: Vec<usize> = (0..group.len())
                    .filter(|&i| group[i].device == device)
                    .collect();
                let all_batches = mine
                    .iter()
                    .all(|&i| matches!(group[i].kind, CommitKind::Batch { .. }));
                let all_stale = mine.iter().all(|&i| results[i].outcome == Outcome::Stale);
                if mine.len() > 1 && all_batches && all_stale {
                    for i in mine {
                        results[i] = self.inner.commit(&group[i..=i])?[0];
                    }
                }
            }
        }
        for (i, (request, result)) in group.iter().zip(results.iter_mut()).enumerate() {
            if self.fault == Fault::UnknownDevicesCommit && unknown[i] {
                result.outcome = Outcome::Committed {
                    lsn: self.inner.current_lsn(),
                };
            }
            if let CommitKind::NewEpoch { epoch, .. } = request.kind {
                let key = (request.device, epoch);
                if result.outcome == Outcome::Stale
                    && self.fault == Fault::HeldEpochIssuedAgain
                    && self.held.contains(&key)
                {
                    result.outcome = Outcome::Committed {
                        lsn: self.inner.current_lsn(),
                    };
                }
                if matches!(result.outcome, Outcome::Committed { .. }) {
                    self.held.insert(key);
                }
            }
            if self.fault == Fault::PositionsDoNotGrow
                && let Outcome::Committed { .. } = result.outcome
            {
                result.outcome = Outcome::Committed { lsn: Lsn(1) };
            }
        }
        Ok(results)
    }

    fn record_backup(
        &mut self,
        device: &DeviceKey,
        epoch: &Epoch,
        backed_up_next: [u64; 3],
    ) -> Result<(), StoreError> {
        if self.fault == Fault::NoBackupMarks {
            return Ok(());
        }
        self.inner.record_backup(device, epoch, backed_up_next)
    }

    fn read_chunk(
        &mut self,
        sha256: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, StoreError> {
        self.inner.read_chunk(sha256, offset, len)
    }
    fn record_report(&mut self, report: &ArtifactReport) -> Result<(), StoreError> {
        self.inner.record_report(report)
    }
    fn fleet(&mut self) -> Result<Fleet, StoreError> {
        self.inner.fleet()
    }
}

impl TestStore for Broken {
    fn snapshot(&mut self) {
        self.snapshot_state = self.current(&DEVICE).map(|rec| rec.state);
        self.inner.snapshot()
    }

    fn restore(&mut self) {
        match self.fault {
            Fault::NoRestore => {}
            Fault::RegistryRolledBack => {
                self.inner.restore();
                if let Some(state) = self.snapshot_state {
                    self.inner.set_state(&DEVICE, state).expect("set state");
                }
            }
            Fault::ArchiveNotRestored => {
                self.unrestored_archive = Some(self.inner.archive_since(0));
                self.inner.restore();
            }
            _ => self.inner.restore(),
        }
    }

    fn current_lsn(&self) -> Lsn {
        let lsn = self.inner.current_lsn();
        if self.fault == Fault::PositionsDoNotGrow {
            lsn.min(Lsn(1))
        } else {
            lsn
        }
    }

    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]> {
        if self.fault == Fault::NoP2Stored && class == Class::P2 {
            return Cow::Borrowed(&[]);
        }
        self.inner.stored(device, class)
    }

    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        self.inner.quarantined(device, class)
    }

    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        self.inner.committed_next(device, class)
    }

    fn epoch(&self, device: &DeviceKey) -> Option<Epoch> {
        self.inner.epoch(device)
    }

    fn batch_rows(&self, device: &DeviceKey, class: Class) -> usize {
        self.inner.batch_rows(device, class)
    }

    fn archive_since(&self, after: u64) -> Vec<Archived> {
        match &self.unrestored_archive {
            Some(kept) => kept
                .iter()
                .filter(|a| a.batch_no > after)
                .cloned()
                .collect(),
            None => self.inner.archive_since(after),
        }
    }

    fn publish(&mut self, signed: &[u8], body: &[u8]) -> Result<(), StoreError> {
        self.inner.publish(signed, body)
    }
    fn set_fleet(
        &mut self,
        kind: ArtifactKind,
        hardware_id: &str,
        version: Option<u32>,
    ) -> Result<(), StoreError> {
        if self.fault == Fault::HardwareIgnored {
            let others = self.inner.fleet()?.into_keys();
            for (_, other) in others.filter(|(k, id)| *k == kind && id != hardware_id) {
                self.inner.set_fleet(kind, &other, None)?;
            }
        }
        self.inner.set_fleet(kind, hardware_id, version)
    }
    fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) -> Result<(), StoreError> {
        self.inner.set_device_artifact(device, kind, version)
    }
    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
        self.inner.reports(device)
    }
}

fn contract_on(fault: Fault) {
    check_store(|| Broken::new(fault));
}

#[test]
#[should_panic]
fn the_contract_catches_an_unknown_device_that_loads() {
    contract_on(Fault::UnknownLoadsAsKnown);
}

#[test]
#[should_panic]
fn the_contract_catches_a_lost_public_key() {
    contract_on(Fault::KeyLost);
}

#[test]
#[should_panic]
fn the_contract_catches_a_lost_hardware_id() {
    contract_on(Fault::HardwareLost);
}

#[test]
#[should_panic]
fn the_contract_catches_a_lost_certificate() {
    contract_on(Fault::CertificateLost);
}

#[test]
#[should_panic]
fn the_contract_catches_a_default_that_ignores_the_hardware() {
    contract_on(Fault::HardwareIgnored);
}

#[test]
#[should_panic]
fn the_contract_catches_a_mark_without_its_commit_position() {
    contract_on(Fault::NoCommitPosition);
}

#[test]
fn the_contract_takes_a_commit_position_later_than_the_commit() {
    contract_on(Fault::LateCommitPosition);
}

#[test]
#[should_panic]
fn the_contract_catches_a_batch_taken_under_another_epoch() {
    contract_on(Fault::AnyCurrentEpochTakesBatches);
}

#[test]
#[should_panic]
fn the_contract_catches_a_batch_taken_behind_the_mark() {
    contract_on(Fault::BatchBehindTheMarkTaken);
}

#[test]
#[should_panic]
fn the_contract_catches_a_devices_batches_that_do_not_fall_together() {
    contract_on(Fault::BatchesStandAlone);
}

#[test]
#[should_panic]
fn the_contract_catches_positions_that_do_not_grow() {
    contract_on(Fault::PositionsDoNotGrow);
}

#[test]
#[should_panic]
fn the_contract_catches_a_retirement_that_does_not_load() {
    contract_on(Fault::NeverRetired);
}

#[test]
#[should_panic]
fn the_contract_catches_quarantined_bytes_not_counted() {
    contract_on(Fault::QuarantinedBytesLost);
}

#[test]
#[should_panic]
fn the_contract_catches_a_block_not_stored() {
    contract_on(Fault::NoP2Stored);
}

#[test]
#[should_panic]
fn the_contract_catches_backup_marks_not_written() {
    contract_on(Fault::NoBackupMarks);
}

#[test]
#[should_panic]
fn the_contract_catches_a_restore_that_returns_nothing() {
    contract_on(Fault::NoRestore);
}

// Each of the next two is caught by one check only: the restore check reads no archive, and
// the archive check changes no state after its snapshot.

#[test]
#[should_panic(expected = "a restore keeps the registry's changes")]
fn the_contract_catches_a_restore_that_takes_back_the_registry() {
    contract_on(Fault::RegistryRolledBack);
}

#[test]
#[should_panic(expected = "a restore takes the archive back to the snapshot")]
fn the_contract_catches_a_restore_that_keeps_the_archive() {
    contract_on(Fault::ArchiveNotRestored);
}

#[test]
#[should_panic]
fn the_contract_catches_a_state_change_that_does_not_apply() {
    contract_on(Fault::RevocationLost);
}

#[test]
#[should_panic]
fn the_contract_catches_a_state_change_not_checked_against_its_from() {
    contract_on(Fault::StateChangeUnchecked);
}

#[test]
#[should_panic]
fn the_contract_catches_old_epochs_loaded() {
    contract_on(Fault::EveryEpochLoaded);
}

#[test]
#[should_panic]
fn the_contract_catches_an_unknown_device_that_commits() {
    contract_on(Fault::UnknownDevicesCommit);
}

#[test]
#[should_panic]
fn the_contract_catches_an_epoch_issued_twice() {
    contract_on(Fault::HeldEpochIssuedAgain);
}

// The store.

#[test]
fn a_stored_block_that_starts_past_zero_is_decoded_and_kept() {
    let mut store = MemStore::new();
    store
        .register(
            DEVICE,
            test_identity::registration(&DEVICE, [7; 32], DeviceState::Active),
        )
        .unwrap();
    let row = |first_seq: u64| {
        let mut block = Block::new(1, 1);
        for seq in first_seq..first_seq + 2 {
            block.push_sample(1, seq, Value::I64(seq as i64));
        }
        let mut bytes = Vec::new();
        block.encode(&mut bytes);
        BatchRow {
            class: Class::P0,
            first_seq,
            end_seq: first_seq + 2,
            cursor_seq: first_seq,
            format_version: 1,
            compression: 0,
            hash: block_hash(&bytes),
            chain: [0; 16],
            boot_id: Some(1),
            status: BatchStatus::Stored,
            block: Some(bytes),
            received_at_ms: 0,
        }
    };
    let epoch = [1; 16];
    let group = [
        CommitRequest {
            id: 1,
            device: DEVICE,
            kind: CommitKind::NewEpoch {
                replaces: None,
                epoch,
                reason: EpochReason::First,
                issued_at_ms: 0,
            },
        },
        CommitRequest {
            id: 2,
            device: DEVICE,
            kind: CommitKind::Batch {
                epoch,
                from_next: 0,
                row: row(0),
            },
        },
        CommitRequest {
            id: 3,
            device: DEVICE,
            kind: CommitKind::Batch {
                epoch,
                from_next: 2,
                row: row(2),
            },
        },
    ];
    store.commit(&group).unwrap();
    let firsts: Vec<u64> = store
        .stored(&DEVICE, Class::P0)
        .iter()
        .map(|s| s.first_seq)
        .collect();
    assert_eq!(firsts, [0, 2]);
}

#[test]
fn quarantined_batches_are_counted_each() {
    let mut store = MemStore::new();
    store
        .register(
            DEVICE,
            test_identity::registration(&DEVICE, [7; 32], DeviceState::Active),
        )
        .unwrap();
    assert_eq!(store.quarantined(&DEVICE, Class::P1), 0);
    let epoch = [1; 16];
    let row = |first_seq: u64| BatchRow {
        class: Class::P1,
        first_seq,
        end_seq: first_seq + 1,
        cursor_seq: first_seq,
        format_version: 1,
        compression: 0,
        hash: block_hash(&[0xff; 40]),
        chain: [0; 16],
        boot_id: None,
        status: BatchStatus::Quarantined,
        block: Some(vec![0xff; 40]),
        received_at_ms: 0,
    };
    let mut group = vec![CommitRequest {
        id: 1,
        device: DEVICE,
        kind: CommitKind::NewEpoch {
            replaces: None,
            epoch,
            reason: EpochReason::First,
            issued_at_ms: 0,
        },
    }];
    for seq in 0..2 {
        group.push(CommitRequest {
            id: 2 + seq,
            device: DEVICE,
            kind: CommitKind::Batch {
                epoch,
                from_next: seq,
                row: row(seq),
            },
        });
    }
    store.commit(&group).unwrap();
    assert_eq!(store.quarantined(&DEVICE, Class::P1), 2);
    assert_eq!(store.quarantined(&DEVICE, Class::P0), 0);
}

#[test]
fn the_column_values_are_the_schemas() {
    let reasons = [
        EpochReason::First,
        EpochReason::Stale,
        EpochReason::BelowMark,
        EpochReason::Conflict,
        EpochReason::Resync,
    ]
    .map(EpochReason::as_str);
    assert_eq!(
        reasons,
        ["first", "stale", "below_mark", "conflict", "resync"]
    );
    let statuses = [BatchStatus::Stored, BatchStatus::Quarantined].map(BatchStatus::as_str);
    assert_eq!(statuses, ["stored", "quarantined"]);
}

// The checks a batch passes.

#[test]
fn a_block_of_exactly_the_largest_size_is_taken() {
    let b = junk(START, Class::P2, 0, MAX_BLOCK_BYTES);
    assert!(matches!(check_batch(b), Verdict::Intact { .. }));
    let b = junk(START, Class::P2, 0, MAX_BLOCK_BYTES + 1);
    assert_eq!(check_batch(b), Verdict::Malformed);
}

fn block_of(records: u32) -> (Vec<u8>, [u8; 16]) {
    let mut block = Block::new(1, 1);
    for seq in 0..u64::from(records) {
        block.push_sample(1, seq, Value::I64(0));
    }
    let mut bytes = Vec::new();
    block.encode(&mut bytes);
    let hash = block_hash(&bytes);
    (bytes, hash)
}

#[test]
fn a_block_of_exactly_the_most_records_is_read() {
    let (bytes, hash) = block_of(MAX_RECORDS);
    assert!(bytes.len() <= MAX_BLOCK_BYTES);
    assert!(matches!(
        read_body(1, 0, &bytes, &hash, MAX_RECORDS),
        BlockBody::Block(b) if b.record_count() == MAX_RECORDS
    ));
}

#[test]
fn a_block_of_one_record_too_many_is_unreadable_though_it_decodes() {
    let (bytes, hash) = block_of(MAX_RECORDS + 1);
    assert!(bytes.len() <= MAX_BLOCK_BYTES);
    assert_eq!(
        read_body(1, 0, &bytes, &hash, MAX_RECORDS + 1),
        BlockBody::Unreadable
    );
}

// The limits.

#[test]
fn a_second_damaged_batch_does_not_make_the_first_forget_its_count() {
    let limits = Limits::production();
    let mut damage = DamageLedger::default();
    damage.record(&limits, Class::P0, 1);
    damage.record(&limits, Class::P0, 1);
    damage.record(&limits, Class::P0, 2);
    assert!(
        damage.record(&limits, Class::P0, 1).alert,
        "the third arrival of seq 1"
    );
}

// The core.

fn hello_with(cursors: usize, versions: Vec<u32>) -> Envelope {
    let Some(Body::Hello(mut h)) = hello(&[], [0; 3]).body else {
        unreachable!()
    };
    let first = h.cursors[0].clone();
    h.cursors.resize(cursors, first);
    h.protocol_versions = versions;
    Envelope::of(Body::Hello(h))
}

/// Whether a Hello on a fresh session is taken (the device is loaded) or closed.
fn hello_taken(msg: Envelope) -> bool {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, msg);
    let out = core.take_outputs();
    let loads = out.iter().any(|o| matches!(o, Output::Load { .. }));
    assert_ne!(loads, closed(&out, 1), "{out:?}");
    loads
}

#[test]
fn a_hello_is_bounded_and_names_this_protocol() {
    assert!(hello_taken(hello_with(3, vec![1])));
    assert!(!hello_taken(hello_with(4, vec![1])), "four cursors");
    assert!(
        hello_taken(hello_with(3, vec![1, 2, 3, 4, 5, 6, 7, 8])),
        "eight versions"
    );
    assert!(
        !hello_taken(hello_with(3, (1..=9).collect())),
        "nine versions"
    );
    assert!(!hello_taken(hello_with(3, vec![2])), "not this protocol");
}

#[test]
fn a_disconnected_session_is_forgotten() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_disconnect(1);
    core.on_message(1, hello(&[], [0; 3]));
    let out = core.take_outputs();
    assert_eq!(out, [Output::Close(1)]);
}

#[test]
fn a_batch_checked_off_the_cores_thread_is_taken() {
    let mut core = reference();
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 1);
    core.on_checked_batch(1, check_batch(batch(START, Class::P0, 0, 1)));
    let out = core.take_outputs();
    assert_eq!(commits(&out).len(), 1);
    let out = commit_all(&mut core, &out, 2);
    assert_eq!(acks(&out, 1), [(0, 1, 0)]);
}

/// Whether the core keeps the bytes of each batch, sent in turn and committed, under `quota`.
fn kept_under(quota: u64, batches: Vec<sl_proto::wire::Batch>) -> Vec<bool> {
    let mut config = Config::reference(HOST, GRANT);
    config.limits.quarantine_quota = quota;
    let mut core = with_config(config);
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 1);
    let mut kept = Vec::new();
    for (i, b) in batches.into_iter().enumerate() {
        let out = send(&mut core, 1, b);
        let requests = commits(&out);
        let CommitKind::Batch { row, .. } = &requests[0].kind else {
            panic!("{out:?}")
        };
        kept.push(row.block.is_some());
        commit_all(&mut core, &out, 2 + i as u64);
    }
    kept
}

#[test]
fn a_quarantined_batch_larger_than_the_quota_is_not_kept() {
    assert_eq!(kept_under(10, vec![junk(START, Class::P1, 0, 40)]), [false]);
}

#[test]
fn stored_batches_do_not_count_toward_the_quarantine_quota() {
    let stored = sized(START, Class::P1, 0, 30);
    let unreadable = junk(chain_of(&stored), Class::P1, 1, 80);
    assert!(stored.block.len() as u64 + 80 > 100);
    assert_eq!(kept_under(100, vec![stored, unreadable]), [true, true]);
}

// The synchronous gateway.

fn gateway() -> SyncGateway<MemStore> {
    let mut g = SyncGateway::new(
        MemStore::new(),
        Config::reference(HOST, GRANT),
        Box::new(CounterEntropy::default()),
        Witness::Never,
    );
    g.register(
        DEVICE,
        test_identity::registration(&DEVICE, signer().public_key(), DeviceState::Active),
    )
    .unwrap();
    g
}

fn auth_reply(g: &mut SyncGateway<MemStore>, sid: u64) -> Reply {
    let reply = g.on_message(sid, hello(&[], [0; 3]));
    let Some(Body::Challenge(challenge)) = reply.out[0].body.clone() else {
        panic!("{reply:?}")
    };
    let signature = signer()
        .sign(&auth_message(&challenge.nonce, &DEVICE, HOST, &[0xB1; 32]))
        .to_vec();
    g.on_message(sid, Envelope::of(Body::Auth(Auth { signature })))
}

fn is_welcome(e: &Envelope) -> bool {
    matches!(e.body, Some(Body::Welcome(_)))
}

#[test]
fn a_session_the_gateway_disconnected_is_closed_at_its_next_message() {
    let mut g = gateway();
    let sid = g.connect([0xB1; 32]);
    g.disconnect(sid);
    let reply = g.on_message(sid, hello(&[], [0; 3]));
    assert!(reply.close);
    assert!(reply.out.is_empty());
}

#[test]
fn quiesce_applies_held_commits_and_disarms_faults() {
    let mut g = gateway();
    let sid = g.connect([0xB1; 32]);
    g.delay_commits(5);
    let reply = auth_reply(&mut g, sid);
    assert!(!reply.out.iter().any(is_welcome), "the epoch is held");
    g.fail_next_commit(CommitFault::Group);
    g.quiesce();
    let deferred = g.take_deferred();
    assert!(
        deferred
            .iter()
            .any(|d| d.sid == sid && d.out.iter().any(is_welcome)),
        "{deferred:?}"
    );
    assert!(g.store().epoch(&DEVICE).is_some());
}

#[test]
fn a_reply_to_send_closes_nothing() {
    let msg = hello(&[], [0; 3]);
    assert_eq!(
        Reply::send(vec![msg.clone()]),
        Reply {
            out: vec![msg],
            close: false
        }
    );
}

// What the core keeps between sessions: unknown ids and quiet records.

/// A Hello from DEVICE on `sid` that the store answers "unknown" if asked.
fn hello_from_unknown(core: &mut Core, sid: u64) -> Vec<Output> {
    core.on_connect(sid, [0xB1; 32]);
    core.on_message(sid, hello(&[], [0; 3]));
    let mut out = core.take_outputs();
    if out.iter().any(|o| matches!(o, Output::Load { .. })) {
        core.on_loaded(DEVICE, Ok(None));
        out.extend(core.take_outputs());
    }
    out
}

fn evicting_after(idle: Option<u64>) -> Core {
    with_config(Config {
        idle_evict_ms: idle,
        ..Config::reference(HOST, GRANT)
    })
}

#[test]
fn an_unknown_id_is_not_known_unknown_at_its_expiry() {
    // A long sweep interval, so only the expiry itself decides.
    let mut core = evicting_after(Some(3_600_000));
    core.on_tick(1);
    hello_from_unknown(&mut core, 1); // expires at 60_001
    core.on_tick(60_000);
    assert!(core.is_known_unknown(&DEVICE));
    core.on_tick(60_001);
    assert!(
        !core.is_known_unknown(&DEVICE),
        "an entry ends at its expiry"
    );
}

#[test]
fn with_no_eviction_unknown_ids_are_still_remembered_and_expire() {
    let mut core = evicting_after(None);
    hello_from_unknown(&mut core, 1); // expires at 60_000
    core.on_tick(59_999);
    assert!(
        core.is_known_unknown(&DEVICE),
        "the tick keeps a live entry"
    );
    let out = hello_from_unknown(&mut core, 2);
    assert!(
        !out.iter().any(|o| matches!(o, Output::Load { .. })),
        "{out:?}"
    );
    core.on_tick(60_000);
    let out = hello_from_unknown(&mut core, 3);
    assert!(
        out.iter().any(|o| matches!(o, Output::Load { .. })),
        "{out:?}"
    );
}

#[test]
fn the_sweep_runs_a_quarter_of_the_idle_time_apart() {
    let mut core = evicting_after(Some(3_600_000));
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    core.on_disconnect(1);
    core.on_tick(3_599_999); // sweeps; idle 1 ms short
    assert!(core.is_cached(&DEVICE));
    core.on_tick(3_599_999 + 1_000);
    assert!(
        core.is_cached(&DEVICE),
        "a second later is not a quarter of an hour later"
    );
    core.on_tick(3_599_999 + 899_999);
    assert!(core.is_cached(&DEVICE));
    core.on_tick(3_599_999 + 900_000);
    assert!(!core.is_cached(&DEVICE));
}

#[test]
fn a_device_challenged_and_gone_before_its_auth_is_evicted_at_once_in_reference() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let _ = core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    assert!(challenge_in(&core.take_outputs(), 1).is_some());
    core.on_disconnect(1);
    assert!(!core.is_cached(&DEVICE), "nothing holds the record now");
}

/// What arrived for a load whose only waiter left before it landed is kept for that load. In
/// reference the record goes at once anyway, so these keep records.
#[test]
fn a_reregistration_during_a_load_its_waiter_left_still_keeps_the_old_record_out() {
    let mut core = evicting_after(None);
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let _ = core.take_outputs();
    core.on_reregistered(&DEVICE);
    core.on_disconnect(1);
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    assert_eq!(
        core.cached_state(&DEVICE),
        None,
        "the load read the old record"
    );
}

#[test]
fn a_state_change_during_a_load_its_waiter_left_still_applies() {
    let mut core = evicting_after(None);
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let _ = core.take_outputs();
    core.on_state_changed(&DEVICE, DeviceState::Hold);
    core.on_disconnect(1);
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    assert_eq!(core.cached_state(&DEVICE), Some(DeviceState::Hold));
}

// The fixed test identity, which other crates' tests play the server with.

#[test]
fn the_test_challenge_is_the_one_the_core_sends_and_the_test_trust_store_accepts_it() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let _ = core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let out = core.take_outputs();
    let Some(Body::Challenge(sent)) = sent(&out, 1).into_iter().next() else {
        panic!("{out:?}")
    };
    let nonce: [u8; 32] = sent.nonce.as_slice().try_into().unwrap();
    assert_eq!(
        test_identity::challenge(HOST, &[0xB1; 32], nonce, &DEVICE),
        sent
    );
    verify_identity(
        &test_identity::trust(),
        &sent.identity_cert,
        &sent.identity_sig,
        &Challenged {
            binding: &[0xB1; 32],
            nonce: &nonce,
            device_id: &DEVICE,
            hostname: HOST,
            hardware_id: test_identity::HARDWARE_ID,
        },
    )
    .expect("the test trust store accepts the test identity");
}
