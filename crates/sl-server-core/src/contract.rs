//! The contract every `Store` keeps, as checks any store can be put through. `MemStore` runs
//! them in this crate's tests, and a PostgreSQL store can run the same ones. A check
//! panics, naming what broke, on the first thing that does not hold.
use sl_proto::artifact::{self, ArtifactKind, Manifest, Reason};
use sl_proto::block::{Block, block_hash};
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::wire::DeviceState;

use crate::store::{
    Archived, ArtifactReport, ArtifactSet, BatchRow, BatchStatus, ClassRecord, CommitKind,
    CommitRequest, CommitResult, DeviceRecord, EpochReason, Outcome, TestStore,
};
use crate::test_identity;
use crate::types::{DeviceKey, Epoch, Lsn};

const DEVICE: DeviceKey = [0xd1; 16];
const OTHER: DeviceKey = [0xd2; 16];
const THIRD: DeviceKey = [0xd3; 16];
const KEY: [u8; 32] = [7; 32];
const E1: Epoch = [1; 16];
const E2: Epoch = [2; 16];

type Check<S> = fn(&mut S);

/// Put a store from `make` through every check, a fresh one for each.
pub fn check_store<S: TestStore>(make: impl Fn() -> S) {
    let checks: [(&str, Check<S>); 25] = [
        (
            "an unknown device loads as none",
            unknown_device_loads_as_none,
        ),
        (
            "a registered device starts with nothing",
            a_registered_device_starts_with_nothing,
        ),
        (
            "an epoch and a batch move the marks",
            an_epoch_and_a_batch_move_the_marks,
        ),
        (
            "a batch under another epoch is stale",
            a_batch_under_another_epoch_is_stale,
        ),
        (
            "a batch off the mark is stale",
            a_batch_off_the_mark_is_stale,
        ),
        (
            "a device's requests stand or fall together",
            a_devices_requests_stand_or_fall_together,
        ),
        ("positions only grow", positions_only_grow),
        (
            "a retired epoch keeps its marks",
            a_retired_epoch_keeps_its_marks_until_the_next,
        ),
        (
            "quarantined bytes count when kept",
            quarantined_bytes_count_only_when_kept,
        ),
        (
            "one block under two epochs",
            the_same_block_under_two_epochs_is_two_rows_and_one_block,
        ),
        ("the backup mark", the_backup_mark_follows_the_current_epoch),
        (
            "a restore",
            a_restore_returns_to_the_snapshot_and_keeps_the_registry,
        ),
        ("state changes", state_changes_reach_the_next_load),
        (
            "a state change applies only from the state it was checked against",
            a_state_change_applies_only_from_the_state_it_was_checked_against,
        ),
        ("recent epochs", only_recent_epochs_are_loaded),
        (
            "unknown devices commit nothing",
            unknown_devices_commit_nothing,
        ),
        (
            "an epoch id is never issued twice",
            an_epoch_id_is_never_issued_twice,
        ),
        ("the archive", the_archive_lists_what_committed),
        (
            "a published artifact reads back in slices",
            a_published_artifact_reads_back_in_slices,
        ),
        (
            "publishing refuses a wrong hash or size and a repeated version",
            publishing_refuses_a_wrong_hash_or_size_and_a_repeated_version,
        ),
        (
            "one body publishes under two versions and two devices",
            one_body_publishes_under_two_versions_and_two_devices,
        ),
        ("the fleet reads back", the_fleet_reads_back),
        (
            "a device loads its pins and configuration",
            a_device_loads_its_pins_and_configuration,
        ),
        (
            "a report is kept latest per kind",
            a_report_is_kept_latest_per_kind,
        ),
        ("a restore keeps artifacts", a_restore_keeps_artifacts),
    ];
    for (name, check) in checks {
        eprintln!("store contract: {name}");
        check(&mut make());
    }
}

/// A batch row of `count` records. A stored one holds a real block; a quarantined one 40
/// bytes that are not one.
fn row(class: Class, first_seq: u64, count: u32, tag: i64, status: BatchStatus) -> BatchRow {
    let bytes = match status {
        BatchStatus::Stored => {
            let mut block = Block::new(1, 1);
            for i in 0..count {
                block.push_sample(1, first_seq + u64::from(i), Value::I64(tag));
            }
            let mut encoded = Vec::new();
            block.encode(&mut encoded);
            encoded
        }
        BatchStatus::Quarantined => vec![0xff; 40],
    };
    BatchRow {
        class,
        first_seq,
        end_seq: first_seq + u64::from(count),
        cursor_seq: first_seq,
        format_version: 1,
        compression: 0,
        hash: block_hash(&bytes),
        chain: [tag as u8; 16],
        boot_id: Some(1),
        status,
        block: Some(bytes),
        received_at_ms: 0,
    }
}

fn new_epoch(
    id: u64,
    device: DeviceKey,
    replaces: Option<Epoch>,
    epoch: Epoch,
    at: u64,
) -> CommitRequest {
    CommitRequest {
        id,
        device,
        kind: CommitKind::NewEpoch {
            replaces,
            epoch,
            reason: EpochReason::First,
            issued_at_ms: at,
        },
    }
}

fn batch(id: u64, device: DeviceKey, epoch: Epoch, from_next: u64, row: BatchRow) -> CommitRequest {
    CommitRequest {
        id,
        device,
        kind: CommitKind::Batch {
            epoch,
            from_next,
            row,
        },
    }
}

fn outcomes(results: &[CommitResult]) -> Vec<Outcome> {
    results.iter().map(|r| r.outcome).collect()
}

fn commit<S: TestStore>(store: &mut S, group: &[CommitRequest]) -> Vec<Outcome> {
    let results = store.commit(group).expect("the group runs");
    let ids: Vec<u64> = results.iter().map(|r| r.id).collect();
    let asked: Vec<u64> = group.iter().map(|r| r.id).collect();
    assert_eq!(ids, asked, "results come back in request order");
    outcomes(&results)
}

fn lsn_of(outcome: Outcome) -> Lsn {
    match outcome {
        Outcome::Committed { lsn } => lsn,
        other => panic!("expected a commit, got {other:?}"),
    }
}

fn registered<S: TestStore>(store: &mut S) {
    store
        .register(DEVICE, KEY, DeviceState::Active)
        .expect("register");
    store
        .register(OTHER, KEY, DeviceState::Active)
        .expect("register");
}

fn load<S: TestStore>(store: &mut S, device: &DeviceKey) -> DeviceRecord {
    store
        .load_device(device, 0)
        .expect("load")
        .expect("registered")
}

fn unknown_device_loads_as_none<S: TestStore>(store: &mut S) {
    assert_eq!(store.load_device(&DEVICE, 0).expect("load"), None);
    assert_eq!(store.epoch(&DEVICE), None);
}

fn a_registered_device_starts_with_nothing<S: TestStore>(store: &mut S) {
    registered(store);
    let rec = load(store, &DEVICE);
    assert_eq!(
        (rec.public_key, rec.state, rec.epoch, rec.retired),
        (KEY, DeviceState::Active, None, false)
    );
    assert_eq!(rec.classes, [ClassRecord::default(); 3]);
    assert_eq!(rec.quarantined_bytes, [0; 3]);
    assert!(rec.epochs_issued_ms.is_empty());
}

fn an_epoch_and_a_batch_move_the_marks<S: TestStore>(store: &mut S) {
    registered(store);
    let r = row(Class::P0, 0, 2, 5, BatchStatus::Stored);
    let got = commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 10),
            batch(2, DEVICE, E1, 0, r.clone()),
        ],
    );
    let lsn = lsn_of(got[0]);
    assert_eq!(
        got,
        [Outcome::Committed { lsn }; 2],
        "one group, one position"
    );
    let rec = load(store, &DEVICE);
    assert_eq!(rec.epoch, Some(E1));
    assert_eq!(store.epoch(&DEVICE), Some(E1));
    // The commit position a load reports may be later than the one the commit returned, never
    // earlier: a store that writes it after its commit reads a later position.
    assert!(
        rec.classes[0].commit_lsn >= lsn,
        "a mark's commit position {:?} is before its commit at {lsn:?}",
        rec.classes[0].commit_lsn
    );
    assert_eq!(
        rec.classes[0],
        ClassRecord {
            committed_next: 2,
            backed_up_next: 0,
            last: Some((0, r.hash)),
            chain: Some(r.chain),
            commit_lsn: rec.classes[0].commit_lsn,
        }
    );
    assert_eq!(store.committed_next(&DEVICE, Class::P0), 2);
    let stored = store.stored(&DEVICE, Class::P0);
    assert_eq!(stored.len(), 1);
    assert_eq!(
        (
            stored[0].epoch,
            stored[0].first_seq,
            stored[0].hash,
            stored[0].block.record_count()
        ),
        (E1, 0, r.hash, 2)
    );
    assert_eq!(store.current_lsn(), lsn);
}

fn a_batch_under_another_epoch_is_stale<S: TestStore>(store: &mut S) {
    registered(store);
    commit(store, &[new_epoch(1, DEVICE, None, E1, 0)]);
    let got = commit(
        store,
        &[batch(
            2,
            DEVICE,
            E2,
            0,
            row(Class::P0, 0, 1, 5, BatchStatus::Stored),
        )],
    );
    assert_eq!(got, [Outcome::Stale]);
    assert_eq!(store.committed_next(&DEVICE, Class::P0), 0);
    assert!(store.stored(&DEVICE, Class::P0).is_empty());
    assert_eq!(store.batch_rows(&DEVICE, Class::P0), 0);
}

fn a_batch_off_the_mark_is_stale<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            batch(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 1, 5, BatchStatus::Stored),
            ),
        ],
    );
    for from_next in [0, 2] {
        let got = commit(
            store,
            &[batch(
                3,
                DEVICE,
                E1,
                from_next,
                row(Class::P0, 1, 1, 6, BatchStatus::Stored),
            )],
        );
        assert_eq!(got, [Outcome::Stale], "from {from_next}, mark 1");
    }
    assert_eq!(store.committed_next(&DEVICE, Class::P0), 1);
}

fn a_devices_requests_stand_or_fall_together<S: TestStore>(store: &mut S) {
    registered(store);
    let setup = commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            new_epoch(2, OTHER, None, E1, 0),
        ],
    );
    assert!(matches!(setup[0], Outcome::Committed { .. }));
    assert_eq!(
        setup[0], setup[1],
        "devices applied in one group share one position"
    );
    let got = commit(
        store,
        &[
            batch(
                3,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 1, 5, BatchStatus::Stored),
            ),
            batch(
                4,
                DEVICE,
                E1,
                5,
                row(Class::P0, 5, 1, 6, BatchStatus::Stored),
            ),
            batch(
                5,
                OTHER,
                E1,
                0,
                row(Class::P0, 0, 1, 7, BatchStatus::Stored),
            ),
        ],
    );
    assert_eq!(
        &got[..2],
        [Outcome::Stale; 2],
        "the device's good request falls with its bad one"
    );
    assert!(
        matches!(got[2], Outcome::Committed { .. }),
        "another device is untouched"
    );
    assert_eq!(store.committed_next(&DEVICE, Class::P0), 0);
    assert_eq!(store.committed_next(&OTHER, Class::P0), 1);
}

fn positions_only_grow<S: TestStore>(store: &mut S) {
    registered(store);
    let first = lsn_of(commit(store, &[new_epoch(1, DEVICE, None, E1, 0)])[0]);
    let second = lsn_of(commit(store, &[new_epoch(2, OTHER, None, E1, 0)])[0]);
    assert!(second > first);
    let idle = commit(store, &[new_epoch(3, DEVICE, None, E2, 0)]);
    assert_eq!(idle, [Outcome::Stale]);
    assert_eq!(
        store.current_lsn(),
        second,
        "a group that applies nothing takes no position"
    );
}

fn a_retired_epoch_keeps_its_marks_until_the_next<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            batch(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 3, 5, BatchStatus::Stored),
            ),
        ],
    );
    let retire = CommitRequest {
        id: 3,
        device: DEVICE,
        kind: CommitKind::RetireEpoch { epoch: E1 },
    };
    assert!(matches!(
        commit(store, &[retire])[0],
        Outcome::Committed { .. }
    ));
    let rec = load(store, &DEVICE);
    assert_eq!(
        (rec.epoch, rec.retired, rec.classes[0].committed_next),
        (None, true, 3)
    );
    assert_eq!(
        store.epoch(&DEVICE),
        None,
        "a retired epoch is no longer current"
    );
    let late = batch(
        6,
        DEVICE,
        E1,
        3,
        row(Class::P0, 3, 1, 6, BatchStatus::Stored),
    );
    assert_eq!(
        commit(store, &[late]),
        [Outcome::Stale],
        "a retired epoch takes no batch"
    );
    let retire_other = CommitRequest {
        id: 7,
        device: DEVICE,
        kind: CommitKind::RetireEpoch { epoch: E2 },
    };
    assert_eq!(
        commit(store, &[retire_other]),
        [Outcome::Stale],
        "only the current epoch retires"
    );
    store
        .record_backup(&DEVICE, &E1, [3, 0, 0])
        .expect("record");
    assert_eq!(
        load(store, &DEVICE).classes[0].backed_up_next,
        0,
        "no backup mark for a retired epoch"
    );
    assert_eq!(store.committed_next(&DEVICE, Class::P0), 3);
    assert_eq!(store.committed_next(&DEVICE, Class::P0), 3);
    assert_eq!(
        commit(store, &[new_epoch(4, DEVICE, Some(E1), E2, 0)]),
        [Outcome::Stale]
    );
    assert!(matches!(
        commit(store, &[new_epoch(5, DEVICE, None, E2, 0)])[0],
        Outcome::Committed { .. }
    ));
    let rec = load(store, &DEVICE);
    assert_eq!((rec.epoch, rec.retired), (Some(E2), false));
    assert_eq!(rec.classes, [ClassRecord::default(); 3]);
    assert_eq!(rec.epochs_issued_ms.len(), 2);
}

fn quarantined_bytes_count_only_when_kept<S: TestStore>(store: &mut S) {
    registered(store);
    let kept = row(Class::P1, 0, 1, 5, BatchStatus::Quarantined);
    let mut dropped = row(Class::P1, 1, 1, 6, BatchStatus::Quarantined);
    dropped.block = None;
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            batch(2, DEVICE, E1, 0, kept),
            batch(3, DEVICE, E1, 1, dropped),
        ],
    );
    assert_eq!(store.quarantined(&DEVICE, Class::P1), 1);
    assert_eq!(load(store, &DEVICE).quarantined_bytes, [0, 40, 0]);
    assert!(store.stored(&DEVICE, Class::P1).is_empty());
    assert_eq!(store.batch_rows(&DEVICE, Class::P1), 2);
    assert_eq!(
        store.committed_next(&DEVICE, Class::P1),
        2,
        "the mark moves either way"
    );
}

fn the_same_block_under_two_epochs_is_two_rows_and_one_block<S: TestStore>(store: &mut S) {
    registered(store);
    let r = row(Class::P2, 0, 1, 5, BatchStatus::Stored);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            batch(2, DEVICE, E1, 0, r.clone()),
        ],
    );
    commit(
        store,
        &[
            new_epoch(3, DEVICE, Some(E1), E2, 0),
            batch(4, DEVICE, E2, 0, r),
        ],
    );
    assert_eq!(store.batch_rows(&DEVICE, Class::P2), 2);
    let stored = store.stored(&DEVICE, Class::P2);
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].epoch, E1, "first commit wins");
}

fn the_backup_mark_follows_the_current_epoch<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            batch(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 2, 5, BatchStatus::Stored),
            ),
        ],
    );
    store
        .record_backup(&DEVICE, &E1, [5, 0, 0])
        .expect("record");
    assert_eq!(
        load(store, &DEVICE).classes[0].backed_up_next,
        2,
        "never above the commit mark"
    );
    store
        .record_backup(&DEVICE, &E2, [1, 0, 0])
        .expect("record");
    store
        .record_backup(&DEVICE, &E1, [1, 0, 0])
        .expect("record");
    assert_eq!(
        load(store, &DEVICE).classes[0].backed_up_next,
        2,
        "never down, never another epoch"
    );
}

fn a_restore_returns_to_the_snapshot_and_keeps_the_registry<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            batch(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 1, 5, BatchStatus::Stored),
            ),
        ],
    );
    store.snapshot();
    commit(
        store,
        &[batch(
            3,
            DEVICE,
            E1,
            1,
            row(Class::P0, 1, 1, 6, BatchStatus::Stored),
        )],
    );
    store
        .register(THIRD, KEY, DeviceState::Active)
        .expect("register");
    store
        .set_state(&DEVICE, DeviceState::Hold)
        .expect("set state");
    store.restore();
    assert_eq!(store.committed_next(&DEVICE, Class::P0), 1);
    assert_eq!(store.stored(&DEVICE, Class::P0).len(), 1);
    let rec = load(store, &DEVICE);
    assert_eq!(
        (rec.epoch, rec.state),
        (Some(E1), DeviceState::Hold),
        "a restore keeps the registry's changes"
    );
    assert!(store.load_device(&THIRD, 0).expect("load").is_some());
}

fn state_changes_reach_the_next_load<S: TestStore>(store: &mut S) {
    registered(store);
    store
        .set_state(&DEVICE, DeviceState::Hold)
        .expect("set state");
    assert_eq!(load(store, &DEVICE).state, DeviceState::Hold);
    let change = CommitRequest {
        id: 1,
        device: DEVICE,
        kind: CommitKind::SetState {
            from: DeviceState::Hold,
            state: DeviceState::Revoked,
        },
    };
    assert!(matches!(
        commit(store, &[change])[0],
        Outcome::Committed { .. }
    ));
    assert_eq!(load(store, &DEVICE).state, DeviceState::Revoked);
}

fn set_state(id: u64, from: DeviceState, state: DeviceState) -> CommitRequest {
    CommitRequest {
        id,
        device: DEVICE,
        kind: CommitKind::SetState { from, state },
    }
}

fn a_state_change_applies_only_from_the_state_it_was_checked_against<S: TestStore>(store: &mut S) {
    registered(store);
    store
        .set_state(&DEVICE, DeviceState::Revoked)
        .expect("set state");
    let before = store.current_lsn();
    assert_eq!(
        commit(
            store,
            &[set_state(1, DeviceState::Active, DeviceState::Hold)]
        ),
        [Outcome::Stale],
        "the state changed since it was checked"
    );
    assert_eq!(
        load(store, &DEVICE).state,
        DeviceState::Revoked,
        "a revocation is not overwritten"
    );
    assert_eq!(
        store.current_lsn(),
        before,
        "nothing applied, no position taken"
    );
    assert_eq!(
        commit(
            store,
            &[
                new_epoch(2, DEVICE, None, E1, 0),
                set_state(3, DeviceState::Active, DeviceState::Hold)
            ]
        ),
        [Outcome::Stale; 2],
        "the device's epoch falls with its stale state change"
    );
    assert_eq!(load(store, &DEVICE).epoch, None);
    assert!(matches!(
        commit(
            store,
            &[set_state(4, DeviceState::Revoked, DeviceState::Hold)]
        )[0],
        Outcome::Committed { .. }
    ));
    assert_eq!(load(store, &DEVICE).state, DeviceState::Hold);
}

fn only_recent_epochs_are_loaded<S: TestStore>(store: &mut S) {
    registered(store);
    commit(store, &[new_epoch(1, DEVICE, None, E1, 100)]);
    commit(store, &[new_epoch(2, DEVICE, Some(E1), E2, 200)]);
    let since = |store: &mut S, at| {
        store
            .load_device(&DEVICE, at)
            .expect("load")
            .expect("known")
            .epochs_issued_ms
    };
    assert_eq!(since(store, 0), [100, 200]);
    assert_eq!(since(store, 150), [200]);
    assert_eq!(since(store, 200), [200], "the boundary counts");
}

fn unknown_devices_commit_nothing<S: TestStore>(store: &mut S) {
    let before = store.current_lsn();
    assert_eq!(
        commit(store, &[new_epoch(1, DEVICE, None, E1, 0)]),
        [Outcome::Stale]
    );
    assert_eq!(
        store.current_lsn(),
        before,
        "nothing applied, no position taken"
    );
}

fn an_epoch_id_is_never_issued_twice<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            batch(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 2, 5, BatchStatus::Stored),
            ),
        ],
    );
    let before = store.current_lsn();
    assert_eq!(
        commit(store, &[new_epoch(3, DEVICE, Some(E1), E1, 0)]),
        [Outcome::Stale],
        "the current epoch cannot be issued again"
    );
    assert_eq!(
        store.committed_next(&DEVICE, Class::P0),
        2,
        "its marks are untouched"
    );
    assert_eq!(store.current_lsn(), before);
    commit(store, &[new_epoch(4, DEVICE, Some(E1), E2, 0)]);
    assert_eq!(
        commit(store, &[new_epoch(5, DEVICE, Some(E2), E1, 0)]),
        [Outcome::Stale],
        "nor one the device held before"
    );
    assert_eq!(load(store, &DEVICE).epoch, Some(E2));
}

/// What a decoder reads: every batch that committed, numbered in commit order, and none
/// that did not; a restore takes it back to the snapshot.
fn the_archive_lists_what_committed<S: TestStore>(store: &mut S) {
    registered(store);
    commit(store, &[new_epoch(1, DEVICE, None, E1, 0)]);
    store.snapshot();
    let first = row(Class::P0, 0, 2, 1, BatchStatus::Stored);
    let second = row(Class::P0, 2, 1, 2, BatchStatus::Quarantined);
    commit(
        store,
        &[
            batch(2, DEVICE, E1, 0, first.clone()),
            batch(3, DEVICE, E1, 2, second.clone()),
        ],
    );
    let off_the_mark = commit(
        store,
        &[batch(
            4,
            DEVICE,
            E1,
            7,
            row(Class::P1, 7, 1, 3, BatchStatus::Stored),
        )],
    );
    assert_eq!(off_the_mark, vec![Outcome::Stale]);
    let all: Vec<Archived> = store.archive_since(0);
    assert_eq!(
        all.iter()
            .map(|a| (a.device, a.epoch, a.row.clone()))
            .collect::<Vec<_>>(),
        vec![(DEVICE, E1, first), (DEVICE, E1, second)],
        "every committed batch, in commit order, and nothing stale"
    );
    assert!(all[0].batch_no < all[1].batch_no);
    assert_eq!(
        store.archive_since(all[0].batch_no).len(),
        1,
        "only what came after"
    );
    store.restore();
    assert!(
        store.archive_since(0).is_empty(),
        "a restore takes the archive back to the snapshot"
    );
    let after = commit(
        store,
        &[batch(
            5,
            DEVICE,
            E1,
            0,
            row(Class::P0, 0, 2, 4, BatchStatus::Stored),
        )],
    );
    assert!(
        matches!(after[0], Outcome::Committed { .. }),
        "a batch after the restore commits"
    );
    let again = store.archive_since(0);
    assert_eq!(again.len(), 1);
    assert!(
        again[0].batch_no > all[1].batch_no,
        "batch numbers keep growing across a restore"
    );
}

/// A body of `len` bytes that differs from every other of another `tag`.
fn body(len: usize, tag: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ tag).collect()
}

fn release(kind: ArtifactKind, version: u32, body: &[u8]) -> Manifest {
    Manifest::sign_release(
        kind,
        version,
        body,
        test_identity::RELEASE_KEY_ID,
        &test_identity::RELEASE_SEED,
    )
}

fn config(device: &DeviceKey, version: u32, body: &[u8]) -> Manifest {
    Manifest::sign_config(
        device,
        version,
        body,
        &test_identity::identity("ingest.test"),
    )
}

fn sha(manifest: &Manifest) -> [u8; 32] {
    manifest
        .sha()
        .expect("a signed manifest has a 32-byte hash")
}

fn a_published_artifact_reads_back_in_slices<S: TestStore>(store: &mut S) {
    let b = body(40_000, 1);
    let m = release(ArtifactKind::Firmware, 1, &b);
    store.publish(&m, &b).expect("publish");
    let sha = sha(&m);
    assert_eq!(
        store.read_chunk(&sha, 0, 16_384).expect("read"),
        b[..16_384]
    );
    assert_eq!(
        store.read_chunk(&sha, 32_768, 16_384).expect("read"),
        b[32_768..],
        "the last slice is short: 7,232 bytes"
    );
    assert_eq!(
        store.read_chunk(&sha, 39_999, 1).expect("read"),
        b[39_999..]
    );
    assert!(
        store.read_chunk(&sha, 40_000, 1).is_err(),
        "nothing is read at or past the end"
    );
    assert!(
        store.read_chunk(&[0; 32], 0, 1).is_err(),
        "nothing is read of a body never published"
    );
    assert!(
        store.read_chunk(&sha, 0, 0).is_err(),
        "a chunk of no bytes is refused"
    );
}

/// A rollback re-publishes old content under a newer version, and two devices may be given
/// the same configuration.
fn one_body_publishes_under_two_versions_and_two_devices<S: TestStore>(store: &mut S) {
    registered(store);
    let b = body(20_000, 11);
    let v1 = release(ArtifactKind::Tables, 1, &b);
    let v2 = release(ArtifactKind::Tables, 2, &b);
    store.publish(&v1, &b).expect("publish v1");
    store.publish(&v2, &b).expect("publish the same body as v2");
    store
        .set_fleet(ArtifactKind::Tables, Some(2))
        .expect("set fleet");
    assert_eq!(
        store.fleet().expect("fleet"),
        ArtifactSet::from([(ArtifactKind::Tables, v2)])
    );
    let c = body(64, 12);
    let mine = config(&DEVICE, 1, &c);
    let theirs = config(&OTHER, 1, &c);
    store.publish(&mine, &c).expect("a configuration");
    store
        .publish(&theirs, &c)
        .expect("the same configuration for another device");
    store
        .set_device_artifact(&DEVICE, ArtifactKind::Configuration, Some(1))
        .expect("configure");
    store
        .set_device_artifact(&OTHER, ArtifactKind::Configuration, Some(1))
        .expect("configure");
    assert_eq!(
        load(store, &DEVICE).artifacts,
        ArtifactSet::from([(ArtifactKind::Configuration, mine)])
    );
    assert_eq!(
        load(store, &OTHER).artifacts,
        ArtifactSet::from([(ArtifactKind::Configuration, theirs)])
    );
    assert_eq!(
        store.read_chunk(&sha(&v1), 16_384, 16_384).expect("read"),
        b[16_384..]
    );
    assert_eq!(
        store
            .read_chunk(&sha(&release(ArtifactKind::Tables, 1, &c)), 0, 64)
            .expect("read"),
        c
    );
}

fn publishing_refuses_a_wrong_hash_or_size_and_a_repeated_version<S: TestStore>(store: &mut S) {
    registered(store);
    let b = body(100, 2);
    let mut short = release(ArtifactKind::Tables, 1, &b);
    short.size = 99;
    assert!(store.publish(&short, &b).is_err(), "a size not the body's");
    let other = body(100, 3);
    assert!(
        store
            .publish(&release(ArtifactKind::Tables, 1, &other), &b)
            .is_err(),
        "a hash not the body's"
    );
    store
        .publish(&release(ArtifactKind::Tables, 1, &b), &b)
        .expect("publish");
    assert!(
        store
            .publish(&release(ArtifactKind::Tables, 1, &other), &other)
            .is_err(),
        "a (kind, version) already published"
    );
    store
        .publish(&release(ArtifactKind::Firmware, 1, &other), &other)
        .expect("the same version of another kind");
    let c = body(50, 4);
    store
        .publish(&config(&DEVICE, 1, &c), &c)
        .expect("a configuration");
    let c2 = body(50, 5);
    assert!(
        store.publish(&config(&DEVICE, 1, &c2), &c2).is_err(),
        "a (device, version) already published"
    );
    store
        .publish(&config(&OTHER, 1, &c2), &c2)
        .expect("the same version for another device");
    let c3 = body(50, 6);
    assert!(
        store.publish(&config(&THIRD, 1, &c3), &c3).is_err(),
        "a configuration for a device never registered"
    );
    assert!(
        store
            .publish(&release(ArtifactKind::Trust, 0, &c3), &c3)
            .is_err(),
        "version 0"
    );
}

fn the_fleet_reads_back<S: TestStore>(store: &mut S) {
    let b = body(300, 7);
    let m = release(ArtifactKind::Tables, 1, &b);
    store.publish(&m, &b).expect("publish");
    assert_eq!(store.fleet().expect("fleet"), ArtifactSet::new());
    assert!(
        store.set_fleet(ArtifactKind::Tables, Some(2)).is_err(),
        "a version not published"
    );
    store
        .set_fleet(ArtifactKind::Tables, Some(1))
        .expect("set fleet");
    assert_eq!(
        store.fleet().expect("fleet"),
        ArtifactSet::from([(ArtifactKind::Tables, m)])
    );
    store
        .set_fleet(ArtifactKind::Tables, None)
        .expect("clear fleet");
    assert_eq!(store.fleet().expect("fleet"), ArtifactSet::new());
    assert!(
        store.set_fleet(ArtifactKind::Configuration, None).is_err(),
        "configuration has no fleet default"
    );
}

fn a_device_loads_its_pins_and_configuration<S: TestStore>(store: &mut S) {
    registered(store);
    let f = body(1_000, 8);
    let firmware = release(ArtifactKind::Firmware, 3, &f);
    store.publish(&firmware, &f).expect("publish");
    let c = body(64, 9);
    let configuration = config(&DEVICE, 1, &c);
    store.publish(&configuration, &c).expect("publish");
    assert!(
        store
            .set_device_artifact(&DEVICE, ArtifactKind::Firmware, Some(4))
            .is_err(),
        "a version not published"
    );
    store
        .set_device_artifact(&DEVICE, ArtifactKind::Firmware, Some(3))
        .expect("pin");
    store
        .set_device_artifact(&DEVICE, ArtifactKind::Configuration, Some(1))
        .expect("configure");
    assert!(
        store
            .set_device_artifact(&OTHER, ArtifactKind::Configuration, Some(1))
            .is_err(),
        "another device's configuration"
    );
    assert!(
        store
            .set_device_artifact(&THIRD, ArtifactKind::Firmware, Some(3))
            .is_err(),
        "a device never registered"
    );
    assert_eq!(
        load(store, &DEVICE).artifacts,
        ArtifactSet::from([
            (ArtifactKind::Configuration, configuration.clone()),
            (ArtifactKind::Firmware, firmware),
        ])
    );
    assert_eq!(load(store, &OTHER).artifacts, ArtifactSet::new());
    store
        .set_device_artifact(&DEVICE, ArtifactKind::Firmware, None)
        .expect("unpin");
    assert_eq!(
        load(store, &DEVICE).artifacts,
        ArtifactSet::from([(ArtifactKind::Configuration, configuration)])
    );
}

fn report(
    kind: ArtifactKind,
    version: u32,
    outcome: artifact::Outcome,
    reason: Reason,
    at_ms: u64,
) -> ArtifactReport {
    ArtifactReport {
        device: DEVICE,
        kind,
        version,
        outcome,
        reason,
        at_ms,
    }
}

fn a_report_is_kept_latest_per_kind<S: TestStore>(store: &mut S) {
    registered(store);
    let failed = report(
        ArtifactKind::Tables,
        2,
        artifact::Outcome::Failed,
        Reason::Hash,
        1_000,
    );
    let applied = report(
        ArtifactKind::Tables,
        2,
        artifact::Outcome::Applied,
        Reason::None,
        2_000,
    );
    let refused = report(
        ArtifactKind::Firmware,
        7,
        artifact::Outcome::Refused,
        Reason::Signature,
        3_000,
    );
    for r in [&failed, &applied, &refused] {
        store.record_report(r).expect("record");
    }
    assert_eq!(store.reports(&DEVICE), vec![applied, refused], "by kind");
    assert!(store.reports(&OTHER).is_empty());
    let stranger = ArtifactReport {
        device: THIRD,
        ..report(
            ArtifactKind::Tables,
            1,
            artifact::Outcome::Applied,
            Reason::None,
            4_000,
        )
    };
    assert!(
        store.record_report(&stranger).is_err(),
        "a report from a device never registered"
    );
}

fn a_restore_keeps_artifacts<S: TestStore>(store: &mut S) {
    registered(store);
    store.snapshot();
    let b = body(500, 10);
    let m = release(ArtifactKind::Trust, 2, &b);
    store.publish(&m, &b).expect("publish");
    store
        .set_fleet(ArtifactKind::Trust, Some(2))
        .expect("set fleet");
    store
        .set_device_artifact(&DEVICE, ArtifactKind::Trust, Some(2))
        .expect("pin");
    let r = report(
        ArtifactKind::Trust,
        2,
        artifact::Outcome::Applied,
        Reason::None,
        5,
    );
    store.record_report(&r).expect("record");
    store.restore();
    assert_eq!(
        store.read_chunk(&sha(&m), 0, 10).expect("still published"),
        b[..10]
    );
    assert_eq!(
        store.fleet().expect("fleet"),
        ArtifactSet::from([(ArtifactKind::Trust, m.clone())])
    );
    assert_eq!(
        load(store, &DEVICE).artifacts,
        ArtifactSet::from([(ArtifactKind::Trust, m)])
    );
    assert_eq!(store.reports(&DEVICE), vec![r]);
}
