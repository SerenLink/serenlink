//! The contract every `Store` keeps, as checks any store can be put through. `MemStore` runs
//! them in this crate's tests, and a PostgreSQL store can run the same ones. A check
//! panics, naming what broke, on the first thing that does not hold.
use sl_proto::artifact::{self, ArtifactKind, Reason};
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::block::Block;
use sl_proto::frame as format;
use sl_proto::ids::Class;
use sl_proto::manifest::Manifest;
use sl_proto::refusal::Refusal;
use sl_proto::value::Value;
use sl_proto::wire::DeviceState;

use crate::check::QuarantineReason;
use crate::store::{
    Archived, ArtifactReport, ArtifactSet, ClassRecord, CommitKind, CommitRequest, CommitResult,
    DeviceRecord, EpochReason, Fleet, FrameRow, FrameStatus, Outcome, Published, Registration,
    TestStore,
};
use crate::test_identity::{self, HARDWARE_ID, SealAs};
use crate::types::{DeviceKey, Epoch, Lsn};

const DEVICE: DeviceKey = [0xd1; 16];
const OTHER: DeviceKey = [0xd2; 16];
const THIRD: DeviceKey = [0xd3; 16];
/// The hardware of `OTHER` in the checks that need two.
const OTHER_HARDWARE: &str = "sl-other";
const E1: Epoch = [1; 16];
const E2: Epoch = [2; 16];
const E3: Epoch = [3; 16];

type Check<S> = fn(&mut S);

/// Put a store from `make` through every check, a fresh one for each.
pub fn check_store<S: TestStore>(make: impl Fn() -> S) {
    let checks: [(&str, Check<S>); 28] = [
        (
            "an unknown device loads as none",
            unknown_device_loads_as_none,
        ),
        (
            "a registered device starts with nothing",
            a_registered_device_starts_with_nothing,
        ),
        (
            "an epoch and a frame move the marks",
            an_epoch_and_a_frame_move_the_marks,
        ),
        (
            "a frame under another epoch is stale",
            a_frame_under_another_epoch_is_stale,
        ),
        (
            "a frame off the mark is stale",
            a_frame_off_the_mark_is_stale,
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
            "quarantined bytes count what is kept, until it is released",
            quarantined_bytes_count_what_is_kept_until_it_is_released,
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
        (
            "an epoch replaces only the current one",
            an_epoch_replaces_only_the_current_one,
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
            "one body publishes under two versions and for two hardware ids",
            one_body_publishes_under_two_versions_and_for_two_hardware_ids,
        ),
        (
            "a forged manifest can be published",
            a_forged_manifest_can_be_published_and_reads_back_as_it_was,
        ),
        ("the fleet reads back", the_fleet_reads_back),
        (
            "a default is for one hardware id",
            a_default_is_for_one_hardware_id,
        ),
        ("a device loads its pins", a_device_loads_its_pins),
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

fn signer() -> KeySigner {
    KeySigner::from_seed([7; 32])
}

fn key() -> [u8; 32] {
    signer().public_key()
}

const QUARANTINED: FrameStatus =
    FrameStatus::Quarantined(QuarantineReason::Refused(Refusal::Malformed));

/// A frame row of `count` records in one block. A stored one holds a real frame under the
/// devices' key; a quarantined one 40 bytes that are not one. Its signed header always names
/// `DEVICE` and `E1`: whether a header fits is the core's to check, never the store's.
fn row(class: Class, first_seq: u64, count: u32, tag: i64, status: FrameStatus) -> FrameRow {
    let mut block = Block::new(1, 1, 0);
    for i in 0..count {
        block.push_sample(1, None, first_seq + u64::from(i), Value::I64(tag));
    }
    let seal_as = SealAs {
        device: DEVICE,
        epoch: E1,
        class,
        first_seq,
        chain_before: [0; 32],
    };
    let sent = test_identity::frame_of(&signer(), &seal_as, &[block]);
    let (boot_ids, frame) = match status {
        FrameStatus::Stored => (vec![1], sent.frame),
        FrameStatus::Quarantined(_) => (Vec::new(), vec![0xff; 40]),
    };
    FrameRow {
        class,
        first_seq,
        end_seq: sent.end_seq,
        cursor_seq: first_seq,
        chain_after: sent.chain_after.try_into().expect("32 bytes"),
        boot_ids,
        status,
        frame,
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

fn frame(id: u64, device: DeviceKey, epoch: Epoch, from_next: u64, row: FrameRow) -> CommitRequest {
    CommitRequest {
        id,
        device,
        kind: CommitKind::Frame {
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

/// The hash of a stored row's one block.
fn block_hash_of(row: &FrameRow) -> [u8; 32] {
    let frame = format::open(&row.frame, &key()).expect("a stored frame opens");
    format::block_hash(&frame.blocks[0].encoded)
}

fn lsn_of(outcome: Outcome) -> Lsn {
    match outcome {
        Outcome::Committed { lsn } => lsn,
        other => panic!("expected a commit, got {other:?}"),
    }
}

fn registered<S: TestStore>(store: &mut S) {
    store
        .register(
            DEVICE,
            test_identity::registration(&DEVICE, key(), DeviceState::Active),
        )
        .expect("register");
    store
        .register(
            OTHER,
            test_identity::registration(&OTHER, key(), DeviceState::Active),
        )
        .expect("register");
}

fn load<S: TestStore>(store: &mut S, device: &DeviceKey) -> DeviceRecord {
    store
        .load_device(device, 0)
        .expect("load")
        .expect("registered")
}

fn unknown_device_loads_as_none<S: TestStore>(store: &mut S) {
    assert_eq!(
        store.load_device(&DEVICE, 0).expect("load"),
        None,
        "a device never registered loads as none"
    );
    assert_eq!(
        store.epoch(&DEVICE),
        None,
        "a device never registered has no epoch"
    );
}

fn a_registered_device_starts_with_nothing<S: TestStore>(store: &mut S) {
    registered(store);
    let rec = load(store, &DEVICE);
    assert_eq!(
        (rec.public_key, rec.state, rec.epoch, rec.retired),
        (key(), DeviceState::Active, None, false),
        "a new device has its key and state, no epoch and no retirement"
    );
    assert_eq!(
        rec.hardware_id, HARDWARE_ID,
        "a new device has the hardware id it was registered with"
    );
    assert_eq!(
        rec.certificate,
        test_identity::device_cert(&DEVICE, &key()),
        "a new device has the certificate it was registered with"
    );
    assert_eq!(
        rec.classes,
        [ClassRecord::default(); 3],
        "a new device's classes start from nothing"
    );
    assert_eq!(
        rec.quarantined_bytes, [0; 3],
        "a new device has no quarantined bytes"
    );
    assert!(
        rec.epochs_issued_ms.is_empty(),
        "a new device was never issued an epoch"
    );
}

fn an_epoch_and_a_frame_move_the_marks<S: TestStore>(store: &mut S) {
    registered(store);
    let r = row(Class::P0, 0, 2, 5, FrameStatus::Stored);
    let got = commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 10),
            frame(2, DEVICE, E1, 0, r.clone()),
        ],
    );
    let lsn = lsn_of(got[0]);
    assert_eq!(
        got,
        [Outcome::Committed { lsn }; 2],
        "one group, one position"
    );
    let rec = load(store, &DEVICE);
    assert_eq!(rec.epoch, Some(E1), "an issued epoch loads as the device's");
    assert_eq!(
        store.epoch(&DEVICE),
        Some(E1),
        "an issued epoch is the current one"
    );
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
            chain: Some(r.chain_after),
            commit_lsn: rec.classes[0].commit_lsn,
        },
        "a frame moves its class's mark and chain, not the backup mark"
    );
    assert_eq!(
        store.committed_next(&DEVICE, Class::P0),
        2,
        "the commit mark is one past the frame's last record"
    );
    let stored = store.stored(&DEVICE, Class::P0);
    assert_eq!(stored.len(), 1, "a frame's one block is stored once");
    assert_eq!(
        (
            stored[0].epoch,
            stored[0].first_seq,
            stored[0].hash,
            stored[0].block.record_count()
        ),
        (E1, 0, block_hash_of(&r), 2),
        "a stored block has its epoch, first sequence, hash and records"
    );
    assert_eq!(
        store.current_lsn(),
        lsn,
        "the store's position is that of the last commit"
    );
}

fn a_frame_under_another_epoch_is_stale<S: TestStore>(store: &mut S) {
    registered(store);
    commit(store, &[new_epoch(1, DEVICE, None, E1, 0)]);
    let got = commit(
        store,
        &[frame(
            2,
            DEVICE,
            E2,
            0,
            row(Class::P0, 0, 1, 5, FrameStatus::Stored),
        )],
    );
    assert_eq!(
        got,
        [Outcome::Stale],
        "a frame under an epoch that is not current is stale"
    );
    assert_eq!(
        store.committed_next(&DEVICE, Class::P0),
        0,
        "a frame under another epoch moves no mark"
    );
    assert!(
        store.stored(&DEVICE, Class::P0).is_empty(),
        "a frame under another epoch stores no block"
    );
    assert_eq!(
        store.frames(&DEVICE, Class::P0).len(),
        0,
        "a frame under another epoch leaves no row"
    );
}

fn a_frame_off_the_mark_is_stale<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            frame(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 1, 5, FrameStatus::Stored),
            ),
        ],
    );
    for from_next in [0, 2] {
        let got = commit(
            store,
            &[frame(
                3,
                DEVICE,
                E1,
                from_next,
                row(Class::P0, 1, 1, 6, FrameStatus::Stored),
            )],
        );
        assert_eq!(
            got,
            [Outcome::Stale],
            "a frame sent from {from_next} when the mark is 1 is stale"
        );
    }
    assert_eq!(
        store.committed_next(&DEVICE, Class::P0),
        1,
        "a frame off the mark moves no mark"
    );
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
    assert!(
        matches!(setup[0], Outcome::Committed { .. }),
        "the first device's epoch commits beside another's"
    );
    assert_eq!(
        setup[0], setup[1],
        "devices applied in one group share one position"
    );
    let got = commit(
        store,
        &[
            frame(
                3,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 1, 5, FrameStatus::Stored),
            ),
            frame(
                4,
                DEVICE,
                E1,
                5,
                row(Class::P0, 5, 1, 6, FrameStatus::Stored),
            ),
            frame(
                5,
                OTHER,
                E1,
                0,
                row(Class::P0, 0, 1, 7, FrameStatus::Stored),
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
    assert_eq!(
        store.committed_next(&DEVICE, Class::P0),
        0,
        "the good frame of a failed group moves no mark"
    );
    assert_eq!(
        store.committed_next(&OTHER, Class::P0),
        1,
        "another device's frame in the same group moves its mark"
    );
}

fn positions_only_grow<S: TestStore>(store: &mut S) {
    registered(store);
    let first = lsn_of(commit(store, &[new_epoch(1, DEVICE, None, E1, 0)])[0]);
    let second = lsn_of(commit(store, &[new_epoch(2, OTHER, None, E1, 0)])[0]);
    assert!(second > first, "a later commit takes a later position");
    let idle = commit(store, &[new_epoch(3, DEVICE, None, E2, 0)]);
    assert_eq!(
        idle,
        [Outcome::Stale],
        "a second epoch that replaces none is stale"
    );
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
            frame(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 3, 5, FrameStatus::Stored),
            ),
        ],
    );
    let retire_other = CommitRequest {
        id: 7,
        device: DEVICE,
        kind: CommitKind::RetireEpoch { epoch: E2 },
    };
    assert_eq!(
        commit(store, std::slice::from_ref(&retire_other)),
        [Outcome::Stale],
        "an epoch that is not current does not retire"
    );
    let retire = CommitRequest {
        id: 3,
        device: DEVICE,
        kind: CommitKind::RetireEpoch { epoch: E1 },
    };
    assert!(
        matches!(commit(store, &[retire])[0], Outcome::Committed { .. }),
        "a device's epoch can be retired"
    );
    let rec = load(store, &DEVICE);
    assert_eq!(
        (rec.epoch, rec.retired, rec.classes[0].committed_next),
        (None, true, 3),
        "a retired epoch loads as none, retired, with its commit mark"
    );
    assert_eq!(
        store.epoch(&DEVICE),
        None,
        "a retired epoch is no longer current"
    );
    let late = frame(
        6,
        DEVICE,
        E1,
        3,
        row(Class::P0, 3, 1, 6, FrameStatus::Stored),
    );
    assert_eq!(
        commit(store, &[late]),
        [Outcome::Stale],
        "a retired epoch takes no frame"
    );
    assert_eq!(
        commit(store, &[retire_other]),
        [Outcome::Stale],
        "nothing retires while no epoch is current"
    );
    store
        .record_backup(&DEVICE, &E1, [3, 0, 0])
        .expect("record");
    assert_eq!(
        load(store, &DEVICE).classes[0].backed_up_next,
        0,
        "no backup mark for a retired epoch"
    );
    assert_eq!(
        store.committed_next(&DEVICE, Class::P0),
        3,
        "a retired epoch keeps its commit mark"
    );
    assert_eq!(
        store.committed_next(&DEVICE, Class::P0),
        3,
        "a retired epoch's commit mark reads the same again"
    );
    assert_eq!(
        commit(store, &[new_epoch(4, DEVICE, Some(E1), E2, 0)]),
        [Outcome::Stale],
        "a new epoch cannot name a retired one as the one it replaces"
    );
    assert!(
        matches!(
            commit(store, &[new_epoch(5, DEVICE, None, E2, 0)])[0],
            Outcome::Committed { .. }
        ),
        "a new epoch that replaces none commits after a retirement"
    );
    let rec = load(store, &DEVICE);
    assert_eq!(
        (rec.epoch, rec.retired),
        (Some(E2), false),
        "the epoch after a retirement is current and not retired"
    );
    assert_eq!(
        rec.classes,
        [ClassRecord::default(); 3],
        "the epoch after a retirement starts its classes from nothing"
    );
    assert_eq!(
        rec.epochs_issued_ms.len(),
        2,
        "a retired epoch still counts among those issued"
    );
}

fn quarantined_bytes_count_what_is_kept_until_it_is_released<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            frame(2, DEVICE, E1, 0, row(Class::P1, 0, 1, 5, QUARANTINED)),
            frame(
                3,
                DEVICE,
                E1,
                1,
                row(Class::P1, 1, 1, 6, FrameStatus::Stored),
            ),
            frame(4, DEVICE, E1, 2, row(Class::P1, 2, 1, 7, QUARANTINED)),
            frame(5, DEVICE, E1, 0, row(Class::P2, 0, 1, 8, QUARANTINED)),
        ],
    );
    assert_eq!(
        store.quarantined(&DEVICE, Class::P1),
        2,
        "every quarantined frame of a class is counted"
    );
    assert_eq!(
        load(store, &DEVICE).quarantined_bytes,
        [0, 80, 40],
        "quarantined bytes are counted for each class"
    );
    assert_eq!(
        store.stored(&DEVICE, Class::P1).len(),
        1,
        "a quarantined frame stores no block"
    );
    let kept = store.frames(&DEVICE, Class::P1);
    assert_eq!(
        kept.len(),
        3,
        "quarantined frames are kept beside the stored one"
    );
    assert_eq!(
        kept[0],
        row(Class::P1, 0, 1, 5, QUARANTINED),
        "a quarantined frame is kept as it came"
    );

    store.release_quarantined(&DEVICE, Class::P1);
    assert_eq!(
        store.quarantined(&DEVICE, Class::P1),
        0,
        "a release drops the quarantined frames of its class"
    );
    assert_eq!(
        load(store, &DEVICE).quarantined_bytes,
        [0, 0, 40],
        "only the class released"
    );
    assert_eq!(
        store.frames(&DEVICE, Class::P1),
        [row(Class::P1, 1, 1, 6, FrameStatus::Stored)],
        "what is stored stays"
    );
    assert_eq!(
        store.committed_next(&DEVICE, Class::P1),
        3,
        "a release moves no mark"
    );
}

fn the_same_block_under_two_epochs_is_two_rows_and_one_block<S: TestStore>(store: &mut S) {
    registered(store);
    let r = row(Class::P2, 0, 1, 5, FrameStatus::Stored);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            frame(2, DEVICE, E1, 0, r.clone()),
        ],
    );
    commit(
        store,
        &[
            new_epoch(3, DEVICE, Some(E1), E2, 0),
            frame(4, DEVICE, E2, 0, r),
        ],
    );
    assert_eq!(
        store.frames(&DEVICE, Class::P2).len(),
        2,
        "one block under two epochs keeps both frame rows"
    );
    let stored = store.stored(&DEVICE, Class::P2);
    assert_eq!(
        stored.len(),
        1,
        "a P2 block under two epochs is stored once"
    );
    assert_eq!(stored[0].epoch, E1, "first commit wins");
}

fn the_backup_mark_follows_the_current_epoch<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            frame(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 2, 5, FrameStatus::Stored),
            ),
        ],
    );
    store
        .record_backup(&DEVICE, &E1, [1, 0, 0])
        .expect("record");
    store
        .record_backup(&DEVICE, &E2, [2, 0, 0])
        .expect("record");
    assert_eq!(
        load(store, &DEVICE).classes[0].backed_up_next,
        1,
        "never another epoch"
    );
    store
        .record_backup(&DEVICE, &E1, [5, 0, 0])
        .expect("record");
    assert_eq!(
        load(store, &DEVICE).classes[0].backed_up_next,
        2,
        "a backup mark is written, and never above the commit mark"
    );
    store
        .record_backup(&DEVICE, &E1, [1, 0, 0])
        .expect("record");
    assert_eq!(
        load(store, &DEVICE).classes[0].backed_up_next,
        2,
        "a backup mark never goes down"
    );
    commit(
        store,
        &[
            frame(
                3,
                DEVICE,
                E1,
                0,
                row(Class::P1, 0, 2, 6, FrameStatus::Stored),
            ),
            frame(
                4,
                DEVICE,
                E1,
                0,
                row(Class::P2, 0, 4, 7, FrameStatus::Stored),
            ),
        ],
    );
    store
        .record_backup(&DEVICE, &E1, [2, 1, 3])
        .expect("record");
    let marks = |store: &mut S| load(store, &DEVICE).classes.map(|c| c.backed_up_next);
    assert_eq!(
        marks(store),
        [2, 1, 3],
        "each class has a backup mark of its own"
    );
    commit(store, &[new_epoch(5, DEVICE, Some(E1), E2, 0)]);
    assert_eq!(
        marks(store),
        [0; 3],
        "a new epoch starts without a backup mark"
    );
}

fn a_restore_returns_to_the_snapshot_and_keeps_the_registry<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            frame(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 1, 5, FrameStatus::Stored),
            ),
        ],
    );
    store.snapshot();
    commit(
        store,
        &[frame(
            3,
            DEVICE,
            E1,
            1,
            row(Class::P0, 1, 1, 6, FrameStatus::Stored),
        )],
    );
    commit(store, &[new_epoch(4, DEVICE, Some(E1), E2, 0)]);
    store
        .register(
            THIRD,
            test_identity::registration(&THIRD, key(), DeviceState::Active),
        )
        .expect("register");
    store
        .set_state(&DEVICE, DeviceState::Hold)
        .expect("set state");
    store.restore();
    assert_eq!(
        store.committed_next(&DEVICE, Class::P0),
        1,
        "a restore takes the commit mark back to the snapshot"
    );
    assert_eq!(
        store.stored(&DEVICE, Class::P0).len(),
        1,
        "a restore takes the stored blocks back to the snapshot"
    );
    let rec = load(store, &DEVICE);
    assert_eq!(
        (rec.epoch, store.epoch(&DEVICE)),
        (Some(E1), Some(E1)),
        "a restore takes the epoch back to the snapshot"
    );
    assert_eq!(
        rec.state,
        DeviceState::Hold,
        "a restore keeps the registry's changes"
    );
    assert!(
        store.load_device(&THIRD, 0).expect("load").is_some(),
        "a restore keeps a device registered after the snapshot"
    );
}

fn state_changes_reach_the_next_load<S: TestStore>(store: &mut S) {
    registered(store);
    store
        .set_state(&DEVICE, DeviceState::Hold)
        .expect("set state");
    assert_eq!(
        load(store, &DEVICE).state,
        DeviceState::Hold,
        "a state set directly reaches the next load"
    );
    let change = CommitRequest {
        id: 1,
        device: DEVICE,
        kind: CommitKind::SetState {
            from: DeviceState::Hold,
            state: DeviceState::Revoked,
        },
    };
    assert!(
        matches!(commit(store, &[change])[0], Outcome::Committed { .. }),
        "a state change from the current state commits"
    );
    assert_eq!(
        load(store, &DEVICE).state,
        DeviceState::Revoked,
        "a committed state change reaches the next load"
    );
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
        "a stale state change takes no position"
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
    assert_eq!(
        load(store, &DEVICE).epoch,
        None,
        "an epoch that fell with a stale state change is not the device's"
    );
    assert!(
        matches!(
            commit(
                store,
                &[set_state(4, DeviceState::Revoked, DeviceState::Hold)]
            )[0],
            Outcome::Committed { .. }
        ),
        "a state change from revoked commits when the device is revoked"
    );
    assert_eq!(
        load(store, &DEVICE).state,
        DeviceState::Hold,
        "a state change from revoked reaches the next load"
    );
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
    assert_eq!(
        since(store, 0),
        [100, 200],
        "every epoch issued since the time asked for loads, oldest first"
    );
    assert_eq!(
        since(store, 150),
        [200],
        "an epoch issued before the time asked for does not load"
    );
    assert_eq!(
        since(store, 200),
        [200],
        "an epoch issued at the very time asked for loads"
    );
}

fn unknown_devices_commit_nothing<S: TestStore>(store: &mut S) {
    let before = store.current_lsn();
    assert_eq!(
        commit(store, &[new_epoch(1, DEVICE, None, E1, 0)]),
        [Outcome::Stale],
        "a device never registered commits nothing"
    );
    assert_eq!(
        store.current_lsn(),
        before,
        "a commit for a device never registered takes no position"
    );
}

fn an_epoch_id_is_never_issued_twice<S: TestStore>(store: &mut S) {
    registered(store);
    commit(
        store,
        &[
            new_epoch(1, DEVICE, None, E1, 0),
            frame(
                2,
                DEVICE,
                E1,
                0,
                row(Class::P0, 0, 2, 5, FrameStatus::Stored),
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
    assert_eq!(
        store.current_lsn(),
        before,
        "an epoch refused as already issued takes no position"
    );
    commit(store, &[new_epoch(4, DEVICE, Some(E1), E2, 0)]);
    assert_eq!(
        commit(store, &[new_epoch(5, DEVICE, Some(E2), E1, 0)]),
        [Outcome::Stale],
        "nor one the device held before"
    );
    assert_eq!(
        load(store, &DEVICE).epoch,
        Some(E2),
        "the device keeps its epoch when an earlier one is refused"
    );
}

fn an_epoch_replaces_only_the_current_one<S: TestStore>(store: &mut S) {
    registered(store);
    commit(store, &[new_epoch(1, DEVICE, None, E1, 0)]);
    commit(store, &[new_epoch(2, DEVICE, Some(E1), E2, 0)]);
    assert_eq!(
        commit(store, &[new_epoch(3, DEVICE, Some(E1), E3, 0)]),
        [Outcome::Stale],
        "an epoch that is not current cannot be replaced"
    );
    assert_eq!(
        load(store, &DEVICE).epoch,
        Some(E2),
        "the device keeps its epoch when another was to be replaced"
    );
}

/// What a decoder reads: every frame that committed, numbered in commit order, and none
/// that did not; a restore takes it back to the snapshot.
fn the_archive_lists_what_committed<S: TestStore>(store: &mut S) {
    registered(store);
    commit(store, &[new_epoch(1, DEVICE, None, E1, 0)]);
    store.snapshot();
    let first = row(Class::P0, 0, 2, 1, FrameStatus::Stored);
    let second = row(Class::P0, 2, 1, 2, QUARANTINED);
    commit(
        store,
        &[
            frame(2, DEVICE, E1, 0, first.clone()),
            frame(3, DEVICE, E1, 2, second.clone()),
        ],
    );
    let off_the_mark = commit(
        store,
        &[frame(
            4,
            DEVICE,
            E1,
            7,
            row(Class::P1, 7, 1, 3, FrameStatus::Stored),
        )],
    );
    assert_eq!(
        off_the_mark,
        vec![Outcome::Stale],
        "a frame past its class's mark is stale"
    );
    let all: Vec<Archived> = store.archive_since(0);
    assert_eq!(
        all.iter()
            .map(|a| (a.device, a.epoch, a.row.clone()))
            .collect::<Vec<_>>(),
        vec![(DEVICE, E1, first), (DEVICE, E1, second)],
        "every committed frame, in commit order, and nothing stale"
    );
    assert!(
        all[0].frame_no < all[1].frame_no,
        "frame numbers grow in commit order"
    );
    assert_eq!(
        store.archive_since(all[0].frame_no).len(),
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
        &[frame(
            5,
            DEVICE,
            E1,
            0,
            row(Class::P0, 0, 2, 4, FrameStatus::Stored),
        )],
    );
    assert!(
        matches!(after[0], Outcome::Committed { .. }),
        "a frame after the restore commits"
    );
    let again = store.archive_since(0);
    assert_eq!(
        again.len(),
        1,
        "only the frame after the restore is in the archive"
    );
    assert!(
        again[0].frame_no > all[1].frame_no,
        "frame numbers keep growing across a restore"
    );
}

/// A body of `len` bytes that differs from every other of another `tag`.
fn body(len: usize, tag: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ tag).collect()
}

fn release(kind: ArtifactKind, version: u32, body: &[u8]) -> Published {
    release_for(HARDWARE_ID, kind, version, body)
}

fn release_for(hardware_id: &str, kind: ArtifactKind, version: u32, body: &[u8]) -> Published {
    signed(Manifest {
        hardware_id: hardware_id.into(),
        ..test_identity::manifest_for(kind, version, body)
    })
}

fn signed(manifest: Manifest) -> Published {
    Published {
        signed: test_identity::sign_manifest(&manifest, &[test_identity::RELEASE_SEED]),
        manifest,
    }
}

/// `DEVICE` of the test hardware and `OTHER` of another.
fn registered_on_two_boards<S: TestStore>(store: &mut S) {
    registered(store);
    let reg = Registration {
        hardware_id: OTHER_HARDWARE.into(),
        ..test_identity::registration(&OTHER, key(), DeviceState::Active)
    };
    store.register(OTHER, reg).expect("register");
}

fn default_for(p: &Published) -> ((ArtifactKind, String), Published) {
    let m = &p.manifest;
    ((m.kind, m.hardware_id.clone()), p.clone())
}

fn a_published_artifact_reads_back_in_slices<S: TestStore>(store: &mut S) {
    let b = body(40_000, 1);
    let m = release(ArtifactKind::Firmware, 1, &b);
    store.publish(&m.signed, &b).expect("publish");
    let sha = m.manifest.sha256;
    assert_eq!(
        store.read_chunk(&sha, 0, 16_384).expect("read"),
        b[..16_384],
        "a chunk from the start is the body's first bytes"
    );
    assert_eq!(
        store.read_chunk(&sha, 32_768, 16_384).expect("read"),
        b[32_768..],
        "the last slice is short: 7,232 bytes"
    );
    assert_eq!(
        store.read_chunk(&sha, 39_999, 1).expect("read"),
        b[39_999..],
        "the last byte reads back alone"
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

/// A rollback re-publishes old content under a newer version, and two boards may take the same
/// tables.
fn one_body_publishes_under_two_versions_and_for_two_hardware_ids<S: TestStore>(store: &mut S) {
    registered_on_two_boards(store);
    let b = body(20_000, 11);
    let v1 = release(ArtifactKind::Tables, 1, &b);
    let v2 = release(ArtifactKind::Tables, 2, &b);
    let theirs = release_for(OTHER_HARDWARE, ArtifactKind::Tables, 2, &b);
    for p in [&v1, &v2, &theirs] {
        store.publish(&p.signed, &b).expect("publish");
    }
    for device in [DEVICE, OTHER] {
        store
            .set_device_artifact(&device, ArtifactKind::Tables, Some(2))
            .expect("pin");
    }
    assert_eq!(
        load(store, &DEVICE).artifacts,
        ArtifactSet::from([(ArtifactKind::Tables, v2)]),
        "a pinned version is the one published for the device's hardware"
    );
    assert_eq!(
        load(store, &OTHER).artifacts,
        ArtifactSet::from([(ArtifactKind::Tables, theirs)]),
        "a device on other hardware is pinned what was published for that"
    );
    assert_eq!(
        store
            .read_chunk(&v1.manifest.sha256, 16_384, 16_384)
            .expect("read"),
        b[16_384..],
        "a body published three times still reads back"
    );
}

fn publishing_refuses_a_wrong_hash_or_size_and_a_repeated_version<S: TestStore>(store: &mut S) {
    let b = body(100, 2);
    let good = release(ArtifactKind::Tables, 1, &b);
    let short = signed(Manifest {
        size: 99,
        ..good.manifest.clone()
    });
    assert!(
        store.publish(&short.signed, &b).is_err(),
        "a size not the body's"
    );
    let b2 = body(100, 3);
    let other = release(ArtifactKind::Tables, 1, &b2);
    assert!(
        store.publish(&other.signed, &b).is_err(),
        "a hash not the body's"
    );
    store.publish(&good.signed, &b).expect("publish");
    assert!(
        store.publish(&good.signed, &b).is_err(),
        "the same manifest again"
    );
    assert!(
        store.publish(&other.signed, &b2).is_err(),
        "a (kind, hardware id, version) already published"
    );
    for (p, what) in [
        (
            release(ArtifactKind::Firmware, 1, &b2),
            "the same version of another kind",
        ),
        (
            release_for(OTHER_HARDWARE, ArtifactKind::Tables, 1, &b2),
            "the same version for other hardware",
        ),
    ] {
        store.publish(&p.signed, &b2).expect(what);
    }
    let zero = release(ArtifactKind::Trust, 0, &b2);
    assert!(store.publish(&zero.signed, &b2).is_err(), "version 0");
    for unread in [&[][..], &b2, &test_identity::trust_store()] {
        assert!(store.publish(unread, &b2).is_err(), "not a manifest");
    }
}

fn a_forged_manifest_can_be_published_and_reads_back_as_it_was<S: TestStore>(store: &mut S) {
    registered(store);
    let b = body(100, 13);
    let manifest = test_identity::manifest_for(ArtifactKind::Tables, 1, &b);
    let forged = Published {
        signed: test_identity::sign_manifest(&manifest, &[test_identity::ROGUE_SEED]),
        manifest,
    };
    store.publish(&forged.signed, &b).expect("publish");
    store
        .set_fleet(ArtifactKind::Tables, HARDWARE_ID, Some(1))
        .expect("set fleet");
    assert_eq!(
        store.fleet().expect("fleet"),
        Fleet::from([default_for(&forged)]),
        "a forged manifest reads back in the fleet as it was published"
    );
}

fn the_fleet_reads_back<S: TestStore>(store: &mut S) {
    let b = body(300, 7);
    for kind in [ArtifactKind::Configuration, ArtifactKind::Tables] {
        let p = release(kind, 1, &b);
        store.publish(&p.signed, &b).expect("publish");
        assert_eq!(
            store.fleet().expect("fleet"),
            Fleet::new(),
            "publishing alone sets no default"
        );
        assert!(
            store.set_fleet(kind, HARDWARE_ID, Some(2)).is_err(),
            "a default cannot be a version not published"
        );
        store
            .set_fleet(kind, HARDWARE_ID, Some(1))
            .expect("set fleet");
        assert_eq!(
            store.fleet().expect("fleet"),
            Fleet::from([default_for(&p)]),
            "a default reads back as what was published"
        );
        store
            .set_fleet(kind, HARDWARE_ID, None)
            .expect("clear fleet");
    }
    assert_eq!(
        store.fleet().expect("fleet"),
        Fleet::new(),
        "a cleared default is gone"
    );
}

/// Each board has defaults of its own, and neither is given what was published for the other.
fn a_default_is_for_one_hardware_id<S: TestStore>(store: &mut S) {
    let b = body(300, 14);
    let kind = ArtifactKind::Firmware;
    let mine = release(kind, 1, &b);
    let theirs = release_for(OTHER_HARDWARE, kind, 2, &b);
    for p in [&mine, &theirs] {
        store.publish(&p.signed, &b).expect("publish");
    }
    assert!(
        store.set_fleet(kind, HARDWARE_ID, Some(2)).is_err(),
        "a default cannot be a version published for other hardware"
    );
    store
        .set_fleet(kind, HARDWARE_ID, Some(1))
        .expect("set fleet");
    store
        .set_fleet(kind, OTHER_HARDWARE, Some(2))
        .expect("set fleet");
    assert_eq!(
        store.fleet().expect("fleet"),
        Fleet::from([default_for(&mine), default_for(&theirs)]),
        "each hardware id has a default of its own"
    );
    store
        .set_fleet(kind, HARDWARE_ID, None)
        .expect("clear fleet");
    assert_eq!(
        store.fleet().expect("fleet"),
        Fleet::from([default_for(&theirs)]),
        "clearing one hardware id's default leaves the other's"
    );
}

fn a_device_loads_its_pins<S: TestStore>(store: &mut S) {
    registered_on_two_boards(store);
    let f = body(1_000, 8);
    let firmware = release(ArtifactKind::Firmware, 3, &f);
    store.publish(&firmware.signed, &f).expect("publish");
    let c = body(64, 9);
    let configuration = release(ArtifactKind::Configuration, 1, &c);
    store.publish(&configuration.signed, &c).expect("publish");
    let mut pin = |device: &DeviceKey, kind, version| {
        store
            .set_device_artifact(device, kind, version)
            .map(|()| load(store, device).artifacts)
    };
    assert!(
        pin(&DEVICE, ArtifactKind::Firmware, Some(4)).is_err(),
        "a pin cannot be a version not published"
    );
    assert!(
        pin(&OTHER, ArtifactKind::Firmware, Some(3)).is_err(),
        "a pin cannot be a version published for other hardware"
    );
    assert!(
        pin(&THIRD, ArtifactKind::Firmware, Some(3)).is_err(),
        "an unregistered device takes no pin"
    );
    pin(&DEVICE, ArtifactKind::Firmware, Some(3)).expect("pin");
    assert_eq!(
        pin(&DEVICE, ArtifactKind::Configuration, Some(1)).expect("pin"),
        ArtifactSet::from([
            (ArtifactKind::Configuration, configuration.clone()),
            (ArtifactKind::Firmware, firmware),
        ]),
        "a device loads every pin it has, one per kind"
    );
    assert_eq!(
        pin(&DEVICE, ArtifactKind::Firmware, None).expect("unpin"),
        ArtifactSet::from([(ArtifactKind::Configuration, configuration)]),
        "a pin that is removed is gone, and the other stays"
    );
    assert_eq!(
        load(store, &OTHER).artifacts,
        ArtifactSet::new(),
        "one device's pins are not another's"
    );
}

fn report(
    kind: ArtifactKind,
    version: u32,
    outcome: artifact::Outcome,
    reason: u32,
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
    // Made in another order than by kind.
    let refused = report(
        ArtifactKind::Firmware,
        7,
        artifact::Outcome::Refused,
        Refusal::ThresholdNotMet.code().into(),
        1_000,
    );
    let failed = report(
        ArtifactKind::Tables,
        2,
        artifact::Outcome::Failed,
        Reason::Hash as u32,
        2_000,
    );
    let applied = report(
        ArtifactKind::Tables,
        2,
        artifact::Outcome::Applied,
        Reason::None as u32,
        3_000,
    );
    for r in [&refused, &failed, &applied] {
        store.record_report(r).expect("record");
    }
    assert_eq!(
        store.reports(&DEVICE),
        vec![applied, refused],
        "reports read back by kind, the latest of each"
    );
    assert!(
        store.reports(&OTHER).is_empty(),
        "one device's reports are not another's"
    );
    let stranger = ArtifactReport {
        device: THIRD,
        ..report(
            ArtifactKind::Tables,
            1,
            artifact::Outcome::Applied,
            Reason::None as u32,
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
    store.publish(&m.signed, &b).expect("publish");
    store
        .set_fleet(ArtifactKind::Trust, HARDWARE_ID, Some(2))
        .expect("set fleet");
    store
        .set_device_artifact(&DEVICE, ArtifactKind::Trust, Some(2))
        .expect("pin");
    let r = report(
        ArtifactKind::Trust,
        2,
        artifact::Outcome::Applied,
        Reason::None as u32,
        5,
    );
    store.record_report(&r).expect("record");
    store.restore();
    assert_eq!(
        store
            .read_chunk(&m.manifest.sha256, 0, 10)
            .expect("still published"),
        b[..10],
        "a restore keeps a published body"
    );
    assert_eq!(
        store.fleet().expect("fleet"),
        Fleet::from([default_for(&m)]),
        "a restore keeps the fleet's defaults"
    );
    assert_eq!(
        load(store, &DEVICE).artifacts,
        ArtifactSet::from([(ArtifactKind::Trust, m)]),
        "a restore keeps a device's pins"
    );
    assert_eq!(
        store.reports(&DEVICE),
        vec![r],
        "a restore keeps a device's reports"
    );
}
