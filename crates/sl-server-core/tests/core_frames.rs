mod common;

use common::*;
use sl_proto::auth::Signer as _;
use sl_proto::ids::Class;
use sl_proto::v2::frame::MAX_FRAME_BYTES;
use sl_proto::v2::refusal::Refusal;
use sl_proto::wire::{DeviceState, Frame, MIN_FRAME_CHARGE};
use sl_server_core::check::{QuarantineReason, check_frame};
use sl_server_core::machine::{Config, Core, Output};
use sl_server_core::store::{ClassRecord, CommitKind, DeviceRecord, FrameStatus, Outcome};
use sl_server_core::test_identity;
use sl_server_core::types::{Alert, Lsn};

/// An active session 1 on a fresh epoch, committed at position 1. Returns the epoch.
fn active(core: &mut Core) -> [u8; 16] {
    let epoch = connect(core, 1, &record(DeviceState::Active), &[], [0; 3], 1).epoch;
    epoch.try_into().unwrap()
}

/// `f` with one bit of its signed bytes flipped on the way.
fn flipped(mut f: Frame) -> Frame {
    let last = f.frame.len() - 1;
    f.frame[last] ^= 1;
    f
}

fn from_next(kind: &CommitKind) -> u64 {
    match kind {
        CommitKind::Frame { from_next, .. } => *from_next,
        other => panic!("not a frame: {other:?}"),
    }
}

#[test]
fn frames_are_committed_in_order_and_acknowledged_after_commit() {
    let mut core = reference();
    active(&mut core);
    let a = frame(START, Class::P0, 0, 1);
    let b = frame(chain_of(&a), Class::P0, 1, 2);
    let c = frame(chain_of(&b), Class::P0, 2, 3);
    let mut requests = Vec::new();
    for x in [a, b, c] {
        let out = send(&mut core, 1, x);
        assert!(
            acks(&out, 1).is_empty(),
            "nothing is acknowledged before it commits"
        );
        requests.extend(commits(&out));
    }
    let from: Vec<u64> = requests.iter().map(|r| from_next(&r.kind)).collect();
    assert_eq!(from, [0, 1, 2]);
    let mut seen = Vec::new();
    for (i, r) in requests.iter().enumerate() {
        seen.extend(acks(&answer(&mut core, r, committed(2 + i as u64)), 1));
    }
    assert_eq!(seen, [(0, 1, 0), (0, 2, 0), (0, 3, 0)]);
}

#[test]
fn a_resend_of_a_frame_in_flight_is_acknowledged_once_its_range_commits() {
    let mut core = reference();
    active(&mut core);
    let a = frame(START, Class::P0, 0, 1);
    let pending = commits(&send(&mut core, 1, a.clone()));
    let out = send(&mut core, 1, a);
    assert!(commits(&out).is_empty() && acks(&out, 1).is_empty());
    let out = answer(&mut core, &pending[0], committed(2));
    assert_eq!(acks(&out, 1), [(0, 1, 0), (0, 1, 0)]);
}

#[test]
fn a_frame_must_chain_from_the_one_in_flight_before_it() {
    let mut core = reference();
    active(&mut core);
    send(&mut core, 1, frame(START, Class::P0, 0, 1));
    let out = send(&mut core, 1, frame([0x55; 32], Class::P0, 1, 2));
    assert_eq!(alerts(&out), [Alert::HashConflict(DEVICE, Class::P0, 1)]);
    assert!(closed(&out, 1));
}

#[test]
fn a_frame_that_overtook_one_in_flight_is_out_of_order() {
    let mut core = reference();
    active(&mut core);
    let a = frame(START, Class::P0, 0, 1);
    let b = frame(chain_of(&a), Class::P0, 1, 2);
    let c = frame(chain_of(&b), Class::P0, 2, 3);
    send(&mut core, 1, a);
    let out = send(&mut core, 1, c);
    assert_eq!(alerts(&out), [Alert::OutOfOrder(DEVICE, Class::P0, 2)]);
    assert!(closed(&out, 1) && commits(&out).is_empty());
}

#[test]
fn credit_is_spent_by_frames_and_returned_when_they_commit() {
    let a = sized(START, Class::P1, 0, 6_000);
    let b = sized(chain_of(&a), Class::P1, 1, 6_000);
    let c = sized(chain_of(&b), Class::P1, 2, 10);
    let (len_a, len_b) = (a.frame.len() as u64, b.frame.len() as u64);
    assert!(len_a < GRANT[1] && len_a + len_b > GRANT[1]);

    // Each frame costs its whole signed length, the second overdrawing the allowance, and each
    // is handed back in full: the device's balance is the grant again.
    let mut core = reference();
    active(&mut core);
    let ra = commits(&send(&mut core, 1, a.clone()));
    let rb = commits(&send(&mut core, 1, b.clone()));
    assert_eq!(
        credits(&answer(&mut core, &ra[0], committed(2)), 1),
        [(1, len_a)]
    );
    assert_eq!(
        credits(&answer(&mut core, &rb[0], committed(3)), 1),
        [(1, len_b)]
    );

    let mut core = reference();
    active(&mut core);
    send(&mut core, 1, a);
    send(&mut core, 1, b);
    assert!(
        closed(&send(&mut core, 1, c), 1),
        "a frame with no credit outstanding"
    );
}

#[test]
fn a_small_frame_costs_the_minimum_and_gives_it_back() {
    let mut frames = Vec::new();
    let mut prev = START;
    for seq in 0..4 {
        let f = frame(prev, Class::P1, seq, 1);
        assert!((f.frame.len() as u64) < MIN_FRAME_CHARGE);
        prev = chain_of(&f);
        frames.push(f);
    }
    // A grant of two and a half minimum charges: three frames may be on their way at once.
    assert!(GRANT[1] > 2 * MIN_FRAME_CHARGE && GRANT[1] <= 3 * MIN_FRAME_CHARGE);
    let mut core = reference();
    active(&mut core);
    let mut pending = Vec::new();
    for f in &frames[..3] {
        pending.extend(commits(&send(&mut core, 1, f.clone())));
    }
    for (i, request) in pending.iter().enumerate() {
        let out = answer(&mut core, request, committed(2 + i as u64));
        assert_eq!(credits(&out, 1), [(1, MIN_FRAME_CHARGE)]);
    }
    assert_eq!(commits(&send(&mut core, 1, frames[3].clone())).len(), 1);

    let mut core = reference();
    active(&mut core);
    for f in &frames[..3] {
        assert!(!closed(&send(&mut core, 1, f.clone()), 1));
    }
    assert!(closed(&send(&mut core, 1, frames[3].clone()), 1));
}

#[test]
fn a_failed_commit_closes_the_session_and_forgets_what_was_accepted() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let a = frame(START, Class::P0, 0, 1);
    let b = frame(chain_of(&a), Class::P0, 1, 2);
    let ra = commits(&send(&mut core, 1, a));
    let rb = commits(&send(&mut core, 1, b.clone()));
    answer(&mut core, &ra[0], committed(2));
    assert!(closed(&answer(&mut core, &rb[0], Outcome::Failed), 1));
    let welcome = connect(&mut core, 2, &rec, &epoch, [2, 0, 0], 3);
    assert_eq!(welcome.marks[0].committed_next, 1);
    let requests = commits(&send(&mut core, 2, b));
    assert_eq!(from_next(&requests[0].kind), 1, "taken again from the mark");
}

#[test]
fn a_stale_commit_makes_the_device_load_again() {
    let mut core = reference();
    let epoch = active(&mut core);
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    assert!(closed(&answer(&mut core, &pending[0], Outcome::Stale), 1));
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&epoch, [1, 0, 0]));
    assert!(matches!(
        core.take_outputs().as_slice(),
        [Output::Load { .. }]
    ));
}

#[test]
fn a_damaged_frame_closes_the_session_and_nothing_is_committed() {
    let mut fields = frame(START, Class::P0, 0, 1);
    fields.first_seq = 9;
    fields.end_seq = 10;
    let body = flipped(frame(START, Class::P0, 0, 1));
    for (bad, first_seq) in [(fields, 9), (body, 0)] {
        let mut core = reference();
        active(&mut core);
        let out = send(&mut core, 1, bad);
        assert_eq!(alerts(&out), [Alert::Damaged(DEVICE, Class::P0, first_seq)]);
        assert!(closed(&out, 1) && commits(&out).is_empty() && acks(&out, 1).is_empty());
    }
}

#[test]
fn what_a_resend_holds_is_not_looked_at_but_damage_on_the_way_is() {
    let mut core = reference();
    active(&mut core);
    let a = frame(START, Class::P0, 0, 1);
    let pending = commits(&send(&mut core, 1, a.clone()));
    answer(&mut core, &pending[0], committed(2));
    // Under a check of its own the frame came as it was sent, and the range is held already.
    let out = send(&mut core, 1, flipped(a.clone()).with_check());
    assert_eq!(acks(&out, 1), [(0, 1, 0)]);
    assert!(alerts(&out).is_empty() && commits(&out).is_empty());
    let out = send(&mut core, 1, flipped(a));
    assert_eq!(alerts(&out), [Alert::Damaged(DEVICE, Class::P0, 0)]);
    assert!(closed(&out, 1));
}

#[test]
fn repeated_damage_alerts_at_the_third_and_backs_off() {
    let mut core = with_config(Config::production(
        HOST,
        GRANT,
        test_identity::identity(HOST),
    ));
    core.on_tick(1_000);
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let bad = flipped(frame(START, Class::P0, 0, 1));
    let mut seen = Vec::new();
    for sid in 1..=4 {
        if sid > 1 {
            connect(&mut core, sid, &rec, &epoch, [1, 0, 0], sid);
        }
        seen.extend(send(&mut core, sid, bad.clone()));
    }
    let raised: Vec<Alert> = alerts(&seen)
        .into_iter()
        .filter(|a| !matches!(a, Alert::Damaged(..)))
        .collect();
    assert_eq!(raised, [Alert::RepeatedDamage(DEVICE, Class::P0, 0)]);
    let waits: Vec<u64> = seen
        .iter()
        .filter_map(|o| match o {
            Output::Backoff { until_ms, .. } => Some(*until_ms),
            _ => None,
        })
        .collect();
    assert_eq!(waits, [61_000, 121_000]);
}

#[test]
fn a_frame_taken_starts_its_damage_count_again() {
    let mut core = with_config(Config::production(
        HOST,
        GRANT,
        test_identity::identity(HOST),
    ));
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let good = frame(START, Class::P0, 0, 1);
    let body = flipped(good.clone());
    let mut fields = good.clone();
    fields.end_seq = 5;
    let mut seen = Vec::new();
    let mut sid = 1;
    for bad in [body.clone(), body] {
        seen.extend(send(&mut core, sid, bad));
        sid += 1;
        connect(&mut core, sid, &rec, &epoch, [1, 0, 0], sid);
    }
    let pending = commits(&send(&mut core, sid, good));
    answer(&mut core, &pending[0], committed(9));
    for bad in [fields.clone(), fields] {
        seen.extend(send(&mut core, sid, bad));
        sid += 1;
        connect(&mut core, sid, &rec, &epoch, [1, 0, 0], sid);
    }
    assert!(!alerts(&seen).contains(&Alert::RepeatedDamage(DEVICE, Class::P0, 0)));
}

#[test]
fn a_frame_that_cannot_be_believed_is_committed_quarantined_with_its_alert() {
    let not_a_frame = junk(Class::P1, 0, 40);
    let mut lies = frame(START, Class::P1, 0, 1);
    lies.end_seq = 2;
    let lies = lies.with_check();
    let another_epoch = frame_in([9; 16], START, Class::P1, 0, 1);
    for (f, reason) in [
        (not_a_frame, QuarantineReason::Refused(Refusal::Malformed)),
        (lies, QuarantineReason::OuterMismatch),
        (another_epoch, QuarantineReason::WrongEpoch),
    ] {
        let mut core = reference();
        active(&mut core);
        let out = send(&mut core, 1, f.clone());
        assert_eq!(
            alerts(&out),
            [Alert::Quarantined(DEVICE, Class::P1, 0, reason)]
        );
        let requests = commits(&out);
        let CommitKind::Frame { row, .. } = &requests[0].kind else {
            panic!("{requests:?}")
        };
        assert_eq!(row.status, FrameStatus::Quarantined(reason));
        assert_eq!(row.frame, f.frame, "kept as it came");
        assert!(row.boot_ids.is_empty(), "nothing in it is believed");
        let out = answer(&mut core, &requests[0], committed(2));
        assert_eq!(acks(&out, 1), [(1, f.end_seq, 0)], "and acknowledged");
    }
}

/// A core whose quarantine has room for one whole frame and `spare` bytes.
fn with_quota(spare: u64) -> Core {
    let mut config = Config::reference(HOST, GRANT);
    config.limits.quarantine_quota = MAX_FRAME_BYTES as u64 + spare;
    with_config(config)
}

#[test]
fn a_class_without_room_for_a_whole_frame_gets_its_acks_and_no_credit() {
    let mut core = with_quota(40);
    active(&mut core);
    let out = send(&mut core, 1, junk(Class::P2, 0, 40));
    let out = commit_all(&mut core, &out, 2);
    assert_eq!(credits(&out, 1), [(2, MIN_FRAME_CHARGE)], "40 of 40 used");
    let out = send(&mut core, 1, junk(Class::P2, 1, 1));
    let out = commit_all(&mut core, &out, 3);
    assert_eq!(acks(&out, 1), [(2, 2, 0)]);
    assert!(credits(&out, 1).is_empty(), "one byte past it");
    // Another class has room of its own.
    let out = send(&mut core, 1, junk(Class::P1, 0, 40));
    let out = commit_all(&mut core, &out, 4);
    assert_eq!(credits(&out, 1), [(1, MIN_FRAME_CHARGE)]);
    // The allowance that is left goes, and then the class is out of credit.
    let out = send(&mut core, 1, junk(Class::P2, 2, 40));
    commit_all(&mut core, &out, 5);
    let out = send(&mut core, 1, junk(Class::P2, 3, 40));
    commit_all(&mut core, &out, 6);
    assert!(closed(&send(&mut core, 1, junk(Class::P2, 4, 40)), 1));
}

#[test]
fn stored_frames_use_no_room() {
    let mut core = with_quota(0);
    active(&mut core);
    let out = send(&mut core, 1, sized(START, Class::P1, 0, 5_000));
    let out = commit_all(&mut core, &out, 2);
    assert_eq!(credits(&out, 1).len(), 1);
}

#[test]
fn a_release_gives_each_class_what_was_withheld_once_it_has_room() {
    let mut core = with_quota(40);
    active(&mut core);
    let mut lsn = 1;
    let mut commit = |core: &mut Core, f| {
        lsn += 1;
        let out = send(core, 1, f);
        credits(&commit_all(core, &out, lsn), 1)
    };
    for class in [Class::P2, Class::P1] {
        assert!(commit(&mut core, junk(class, 0, 41)).is_empty());
    }
    assert!(commit(&mut core, junk(Class::P2, 1, 5_000)).is_empty());
    core.on_quarantine_released(&DEVICE, [0, 41, 41]);
    assert!(core.take_outputs().is_empty(), "no class has room yet");
    core.on_quarantine_released(&DEVICE, [0, 40, 0]);
    let out = core.take_outputs();
    assert_eq!(
        credits(&out, 1),
        [(1, MIN_FRAME_CHARGE), (2, MIN_FRAME_CHARGE + 5_000)],
        "in class order, all of it"
    );
    assert_eq!(out.len(), 2);
    core.on_quarantine_released(&DEVICE, [0; 3]);
    assert!(core.take_outputs().is_empty(), "nothing is given twice");
}

#[test]
fn a_release_counts_the_quarantined_frames_still_on_their_way_to_the_store() {
    let mut core = with_quota(40);
    active(&mut core);
    let first = commits(&send(&mut core, 1, junk(Class::P2, 0, 41)));
    core.on_quarantine_released(&DEVICE, [0; 3]);
    assert!(credits(&answer(&mut core, &first[0], committed(2)), 1).is_empty());
    core.on_quarantine_released(&DEVICE, [0; 3]);
    assert_eq!(
        credits(&core.take_outputs(), 1),
        [(2, MIN_FRAME_CHARGE)],
        "the store has answered: what it keeps is all there is"
    );
}

#[test]
fn a_failed_commit_gives_its_room_back() {
    // Eviction is off: what is under test is what memory counts.
    let mut config = Config {
        idle_evict_ms: None,
        ..Config::reference(HOST, GRANT)
    };
    config.limits.quarantine_quota = MAX_FRAME_BYTES as u64 + 40;
    let mut core = with_config(config);
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let pending = commits(&send(&mut core, 1, junk(Class::P2, 0, 41)));
    answer(&mut core, &pending[0], Outcome::Failed);
    let out = handshake(&mut core, 2, &rec, &epoch, [0, 0, 1]);
    assert_eq!(
        credits(&out, 2),
        [(0, GRANT[0]), (1, GRANT[1]), (2, GRANT[2])]
    );
}

#[test]
fn a_session_of_a_full_class_starts_without_its_grant_and_gets_it_at_the_release() {
    let mut core = with_quota(40);
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some([4; 16]);
    rec.quarantined_bytes = [0, 41, 40];
    let out = handshake(&mut core, 1, &rec, &[4; 16], [0; 3]);
    assert_eq!(credits(&out, 1), [(0, GRANT[0]), (2, GRANT[2])]);
    core.on_quarantine_released(&DEVICE, [0; 3]);
    assert_eq!(credits(&core.take_outputs(), 1), [(1, GRANT[1])]);
}

#[test]
fn a_release_during_a_load_applies_over_the_record_the_load_read() {
    let mut core = with_quota(40);
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some([4; 16]);
    rec.quarantined_bytes = [0, 41, 0];
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[4; 16], [0; 3]));
    core.take_outputs();
    core.on_quarantine_released(&DEVICE, [0; 3]);
    core.on_loaded(DEVICE, Ok(Some(rec)));
    let nonce = challenge_in(&core.take_outputs(), 1).expect("a Challenge");
    auth(&mut core, 1, &nonce);
    assert_eq!(credits(&core.take_outputs(), 1).len(), 3);
}

#[test]
fn a_shell_checks_a_frame_with_the_key_of_its_session() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let nonce = challenge_in(&core.take_outputs(), 1).expect("a Challenge");
    assert_eq!(
        core.session_key(1),
        None,
        "nothing is proved before the Auth"
    );
    auth(&mut core, 1, &nonce);
    let out = core.take_outputs();
    commit_all(&mut core, &out, 1);
    let (device, key) = core.session_key(1).expect("proved");
    assert_eq!((device, key), (DEVICE, signer().public_key()));
    core.on_checked_frame(1, check_frame(frame(START, Class::P0, 0, 1), &device, &key));
    let out = core.take_outputs();
    assert_eq!(acks(&commit_all(&mut core, &out, 2), 1), [(0, 1, 0)]);
    core.on_disconnect(1);
    assert_eq!(core.session_key(1), None);
}

#[test]
fn a_conflict_retires_the_epoch_and_the_next_one_says_why() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = active(&mut core);
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    answer(&mut core, &pending[0], committed(2));
    let out = send(&mut core, 1, frame(START, Class::P0, 0, 99));
    assert_eq!(alerts(&out), [Alert::HashConflict(DEVICE, Class::P0, 0)]);
    let requests = commits(&out);
    assert_eq!(requests[0].kind, CommitKind::RetireEpoch { epoch });
    assert!(closed(&out, 1));
    answer(&mut core, &requests[0], committed(3));
    // The device is evicted once retired; its Load reads the record the store now holds.
    let retired = DeviceRecord {
        retired: true,
        ..rec
    };
    let out = handshake(&mut core, 2, &retired, &epoch, [1, 0, 0]);
    assert!(
        alerts(&out).is_empty(),
        "no StaleEpoch: the server gave the epoch up itself"
    );
    assert!(matches!(
        commits(&out)[0].kind,
        CommitKind::NewEpoch {
            replaces: None,
            reason: sl_server_core::store::EpochReason::Conflict,
            ..
        }
    ));
}

#[test]
fn a_frame_of_no_records_closes_the_session() {
    let mut core = reference();
    active(&mut core);
    let mut empty = frame(START, Class::P0, 0, 1);
    empty.end_seq = 0;
    let out = send(&mut core, 1, empty.with_check());
    assert!(closed(&out, 1) && alerts(&out).is_empty() && commits(&out).is_empty());
}

#[test]
fn archiving_raises_the_backup_mark_commit_by_commit() {
    let mut core = reference();
    let epoch = active(&mut core);
    let a = frame(START, Class::P0, 0, 1);
    let b = frame(chain_of(&a), Class::P0, 1, 2);
    let ra = commits(&send(&mut core, 1, a));
    answer(&mut core, &ra[0], committed(5));
    let rb = commits(&send(&mut core, 1, b));
    answer(&mut core, &rb[0], committed(7));

    core.on_archived(Lsn(6));
    let out = core.take_outputs();
    assert_eq!(acks(&out, 1), [(0, 2, 1), (1, 0, 0), (2, 0, 0)]);
    assert!(out.contains(&Output::RecordBackup {
        device: DEVICE,
        epoch,
        backed_up_next: [1, 0, 0]
    }));

    core.on_archived(Lsn(7));
    let out = core.take_outputs();
    assert_eq!(acks(&out, 1)[0], (0, 2, 2));

    core.on_archived(Lsn(7));
    let out = core.take_outputs();
    assert_eq!(
        acks(&out, 1).len(),
        3,
        "every active session hears, as from the reference server"
    );
    assert!(
        !out.iter().any(|o| matches!(o, Output::RecordBackup { .. })),
        "nothing moved"
    );
}

#[test]
fn a_loaded_device_is_backed_up_once_the_archive_passes_its_last_commit() {
    let mut core = reference();
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some([4; 16]);
    rec.classes[0] = ClassRecord {
        committed_next: 5,
        backed_up_next: 2,
        chain: Some([2; 32]),
        commit_lsn: Lsn(9),
    };
    let welcome = connect(&mut core, 1, &rec, &[4; 16], [5, 0, 0], 1);
    assert_eq!(
        (
            welcome.marks[0].committed_next,
            welcome.marks[0].backed_up_next
        ),
        (5, 2)
    );
    core.on_archived(Lsn(8));
    assert_eq!(acks(&core.take_outputs(), 1)[0], (0, 5, 2));
    core.on_archived(Lsn(9));
    assert_eq!(acks(&core.take_outputs(), 1)[0], (0, 5, 5));
}

// What an asynchronous executor can answer: late, out of order, `Failed` or `Stale`.

#[test]
fn a_failed_retirement_leaves_the_epoch_held_as_the_store_does() {
    // Eviction is off: what is under test is the epoch memory holds, not the store's.
    let mut core = with_config(Config {
        idle_evict_ms: None,
        ..Config::reference(HOST, GRANT)
    });
    let rec = record(DeviceState::Active);
    let epoch = active(&mut core);
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    answer(&mut core, &pending[0], committed(2));
    let out = send(&mut core, 1, frame(START, Class::P0, 0, 99));
    let requests = commits(&out);
    assert_eq!(requests[0].kind, CommitKind::RetireEpoch { epoch });
    answer(&mut core, &requests[0], Outcome::Failed);
    core.on_archived(Lsn(2));
    assert!(
        core.take_outputs().contains(&Output::RecordBackup {
            device: DEVICE,
            epoch,
            backed_up_next: [1, 0, 0]
        }),
        "the epoch is still current, and its backup mark is recorded"
    );
    let out = handshake(&mut core, 2, &rec, &epoch, [1, 0, 0]);
    assert!(commits(&out).is_empty() && alerts(&out).is_empty());
    let welcome = welcome_in(&out, 2).expect("a Welcome for the epoch still held");
    assert_eq!(
        (welcome.epoch, welcome.marks[0].committed_next),
        (epoch.to_vec(), 1)
    );
}

#[test]
fn a_stale_retirement_makes_the_device_load_again() {
    let mut core = reference();
    let epoch = active(&mut core);
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    answer(&mut core, &pending[0], committed(2));
    let requests = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 99)));
    answer(&mut core, &requests[0], Outcome::Stale);
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&epoch, [1, 0, 0]));
    assert!(matches!(
        core.take_outputs().as_slice(),
        [Output::Load { .. }]
    ));
}

#[test]
fn a_retired_epoch_takes_no_backup_mark() {
    let mut core = reference();
    active(&mut core);
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    answer(&mut core, &pending[0], committed(2));
    let requests = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 99)));
    answer(&mut core, &requests[0], committed(3));
    core.on_archived(Lsn(3));
    assert!(core.take_outputs().is_empty());
}

#[test]
fn a_stale_answer_closes_a_session_waiting_on_it_and_the_device_loads_again() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = active(&mut core);
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    let out = handshake(&mut core, 2, &rec, &epoch, [1, 0, 0]);
    assert!(
        evicted(&out, 1) && welcome_in(&out, 2).is_none(),
        "waiting on the frame"
    );
    let out = answer(&mut core, &pending[0], Outcome::Stale);
    assert!(closed(&out, 2) && welcome_in(&out, 2).is_none());
    core.on_connect(3, [0xB1; 32]);
    core.on_message(3, hello(&epoch, [1, 0, 0]));
    assert!(matches!(
        core.take_outputs().as_slice(),
        [Output::Load { .. }]
    ));
}

#[test]
fn answers_out_of_order_never_move_a_mark_back() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = active(&mut core);
    let a = frame(START, Class::P0, 0, 1);
    let b = frame(chain_of(&a), Class::P0, 1, 2);
    let ra = commits(&send(&mut core, 1, a));
    let rb = commits(&send(&mut core, 1, b.clone()));
    answer(&mut core, &rb[0], committed(2));
    answer(&mut core, &ra[0], committed(2));
    let welcome = connect(&mut core, 2, &rec, &epoch, [2, 0, 0], 3);
    assert_eq!(welcome.marks[0].committed_next, 2);
    assert_eq!(
        welcome.marks[0].chain, b.chain_after,
        "the chain of the last frame, not the earlier"
    );
}
