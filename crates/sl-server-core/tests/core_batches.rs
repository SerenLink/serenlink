mod common;

use common::*;
use sl_proto::ids::Class;
use sl_proto::wire::DeviceState;
use sl_server_core::machine::{Config, Core, Output};
use sl_server_core::store::{BatchStatus, ClassRecord, CommitKind, DeviceRecord, Outcome};
use sl_server_core::test_identity;
use sl_server_core::types::{Alert, Lsn};

/// An active session 1 on a fresh epoch, committed at position 1. Returns the epoch.
fn active(core: &mut Core) -> [u8; 16] {
    let epoch = connect(core, 1, &record(DeviceState::Active), &[], [0; 3], 1).epoch;
    epoch.try_into().unwrap()
}

fn from_next(kind: &CommitKind) -> u64 {
    match kind {
        CommitKind::Batch { from_next, .. } => *from_next,
        other => panic!("not a batch: {other:?}"),
    }
}

#[test]
fn batches_are_committed_in_order_and_acknowledged_after_commit() {
    let mut core = reference();
    active(&mut core);
    let a = batch(START, Class::P0, 0, 1);
    let b = batch(chain_of(&a), Class::P0, 1, 2);
    let c = batch(chain_of(&b), Class::P0, 2, 3);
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
fn a_resend_of_a_batch_in_flight_is_acknowledged_once_its_range_commits() {
    let mut core = reference();
    active(&mut core);
    let a = batch(START, Class::P0, 0, 1);
    let pending = commits(&send(&mut core, 1, a.clone()));
    let out = send(&mut core, 1, a);
    assert!(commits(&out).is_empty() && acks(&out, 1).is_empty());
    let out = answer(&mut core, &pending[0], committed(2));
    assert_eq!(acks(&out, 1), [(0, 1, 0), (0, 1, 0)]);
}

#[test]
fn a_batch_must_chain_from_the_one_in_flight_before_it() {
    let mut core = reference();
    active(&mut core);
    send(&mut core, 1, batch(START, Class::P0, 0, 1));
    let out = send(&mut core, 1, batch([0x55; 16], Class::P0, 1, 2));
    assert_eq!(alerts(&out), [Alert::HashConflict(DEVICE, Class::P0, 1)]);
    assert!(closed(&out, 1));
}

#[test]
fn a_batch_that_overtook_one_in_flight_is_out_of_order() {
    let mut core = reference();
    active(&mut core);
    let a = batch(START, Class::P0, 0, 1);
    let b = batch(chain_of(&a), Class::P0, 1, 2);
    let c = batch(chain_of(&b), Class::P0, 2, 3);
    send(&mut core, 1, a);
    let out = send(&mut core, 1, c);
    assert_eq!(alerts(&out), [Alert::OutOfOrder(DEVICE, Class::P0, 2)]);
    assert!(closed(&out, 1) && commits(&out).is_empty());
}

#[test]
fn credit_is_spent_by_batches_and_returned_when_they_commit() {
    let a = sized(START, Class::P1, 0, 600);
    let b = sized(chain_of(&a), Class::P1, 1, 600);
    let c = sized(chain_of(&b), Class::P1, 2, 10);
    let (len_a, len_b) = (a.block.len() as u64, b.block.len() as u64);
    assert!(len_a < 1_000 && len_a + len_b > 1_000);

    // Each batch costs its whole length, the second overdrawing the allowance, and each is
    // handed back in full: the device's balance, 1 000 - len_a - len_b + len_a + len_b, is
    // the grant again.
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
        "a batch with no credit outstanding"
    );
}

#[test]
fn a_failed_commit_closes_the_session_and_forgets_what_was_accepted() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let a = batch(START, Class::P0, 0, 1);
    let b = batch(chain_of(&a), Class::P0, 1, 2);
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
    let pending = commits(&send(&mut core, 1, batch(START, Class::P0, 0, 1)));
    assert!(closed(&answer(&mut core, &pending[0], Outcome::Stale), 1));
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&epoch, [1, 0, 0]));
    assert!(matches!(
        core.take_outputs().as_slice(),
        [Output::Load { .. }]
    ));
}

#[test]
fn a_damaged_batch_closes_the_session_and_nothing_is_committed() {
    let mut header = batch(START, Class::P0, 0, 1);
    header.first_seq = 9;
    let mut body = batch(START, Class::P0, 0, 1);
    let last = body.block.len() - 1;
    body.block[last] ^= 1;
    for (bad, first_seq) in [(header, 9), (body, 0)] {
        let mut core = reference();
        active(&mut core);
        let out = send(&mut core, 1, bad);
        assert_eq!(alerts(&out), [Alert::Damaged(DEVICE, Class::P0, first_seq)]);
        assert!(closed(&out, 1) && commits(&out).is_empty() && acks(&out, 1).is_empty());
    }
}

#[test]
fn a_damaged_resend_is_acknowledged_as_the_reference_server_does() {
    // The body of a resend is not looked at: the server holds the batch already.
    let mut core = reference();
    active(&mut core);
    let a = batch(START, Class::P0, 0, 1);
    let pending = commits(&send(&mut core, 1, a.clone()));
    answer(&mut core, &pending[0], committed(2));
    let mut again = a;
    let last = again.block.len() - 1;
    again.block[last] ^= 1;
    let out = send(&mut core, 1, again);
    assert_eq!(acks(&out, 1), [(0, 1, 0)]);
    assert!(alerts(&out).is_empty());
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
    let mut bad = batch(START, Class::P0, 0, 1);
    let last = bad.block.len() - 1;
    bad.block[last] ^= 1;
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
fn a_batch_taken_starts_its_damage_count_again() {
    let mut core = with_config(Config::production(
        HOST,
        GRANT,
        test_identity::identity(HOST),
    ));
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let good = batch(START, Class::P0, 0, 1);
    let mut body = good.clone();
    let last = body.block.len() - 1;
    body.block[last] ^= 1;
    let mut header = good.clone();
    header.count = 5;
    let mut seen = Vec::new();
    let mut sid = 1;
    for bad in [body.clone(), body] {
        seen.extend(send(&mut core, sid, bad));
        sid += 1;
        connect(&mut core, sid, &rec, &epoch, [1, 0, 0], sid);
    }
    let pending = commits(&send(&mut core, sid, good));
    answer(&mut core, &pending[0], committed(9));
    for bad in [header.clone(), header] {
        seen.extend(send(&mut core, sid, bad));
        sid += 1;
        connect(&mut core, sid, &rec, &epoch, [1, 0, 0], sid);
    }
    assert!(!alerts(&seen).contains(&Alert::RepeatedDamage(DEVICE, Class::P0, 0)));
}

#[test]
fn a_block_that_cannot_be_read_is_committed_quarantined_with_its_alert() {
    let mut format = batch(START, Class::P1, 1, 1);
    format.format_version = 2;
    for (b, alert) in [
        (
            junk(START, Class::P1, 0, 40),
            Alert::Quarantined(DEVICE, Class::P1, 0),
        ),
        (resealed(format), Alert::UnknownFormat(DEVICE, Class::P1, 1)),
    ] {
        let mut core = reference();
        active(&mut core);
        let mut b = b;
        b.cursor_seq = Some(0);
        let out = send(&mut core, 1, resealed(b));
        assert_eq!(alerts(&out), [alert]);
        let requests = commits(&out);
        let CommitKind::Batch { row, .. } = &requests[0].kind else {
            panic!("{requests:?}")
        };
        assert_eq!(row.status, BatchStatus::Quarantined);
        assert!(row.block.is_some());
    }
}

#[test]
fn past_the_quota_only_the_alert_and_the_mark_are_kept_and_a_failure_gives_bytes_back() {
    let mut config = Config::reference(HOST, GRANT);
    config.limits.quarantine_quota = 100;
    let mut core = with_config(config);
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let first = junk(START, Class::P2, 0, 60);
    let second = junk(chain_of(&first), Class::P2, 1, 60);
    let kept = |out: &[Output]| match &commits(out)[0].kind {
        CommitKind::Batch { row, .. } => row.block.is_some(),
        other => panic!("{other:?}"),
    };
    let out = send(&mut core, 1, first.clone());
    assert!(kept(&out));
    let mut pending = commits(&out);
    let out = send(&mut core, 1, second);
    assert!(!kept(&out), "60 + 60 is over 100");
    pending.extend(commits(&out));
    for request in &pending {
        answer(&mut core, request, Outcome::Failed);
    }
    connect(&mut core, 2, &rec, &epoch, [2, 0, 0], 2);
    assert!(
        kept(&send(&mut core, 2, first)),
        "the failed batch's bytes were given back"
    );
}

#[test]
fn a_conflict_retires_the_epoch_and_the_next_one_says_why() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = active(&mut core);
    let pending = commits(&send(&mut core, 1, batch(START, Class::P0, 0, 1)));
    answer(&mut core, &pending[0], committed(2));
    let out = send(&mut core, 1, batch(START, Class::P0, 0, 99));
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
fn a_batch_of_no_records_closes_the_session() {
    let mut core = reference();
    active(&mut core);
    let mut empty = batch(START, Class::P0, 0, 1);
    empty.count = 0;
    let out = send(&mut core, 1, resealed(empty));
    assert!(closed(&out, 1) && alerts(&out).is_empty() && commits(&out).is_empty());
}

#[test]
fn archiving_raises_the_backup_mark_commit_by_commit() {
    let mut core = reference();
    let epoch = active(&mut core);
    let a = batch(START, Class::P0, 0, 1);
    let b = batch(chain_of(&a), Class::P0, 1, 2);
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
        last: Some((4, [1; 16])),
        chain: Some([2; 16]),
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
    let pending = commits(&send(&mut core, 1, batch(START, Class::P0, 0, 1)));
    answer(&mut core, &pending[0], committed(2));
    let out = send(&mut core, 1, batch(START, Class::P0, 0, 99));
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
    let pending = commits(&send(&mut core, 1, batch(START, Class::P0, 0, 1)));
    answer(&mut core, &pending[0], committed(2));
    let requests = commits(&send(&mut core, 1, batch(START, Class::P0, 0, 99)));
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
    let pending = commits(&send(&mut core, 1, batch(START, Class::P0, 0, 1)));
    answer(&mut core, &pending[0], committed(2));
    let requests = commits(&send(&mut core, 1, batch(START, Class::P0, 0, 99)));
    answer(&mut core, &requests[0], committed(3));
    core.on_archived(Lsn(3));
    assert!(core.take_outputs().is_empty());
}

#[test]
fn a_stale_answer_closes_a_session_waiting_on_it_and_the_device_loads_again() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = active(&mut core);
    let pending = commits(&send(&mut core, 1, batch(START, Class::P0, 0, 1)));
    let out = handshake(&mut core, 2, &rec, &epoch, [1, 0, 0]);
    assert!(
        evicted(&out, 1) && welcome_in(&out, 2).is_none(),
        "waiting on the batch"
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
    let a = batch(START, Class::P0, 0, 1);
    let b = batch(chain_of(&a), Class::P0, 1, 2);
    let ra = commits(&send(&mut core, 1, a));
    let rb = commits(&send(&mut core, 1, b.clone()));
    answer(&mut core, &rb[0], committed(2));
    answer(&mut core, &ra[0], committed(2));
    let welcome = connect(&mut core, 2, &rec, &epoch, [2, 0, 0], 3);
    assert_eq!(welcome.marks[0].committed_next, 2);
    assert_eq!(
        welcome.marks[0].chain, b.chain,
        "the chain of the last batch, not the earlier"
    );
}
