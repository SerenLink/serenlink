//! Each invariant fires on a hand-built bad snapshot, and stays quiet on a good one.
use sl_core::session::Phase;
use sl_hunt::device::SealRec;
use sl_hunt::oracle::{DeviceView, Event, Invariant, Oracle, Snapshot};
use sl_server_core::types::Alert;

const DEV: [u8; 16] = [1; 16];

fn rec(class: usize, first_seq: u64, count: u32, tag: u8) -> SealRec {
    SealRec {
        class,
        first_seq,
        count,
        hash: [tag; 32],
    }
}

/// One device whose ledger is `ledger`, holding `held` in class 0, with the server storing
/// blocks tagged `stored` in class 0: each where the ledger has it, else at sequence 0.
fn snap(ledger: &[SealRec], held: &[SealRec], stored: &[u8]) -> Snapshot {
    let mut s = Snapshot::default();
    s.stored.insert(
        DEV,
        [
            stored
                .iter()
                .map(|t| {
                    let made = ledger.iter().find(|r| r.hash == [*t; 32]);
                    made.map_or((0, [*t; 32]), |r| r.key())
                })
                .collect(),
            Vec::new(),
            Vec::new(),
        ],
    );
    s.declared.insert(DEV, Default::default());
    s.committed.insert(DEV, [0; 3]);
    s.devices.push(DeviceView {
        device_id: DEV,
        ledger: ledger.to_vec(),
        held: Some([held.to_vec(), Vec::new(), Vec::new()]),
        phase: Phase::Disconnected,
        impostor: false,
        impostor_anchors: 0,
        applied: Vec::new(),
        trust: sl_server_core::test_identity::trust(),
    });
    s
}

fn observe(o: &mut Oracle, s: &Snapshot) -> Option<Invariant> {
    o.observe(0, "Test", s, &[]).err().map(|f| f.invariant)
}

#[test]
fn a_consistent_snapshot_passes() {
    let a = rec(0, 0, 2, 1);
    let b = rec(0, 2, 3, 2);
    let mut o = Oracle::new();
    assert_eq!(observe(&mut o, &snap(&[a, b], &[a, b], &[1, 2])), None);
    assert!(o.finish(1, &snap(&[a, b], &[], &[1, 2]), true).is_ok());
}

#[test]
fn phantom_duplicate_and_out_of_order_fire() {
    let a = rec(0, 0, 2, 1);
    let b = rec(0, 2, 3, 2);
    assert_eq!(
        observe(&mut Oracle::new(), &snap(&[a], &[a], &[9])),
        Some(Invariant::Phantom)
    );
    assert_eq!(
        observe(&mut Oracle::new(), &snap(&[a], &[a], &[1, 1])),
        Some(Invariant::Duplicate)
    );
    assert_eq!(
        observe(&mut Oracle::new(), &snap(&[a, b], &[a, b], &[2, 1])),
        Some(Invariant::OutOfOrder)
    );
}

#[test]
fn out_of_order_is_not_judged_for_clones() {
    let a = rec(0, 0, 2, 1);
    let b = rec(0, 2, 3, 2);
    let mut s = snap(&[a, b], &[a, b], &[2, 1]);
    let twin = s.devices[0].clone();
    s.devices.push(twin);
    assert_eq!(observe(&mut Oracle::new(), &s), None);
}

#[test]
fn the_store_may_shrink_only_through_a_restore() {
    let a = rec(0, 0, 2, 1);
    let mut o = Oracle::new();
    assert_eq!(observe(&mut o, &snap(&[a], &[a], &[1])), None);
    assert_eq!(
        observe(&mut o, &snap(&[a], &[a], &[])),
        Some(Invariant::StoreShrank)
    );

    let mut o = Oracle::new();
    assert_eq!(observe(&mut o, &snap(&[a], &[a], &[1])), None);
    assert!(
        o.observe(1, "Restore", &snap(&[a], &[a], &[]), &[Event::Restore])
            .is_ok()
    );
}

#[test]
fn marks_may_fall_only_with_a_new_epoch_or_a_restore() {
    let mut high = snap(&[], &[], &[]);
    high.committed.insert(DEV, [5, 0, 0]);
    let low = snap(&[], &[], &[]);

    let mut o = Oracle::new();
    assert_eq!(observe(&mut o, &high), None);
    assert_eq!(observe(&mut o, &low), Some(Invariant::MarkRegressed));

    let welcome = |epoch: u8| Event::Welcome {
        device_id: DEV,
        epoch: vec![epoch; 16],
    };
    let mut o = Oracle::new();
    assert!(o.observe(0, "Test", &high, &[welcome(1)]).is_ok());
    assert!(
        o.observe(1, "Test", &low, &[welcome(1)]).is_err(),
        "same epoch"
    );
    let mut o = Oracle::new();
    assert!(o.observe(0, "Test", &high, &[welcome(1)]).is_ok());
    assert!(
        o.observe(1, "Test", &low, &[welcome(2)]).is_ok(),
        "new epoch"
    );
    let mut o = Oracle::new();
    assert!(o.observe(0, "Test", &high, &[]).is_ok());
    assert!(
        o.observe(1, "Restore", &low, &[Event::Restore]).is_ok(),
        "restore"
    );
}

#[test]
fn a_mark_may_fall_when_the_servers_epoch_changes_unannounced() {
    let at = |mark: u64, epoch: Option<u8>| {
        let mut s = snap(&[], &[], &[]);
        s.committed.insert(DEV, [mark, 0, 0]);
        s.epochs.insert(DEV, epoch.map(|e| [e; 16]));
        s
    };
    let mut o = Oracle::new();
    assert_eq!(observe(&mut o, &at(5, Some(1))), None);
    assert_eq!(
        observe(&mut o, &at(0, Some(1))),
        Some(Invariant::MarkRegressed),
        "same epoch"
    );
    let mut o = Oracle::new();
    assert_eq!(observe(&mut o, &at(5, Some(1))), None);
    assert_eq!(
        observe(&mut o, &at(0, Some(2))),
        None,
        "an epoch no Welcome named"
    );
    assert_eq!(observe(&mut o, &at(3, Some(2))), None);
    assert_eq!(
        observe(&mut o, &at(1, Some(2))),
        Some(Invariant::MarkRegressed)
    );
}

#[test]
fn a_block_that_leaves_the_log_unbacked_and_undeclared_is_a_premature_trim() {
    let a = rec(0, 0, 2, 1);
    let mut o = Oracle::new();
    assert_eq!(observe(&mut o, &snap(&[a], &[a], &[])), None);
    assert_eq!(
        observe(&mut o, &snap(&[a], &[], &[])),
        None,
        "judged only after the heal"
    );
    let f = o.finish(2, &snap(&[a], &[], &[]), true).unwrap_err();
    assert_eq!(f.invariant, Invariant::PrematureTrim);
    assert_eq!(f.op_index, 0, "names the op where the block vanished");
    assert_eq!(f.signature(), "PrematureTrim:Test");
}

#[test]
fn a_block_trimmed_after_a_backup_held_it_is_fine() {
    let a = rec(0, 0, 2, 1);
    let mut o = Oracle::new();
    assert!(
        o.observe(0, "Backup", &snap(&[a], &[a], &[1]), &[Event::Backup])
            .is_ok()
    );
    assert_eq!(observe(&mut o, &snap(&[a], &[], &[1])), None);
    assert!(o.finish(2, &snap(&[a], &[], &[1]), true).is_ok());
}

#[test]
fn a_declared_loss_is_not_a_failure_and_an_undeclared_one_is() {
    let a = rec(0, 10, 2, 1);
    let mut gone = snap(&[a], &[], &[]);
    assert_eq!(
        Oracle::new().finish(1, &gone, true).unwrap_err().invariant,
        Invariant::SilentLoss
    );
    gone.declared
        .insert(DEV, [vec![(8, 11), (11, 20)], Vec::new(), Vec::new()]);
    assert!(
        Oracle::new().finish(1, &gone, true).is_ok(),
        "adjacent ranges merge to cover it"
    );
}

#[test]
fn a_block_still_held_after_the_heal_is_undelivered() {
    let a = rec(0, 0, 2, 1);
    let f = Oracle::new()
        .finish(1, &snap(&[a], &[a], &[]), true)
        .unwrap_err();
    assert_eq!(f.invariant, Invariant::Undelivered);
    assert_eq!(f.signature(), "Undelivered:Heal");
}

#[test]
fn alerts_fail_only_a_quiet_scenario() {
    let mut s = snap(&[], &[], &[]);
    s.alerts = 1;
    assert_eq!(
        Oracle::new().finish(0, &s, true).unwrap_err().invariant,
        Invariant::UnexpectedAlert
    );
    assert!(Oracle::new().finish(0, &s, false).is_ok());
}

fn state(revoked: bool) -> Event {
    Event::State {
        device_id: DEV,
        revoked,
    }
}

#[test]
fn a_device_refused_as_revoked_is_one_the_scenario_revoked() {
    let mut s = snap(&[], &[], &[]);
    s.alert_log = vec![Alert::RevokedDevice(DEV)];
    s.alerts = 1;
    for quiet in [true, false] {
        assert_eq!(
            Oracle::new().finish(0, &s, quiet).unwrap_err().invariant,
            Invariant::UnexpectedAlert
        );
        let mut oracle = Oracle::new();
        let revoked = [state(true)];
        oracle.observe(0, "SetState", &s, &revoked).unwrap();
        assert!(oracle.finish(1, &s, quiet).is_ok());
    }
    // Once it is reinstated, no more: the step that reinstates it is the last to explain one.
    let mut oracle = Oracle::new();
    oracle.observe(0, "SetState", &s, &[state(true)]).unwrap();
    s.alert_log.push(Alert::RevokedDevice(DEV));
    s.alerts = 2;
    oracle.observe(1, "SetState", &s, &[state(false)]).unwrap();
    s.alert_log.push(Alert::RevokedDevice(DEV));
    s.alerts = 3;
    let failure = oracle.observe(2, "Connect", &s, &[]).unwrap_err();
    assert_eq!(failure.invariant, Invariant::UnexpectedAlert);
    s.alert_log.truncate(1);
    // It explains no other alert.
    s.alert_log.push(Alert::WrongHardware(DEV));
    s.alerts = 2;
    let mut oracle = Oracle::new();
    let revoked = [state(true)];
    oracle.observe(0, "SetState", &s, &revoked).unwrap();
    assert!(oracle.finish(1, &s, true).is_err());
}

#[test]
fn a_session_closed_on_a_frame_is_a_credit_close_only_where_every_frame_must_be_taken() {
    let a = rec(0, 0, 2, 1);
    let s = snap(&[a], &[a], &[1]);
    let closed = [Event::ClosedOnFrame { device: 0 }];
    let mut o = Oracle::new();
    assert!(
        o.observe(0, "Test", &s, &closed).is_ok(),
        "a refusal may have its reasons"
    );
    let mut o = Oracle::new();
    o.frames_taken = true;
    let f = o.observe(0, "Test", &s, &closed).unwrap_err();
    assert_eq!(f.invariant, Invariant::CreditClose);
}

/// A declaration made again holds the bytes of the first, so its hash is the first's. It is
/// another block all the same: one of them on the server does not stand for both.
#[test]
fn two_blocks_of_the_same_bytes_are_told_apart_by_their_sequences() {
    let a = rec(0, 0, 2, 1);
    let b = rec(0, 2, 3, 2);
    let again = rec(0, 5, 2, 1);
    let made = [a, b, again];
    let mut s = snap(&made, &made, &[]);
    let class = |blocks: &[SealRec]| {
        let blocks = blocks.iter().map(SealRec::key).collect();
        [blocks, Vec::new(), Vec::new()]
    };
    s.stored.insert(DEV, class(&made));
    assert_eq!(observe(&mut Oracle::new(), &s), None);
    assert!(Oracle::new().finish(1, &s, true).is_ok());

    s.stored.insert(DEV, class(&[again, b]));
    assert_eq!(
        observe(&mut Oracle::new(), &s),
        Some(Invariant::OutOfOrder),
        "the later copy came before a block made ahead of it"
    );
    s.stored.insert(DEV, class(&[a, b]));
    let f = Oracle::new().finish(1, &s, true).unwrap_err();
    assert_eq!(f.invariant, Invariant::Undelivered);
    assert!(f.detail.contains("seq 5..7"), "{f}");
}

#[test]
fn a_block_in_a_quarantined_frame_is_kept_though_it_is_not_stored() {
    let a = rec(0, 0, 2, 1);
    let b = rec(0, 2, 3, 2);
    let mut o = Oracle::new();
    assert_eq!(observe(&mut o, &snap(&[a, b], &[a, b], &[])), None);
    let mut gone = snap(&[a, b], &[], &[]);
    gone.quarantined
        .insert(DEV, [vec![a.key(), b.key()], Vec::new(), Vec::new()]);
    assert_eq!(observe(&mut o, &gone), None);
    assert!(o.finish(2, &gone, false).is_ok());

    // It stands for the blocks it holds, in its own class, and for nothing else.
    for kept in [
        [vec![a.key()], Vec::new(), Vec::new()],
        [vec![a.key(), (9, b.hash)], Vec::new(), Vec::new()],
        [vec![a.key()], vec![b.key()], Vec::new()],
    ] {
        gone.quarantined.insert(DEV, kept);
        let f = o.finish(2, &gone, false).unwrap_err();
        assert_eq!(f.invariant, Invariant::PrematureTrim);
        assert!(f.detail.contains("seq 2..5"), "{f}");
    }
}
