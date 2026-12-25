//! Each invariant fires on a hand-built bad snapshot, and stays quiet on a good one.
use sl_core::session::Phase;
use sl_hunt::device::SealRec;
use sl_hunt::oracle::{
    Account, Allowance, Answer, DeviceView, Event, Heard, Invariant, Oracle, Said, Snapshot,
    Unsealed, check_accounts,
};
use sl_proto::frame::MAX_FRAME_BYTES;
use sl_proto::ids::Class;
use sl_proto::wire::DeviceState;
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
        installs: Vec::new(),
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
        state: if revoked {
            DeviceState::Revoked
        } else {
            DeviceState::Active
        },
    }
}

/// The server's answer on session 1.
fn answer(heard: Heard, said: &[Said], closed: bool) -> Event {
    Event::Answer(Answer {
        device_id: DEV,
        sid: 1,
        heard,
        said: said.to_vec(),
        closed,
        alerted: false,
        kept: [0; 3],
        cost: None,
        settled: true,
    })
}

/// What the servers here grant each class.
const GRANT: u64 = 100;

const CREDITS: [Said; 3] = [
    Said::Credit(0, GRANT),
    Said::Credit(1, GRANT),
    Said::Credit(2, GRANT),
];

fn welcome(state: DeviceState, credits: &[Said]) -> Event {
    let mut said = vec![Said::Welcome(state as i32)];
    said.extend_from_slice(credits);
    answer(Heard::Auth, &said, false)
}

/// What `events` fail on a device the registry holds as `state`, if anything.
fn in_state(state: DeviceState, events: &[Event]) -> Option<Invariant> {
    let mut all = vec![Event::State {
        device_id: DEV,
        state,
    }];
    all.extend_from_slice(events);
    let seen = Oracle::new().observe(0, "Test", &snap(&[], &[], &[]), &all);
    seen.err().map(|f| f.invariant)
}

const WRONG: Option<Invariant> = Some(Invariant::WrongState);

/// Spec 5.4: a revoked device is refused at its Auth, and told nothing.
#[test]
fn a_revoked_device_is_told_nothing_after_its_challenge() {
    use DeviceState::Revoked;
    let refused = answer(Heard::Auth, &[], true);
    assert_eq!(in_state(Revoked, &[refused]), None);
    let challenged = answer(Heard::Other, &[Said::Challenge], false);
    assert_eq!(in_state(Revoked, &[challenged]), None);
    for said in [
        Said::Welcome(Revoked as i32),
        Said::UpdateRequired,
        Said::Credit(0, GRANT),
        Said::Other,
    ] {
        let told = answer(Heard::Auth, &[said], false);
        assert_eq!(in_state(Revoked, &[told]), WRONG, "{said:?}");
        let later = answer(Heard::Nothing, &[said], false);
        assert_eq!(in_state(Revoked, &[later]), WRONG, "{said:?}");
    }
}

/// Spec 5.4: `Unclaimed` and `Hold` have a session with the control lane only.
#[test]
fn a_state_that_takes_no_data_is_welcomed_without_credit_and_its_frames_close_the_session() {
    for state in [DeviceState::Unclaimed, DeviceState::Hold] {
        assert_eq!(in_state(state, &[welcome(state, &[])]), None);
        assert_eq!(in_state(state, &[welcome(state, &CREDITS[..1])]), WRONG);
        let later = answer(Heard::Nothing, &CREDITS[2..], false);
        assert_eq!(in_state(state, &[welcome(state, &[]), later]), WRONG);
        for (closed, verdict) in [(true, None), (false, WRONG)] {
            let frame = answer(Heard::Frame, &[], closed);
            assert_eq!(in_state(state, &[welcome(state, &[]), frame]), verdict);
        }
        // Refused, though the spec gives it a session.
        assert_eq!(in_state(state, &[answer(Heard::Auth, &[], true)]), WRONG);
    }
}

/// Spec 5.4: `Active` and `Stolen` have credit in every class.
#[test]
fn a_state_that_takes_data_is_welcomed_with_every_class_of_credit() {
    for state in [DeviceState::Active, DeviceState::Stolen] {
        assert_eq!(in_state(state, &[welcome(state, &CREDITS)]), None);
        assert_eq!(in_state(state, &[welcome(state, &CREDITS[1..])]), WRONG);
        assert_eq!(in_state(state, &[answer(Heard::Auth, &[], true)]), WRONG);
        let frame = answer(Heard::Frame, &[], false);
        assert_eq!(in_state(state, &[welcome(state, &CREDITS), frame]), None);
    }
    // One that speaks no version still served may only update.
    let old = answer(Heard::Auth, &[Said::UpdateRequired, Said::Other], false);
    let frame = answer(Heard::Frame, &[], false);
    let active = DeviceState::Active;
    assert_eq!(in_state(active, std::slice::from_ref(&old)), None);
    assert_eq!(in_state(active, &[old, frame]), WRONG);
}

#[test]
fn a_welcome_names_the_state_the_registry_holds() {
    use DeviceState::{Active, Hold, Stolen};
    assert_eq!(in_state(Stolen, &[welcome(Active, &CREDITS)]), WRONG);
    assert_eq!(in_state(Hold, &[welcome(Active, &CREDITS)]), WRONG);
    assert_eq!(in_state(Active, &[welcome(Hold, &[])]), WRONG);
    // The server itself moves a device that fights over its epoch to `Hold`.
    let fight = Event::Fight { device_id: DEV };
    let held = [fight.clone(), welcome(Hold, &[])];
    assert_eq!(in_state(Active, &held), None);
    assert_eq!(in_state(Active, &[fight, welcome(Hold, &CREDITS)]), WRONG);
}

/// What excuses a refused Auth, or a class with no credit.
#[test]
fn a_refusal_or_a_missing_credit_may_have_its_reason() {
    let with = |change: fn(&mut Answer), event: Event| {
        let Event::Answer(mut a) = event else {
            unreachable!()
        };
        change(&mut a);
        Event::Answer(a)
    };
    let active = DeviceState::Active;
    let refused = || answer(Heard::Auth, &[], true);
    let alerted = with(|a| a.alerted = true, refused());
    assert_eq!(in_state(active, &[alerted]), None);
    assert_eq!(in_state(active, &[Event::CommitFault, refused()]), None);
    // A second Auth in a session is out of its turn.
    let again = [welcome(active, &CREDITS), refused()];
    assert_eq!(in_state(active, &again), None);
    // Its quarantine may be full.
    let full = with(|a| a.kept = [1, 0, 0], welcome(active, &CREDITS[1..]));
    assert_eq!(in_state(active, &[full]), None);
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

/// The bytes the servers here keep in quarantine before a class gets no more credit: one is too
/// many.
const FULL: u64 = 1;

/// What `events` fail on an active device of a server whose configuration the oracle knows.
fn credit_verdict(events: &[Event]) -> Option<Invariant> {
    let mut o = Oracle::new();
    o.allowance = Some(Allowance {
        grant: [GRANT; 3],
        quota: MAX_FRAME_BYTES as u64,
    });
    let seen = o.observe(0, "Test", &snap(&[], &[], &[]), events);
    seen.err().map(|f| f.invariant)
}

/// An answer to a P0 frame that cost `cost`, or to nothing, with `kept` bytes of P0 quarantined.
fn p0(cost: Option<u64>, credit: Option<u64>, kept: u64, settled: bool) -> Event {
    let said: Vec<Said> = credit
        .map(|bytes| Said::Credit(0, bytes))
        .into_iter()
        .collect();
    let heard = cost.map_or(Heard::Nothing, |_| Heard::Frame);
    let Event::Answer(mut a) = answer(heard, &said, false) else {
        unreachable!()
    };
    (a.kept[0], a.settled) = (kept, settled);
    a.cost = cost.map(|bytes| (Class::P0, bytes));
    Event::Answer(a)
}

fn released(open: &[u64], kept: u64, settled: bool) -> Event {
    Event::Released {
        device_id: DEV,
        class: Class::P0,
        open: open.to_vec(),
        kept,
        settled,
    }
}

const CREDIT: Option<Invariant> = Some(Invariant::WrongCredit);

/// Spec 5.3: a frame's whole cost comes back once it is dealt with, and no more.
#[test]
fn what_a_frame_cost_comes_back_once() {
    let start = || welcome(DeviceState::Active, &CREDITS);
    for (credit, verdict) in [
        (Some(7), None),
        (Some(6), CREDIT),
        (Some(8), CREDIT),
        (None, CREDIT),
    ] {
        let got = credit_verdict(&[start(), p0(Some(7), credit, 0, true)]);
        assert_eq!(got, verdict, "{credit:?}");
    }
    // Its commit may be held back, and then it is owed until that lands.
    let held = p0(Some(7), None, 0, false);
    assert_eq!(credit_verdict(&[start(), held.clone()]), None);
    let landed = |bytes| p0(None, Some(bytes), 0, true);
    assert_eq!(credit_verdict(&[start(), held.clone(), landed(7)]), None);
    assert_eq!(credit_verdict(&[start(), held, landed(6)]), CREDIT);
    // The grant is as configured.
    let short = welcome(
        DeviceState::Active,
        &[Said::Credit(0, 99), CREDITS[1], CREDITS[2]],
    );
    assert_eq!(credit_verdict(&[short]), CREDIT);
}

/// Spec 5.3: a full quarantine withholds credit, and a release gives it back.
#[test]
fn a_full_quarantine_withholds_credit_until_it_is_released() {
    let start = || welcome(DeviceState::Active, &CREDITS);
    let withheld = || p0(Some(7), None, FULL, true);
    assert_eq!(credit_verdict(&[start(), withheld()]), None);
    let ignored = p0(Some(7), Some(7), FULL, true);
    assert_eq!(credit_verdict(&[start(), ignored]), CREDIT);

    let given = p0(None, Some(7), 0, true);
    let events = [start(), withheld(), given, released(&[1], 0, true)];
    assert_eq!(credit_verdict(&events), None);
    for (release, verdict) in [
        (released(&[1], 0, true), CREDIT),
        // The device's link is down, the quarantine is still full, or commits are held.
        (released(&[], 0, true), None),
        (released(&[1], FULL, true), None),
        (released(&[1], 0, false), None),
    ] {
        let got = credit_verdict(&[start(), withheld(), release.clone()]);
        assert_eq!(got, verdict, "{release:?}");
    }
    // A change of state ends the session, and what it was owed.
    let events = [start(), withheld(), state(false), released(&[1], 0, true)];
    assert_eq!(credit_verdict(&events), None);
}

/// Spec 4.2: a block that is dropped uses up its sequence numbers, and a gap declares them.
#[test]
fn what_never_reached_the_log_is_dropped_with_numbers_that_a_gap_declares() {
    let verdict = |numbers, declared: &[(u64, u64)]| {
        let mut s = snap(&[rec(0, 0, 5, 1)], &[], &[1]);
        s.declared.get_mut(&DEV).unwrap()[0].extend(declared);
        let account = Account {
            unsealed: vec![Unsealed {
                class: 0,
                boot: 1,
                from_ms: 5_000,
                to_ms: 7_000,
                samples: 3,
                numbers,
            }],
            used: [(0, 5 + numbers), (0, 0), (0, 0)],
        };
        check_accounts(1, &s, &[account]).err().map(|f| f.invariant)
    };
    let silent = Some(Invariant::SilentDrop);
    assert_eq!(verdict(3, &[(5, 8)]), None);
    // A definition that went with them has a number too.
    assert_eq!(verdict(4, &[(5, 9)]), None);
    assert_eq!(verdict(0, &[]), silent, "no trace of it");
    assert_eq!(verdict(2, &[(5, 7)]), silent, "fewer numbers than values");
    assert_eq!(verdict(3, &[]), silent, "numbers that nothing declares");
    assert_eq!(verdict(3, &[(5, 7)]), silent);
}
