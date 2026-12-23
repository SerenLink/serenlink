mod common;

use common::*;
use sha2::{Digest, Sha256};
use sl_proto::auth::{Signer, auth_message};
use sl_proto::ids::Class;
use sl_proto::v2::identity::{Challenged, verify_identity};
use sl_proto::v2::trust::TrustStore;
use sl_proto::wire::{Auth, Body, Challenge, DeviceState, Envelope, PROTOCOL_VERSION, Resync};
use sl_server_core::machine::{Config, Output};
use sl_server_core::store::{CommitKind, EpochReason, Outcome, StoreError};
use sl_server_core::test_identity;
use sl_server_core::types::{Alert, Lsn};

#[test]
fn a_device_is_loaded_once_and_its_sessions_wait_for_it() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_connect(2, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.on_message(2, hello(&[], [0; 3]));
    assert_eq!(
        core.take_outputs(),
        [Output::Load {
            device: DEVICE,
            epochs_since_ms: 0
        }]
    );
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let out = core.take_outputs();
    assert!(challenge_in(&out, 1).is_some() && challenge_in(&out, 2).is_some());
}

#[test]
fn a_device_the_store_does_not_know_is_challenged_and_closed_on_its_auth() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_loaded(DEVICE, Ok(None));
    let out = core.take_outputs();
    assert!(challenge_in(&out, 1).is_some() && !closed(&out, 1));
    core.on_message(
        1,
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        })),
    );
    let out = core.take_outputs();
    assert!(closed(&out, 1) && alerts(&out).is_empty());
    core.assert_load_invariants();
}

#[test]
fn a_load_answer_nobody_asked_for_is_ignored() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.restart();
    core.on_connect(2, [0xB1; 32]);
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    assert!(core.take_outputs().is_empty());
    assert_eq!(core.cached_state(&DEVICE), None, "nothing was cached");
    core.on_message(2, hello(&[], [0; 3]));
    assert!(matches!(
        core.take_outputs().as_slice(),
        [Output::Load { .. }]
    ));
}

#[test]
fn a_load_that_fails_closes_the_sessions_waiting_on_it() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_loaded(DEVICE, Err(StoreError("down".into())));
    assert_eq!(core.take_outputs(), [Output::Close(1)]);
}

#[test]
fn what_arrives_during_a_load_is_handled_after_it_in_order() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.on_message(
        1,
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        })),
    );
    assert_eq!(core.take_outputs().len(), 1, "only the Load");
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let out = core.take_outputs();
    assert!(challenge_in(&out, 1).is_some());
    assert_eq!(alerts(&out), [Alert::BadSignature(DEVICE)]);
    assert!(closed(&out, 1));
}

#[test]
fn a_first_epoch_is_durable_before_it_is_announced() {
    let mut core = reference();
    let out = handshake(&mut core, 1, &record(DeviceState::Active), &[], [0; 3]);
    assert!(
        welcome_in(&out, 1).is_none(),
        "no Welcome before the commit"
    );
    let requests = commits(&out);
    let [request] = requests.as_slice() else {
        panic!("{requests:?}")
    };
    let CommitKind::NewEpoch {
        replaces: None,
        epoch,
        reason: EpochReason::First,
        ..
    } = &request.kind
    else {
        panic!("{request:?}")
    };
    let out = answer(&mut core, request, committed(1));
    let welcome = welcome_in(&out, 1).expect("a Welcome after the commit");
    assert_eq!(welcome.epoch, epoch.to_vec());
    assert!(welcome.is_intact());
    assert_eq!(
        credits(&out, 1),
        [(0, GRANT[0]), (1, GRANT[1]), (2, GRANT[2])]
    );
}

#[test]
fn a_welcome_is_never_sent_for_an_epoch_that_did_not_commit() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let out = handshake(&mut core, 1, &rec, &[], [0; 3]);
    let requests = commits(&out);
    assert_eq!(
        answer(&mut core, &requests[0], Outcome::Failed),
        [Output::Close(1)]
    );
    // The device still has no epoch, so the next session asks for the first one again.
    let out = handshake(&mut core, 2, &rec, &[], [0; 3]);
    assert!(matches!(
        commits(&out)[0].kind,
        CommitKind::NewEpoch {
            replaces: None,
            reason: EpochReason::First,
            ..
        }
    ));
}

#[test]
fn a_held_epoch_needs_no_commit() {
    let mut core = reference();
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some([4; 16]);
    let out = handshake(&mut core, 1, &rec, &[4; 16], [0; 3]);
    assert!(commits(&out).is_empty());
    assert_eq!(
        welcome_in(&out, 1).expect("Welcome").epoch,
        [4; 16].to_vec()
    );
}

#[test]
fn an_epoch_the_server_does_not_hold_is_replaced_with_an_alert() {
    let mut core = reference();
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some([4; 16]);
    let out = handshake(&mut core, 1, &rec, &[9; 16], [0; 3]);
    assert_eq!(alerts(&out), [Alert::StaleEpoch(DEVICE)]);
    assert!(matches!(
        commits(&out)[0].kind,
        CommitKind::NewEpoch {
            replaces: Some([4, ..]),
            reason: EpochReason::Stale,
            ..
        }
    ));
}

#[test]
fn a_cursor_below_the_mark_gets_a_fresh_epoch() {
    let mut core = reference();
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some([4; 16]);
    rec.classes[0].committed_next = 5;
    let out = handshake(&mut core, 1, &rec, &[4; 16], [3, 0, 0]);
    assert_eq!(alerts(&out), [Alert::CursorBelowMark(DEVICE)]);
    assert!(matches!(
        commits(&out)[0].kind,
        CommitKind::NewEpoch {
            reason: EpochReason::BelowMark,
            ..
        }
    ));
}

#[test]
fn every_verified_signature_draws_an_epoch_as_the_reference_server_does() {
    let mut core = reference();
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some([4; 16]);
    // Draws 1 (nonce) and 2 (an epoch not needed).
    assert!(commits(&handshake(&mut core, 1, &rec, &[4; 16], [0; 3])).is_empty());
    // Draws 3 (nonce) and 4 (an epoch, used).
    let out = handshake(&mut core, 2, &rec, &[9; 16], [0; 3]);
    let requests = commits(&out);
    let CommitKind::NewEpoch { epoch, .. } = &requests[0].kind else {
        panic!("{requests:?}")
    };
    assert_eq!(epoch.as_slice(), &Sha256::digest(4u64.to_le_bytes())[..16]);
}

#[test]
fn a_new_session_evicts_the_old_one() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    connect(&mut core, 1, &rec, &[], [0; 3], 1);
    let out = handshake(&mut core, 2, &rec, &[], [0; 3]);
    assert!(evicted(&out, 1));
    assert_eq!(
        send(&mut core, 1, frame(START, Class::P0, 0, 1)),
        [Output::Close(1)]
    );
}

#[test]
fn a_welcome_waits_for_the_devices_commits_in_flight() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    let out = handshake(&mut core, 2, &rec, &epoch, [1, 0, 0]);
    assert!(
        welcome_in(&out, 2).is_none(),
        "a commit of the device is in flight"
    );
    let out = answer(&mut core, &pending[0], committed(2));
    assert!(
        acks(&out, 1).is_empty(),
        "the evicted session hears nothing"
    );
    let welcome = welcome_in(&out, 2).expect("a Welcome once the commit is in");
    assert_eq!((welcome.epoch, welcome.marks[0].committed_next), (epoch, 1));
}

/// A core that speaks another protocol than the devices here.
fn from_later() -> sl_server_core::machine::Core {
    with_config(Config {
        protocol_versions: vec![PROTOCOL_VERSION, PROTOCOL_VERSION + 1],
        ..Config::reference(HOST, GRANT)
    })
}

/// Hello naming `versions` on `sid`, for a device already loaded, then its Auth.
fn open_with(core: &mut sl_server_core::machine::Core, sid: u64, versions: &[u32]) -> Vec<Output> {
    core.on_connect(sid, [0xB1; 32]);
    let mut msg = hello(&[], [0; 3]);
    let Some(Body::Hello(said)) = msg.body.as_mut() else {
        unreachable!()
    };
    said.protocol_versions = versions.to_vec();
    core.on_message(sid, msg);
    let nonce = challenge_in(&core.take_outputs(), sid).expect("a Challenge");
    auth(core, sid, &nonce);
    core.take_outputs()
}

#[test]
fn an_update_only_session_waits_for_no_commit_in_flight() {
    let mut core = from_later();
    let rec = record(DeviceState::Active);
    connect(&mut core, 1, &rec, &[], [0; 3], 1);
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    // The device came back with a build this server gives no full session.
    let out = open_with(&mut core, 2, &[PROTOCOL_VERSION - 1]);
    assert!(evicted(&out, 1), "it is the device's session now");
    assert!(commits(&out).is_empty(), "no epoch is settled");
    assert!(matches!(
        sent(&out, 2).as_slice(),
        [Body::UpdateRequired(_), Body::Offer(_)]
    ));
    // The commit lands: no Ack, no Credit, to either session.
    let out = answer(&mut core, &pending[0], committed(2));
    assert!(sent(&out, 1).is_empty() && sent(&out, 2).is_empty());
    core.on_archived(Lsn(2));
    assert!(sent(&core.take_outputs(), 2).is_empty());
    // And what was committed is there for the next full session.
    let out = open_with(&mut core, 3, &[PROTOCOL_VERSION]);
    assert!(evicted(&out, 2));
    let out = commit_all(&mut core, &out, 3);
    assert!(welcome_in(&out, 3).is_some());
}

#[test]
fn a_record_that_no_longer_holds_opens_no_update_only_session() {
    let mut core = from_later();
    let rec = record(DeviceState::Active);
    connect(&mut core, 1, &rec, &[], [0; 3], 1);
    // Two commits, so that the record is still held after the first is answered.
    let first = frame(START, Class::P0, 0, 1);
    let second = frame(chain_of(&first), Class::P0, 1, 1);
    let pending = commits(&send(&mut core, 1, first));
    assert_eq!(commits(&send(&mut core, 1, second)).len(), 1);
    core.on_connect(2, [0xB1; 32]);
    let mut msg = hello(&[], [0; 3]);
    if let Some(Body::Hello(said)) = msg.body.as_mut() {
        said.protocol_versions = vec![PROTOCOL_VERSION - 1];
    }
    core.on_message(2, msg);
    let nonce = challenge_in(&core.take_outputs(), 2).expect("a Challenge");
    // Between its Hello and its Auth the store turned the record down.
    answer(&mut core, &pending[0], Outcome::Stale);
    auth(&mut core, 2, &nonce);
    let out = core.take_outputs();
    assert!(closed(&out, 2) && sent(&out, 2).is_empty(), "{out:?}");
}

#[test]
fn a_resync_starts_a_fresh_epoch_once_and_only_as_the_answer_to_a_welcome() {
    let mut core = reference();
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some([4; 16]);
    connect(&mut core, 1, &rec, &[4; 16], [0; 3], 1);
    core.on_message(1, Envelope::of(Body::Resync(Resync {})));
    let out = core.take_outputs();
    assert_eq!(alerts(&out), [Alert::Diverged(DEVICE)]);
    let requests = commits(&out);
    assert!(matches!(
        requests[0].kind,
        CommitKind::NewEpoch {
            replaces: Some([4, ..]),
            reason: EpochReason::Resync,
            ..
        }
    ));
    let out = answer(&mut core, &requests[0], committed(2));
    assert!(welcome_in(&out, 1).is_some());
    core.on_message(1, Envelope::of(Body::Resync(Resync {})));
    assert!(closed(&core.take_outputs(), 1), "a second one");
}

#[test]
fn a_state_change_evicts_the_session_and_the_next_welcome_carries_it() {
    // With the record kept, the core's cached state carries the change (the record handed
    // to a load would be the old one); in reference the record goes with the session, and
    // the next Hello loads the store's, which the registry has already changed.
    for keep in [true, false] {
        let mut core = with_config(Config {
            idle_evict_ms: if keep { None } else { Some(0) },
            ..Config::reference(HOST, GRANT)
        });
        let rec = record(DeviceState::Active);
        let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
        core.on_state_changed(&DEVICE, DeviceState::Hold);
        assert!(evicted(&core.take_outputs(), 1));
        assert_eq!(core.is_cached(&DEVICE), keep);
        let mut stored = record(DeviceState::Hold);
        stored.epoch = Some(epoch.as_slice().try_into().unwrap());
        let out = handshake(
            &mut core,
            2,
            if keep { &rec } else { &stored },
            &epoch,
            [0; 3],
        );
        assert_eq!(
            welcome_in(&out, 2).expect("Welcome").state(),
            DeviceState::Hold
        );
        assert_eq!(credits(&out, 2), []);
    }
}

fn fighting(limit: u32, window_ms: u64) -> sl_server_core::machine::Core {
    let mut config = Config::production(HOST, GRANT, test_identity::identity(HOST));
    config.limits.epoch_fights = Some(limit);
    config.limits.epoch_window_ms = window_ms;
    with_config(config)
}

#[test]
fn epoch_fights_put_the_device_on_hold() {
    let mut core = fighting(2, 3_600_000);
    let rec = record(DeviceState::Active);
    // Each session presents an epoch the server does not hold, so each takes a fresh one.
    for sid in 1..=2 {
        connect(&mut core, sid, &rec, &[9; 16], [0; 3], sid);
    }
    let out = handshake(&mut core, 3, &rec, &[9; 16], [0; 3]);
    assert!(alerts(&out).contains(&Alert::EpochFight(DEVICE)));
    let requests = commits(&out);
    assert!(matches!(
        requests[0].kind,
        CommitKind::SetState {
            state: DeviceState::Hold,
            ..
        }
    ));
    assert!(matches!(requests[1].kind, CommitKind::NewEpoch { .. }));
    let out = commit_all(&mut core, &out, 3);
    assert_eq!(
        welcome_in(&out, 3).expect("Welcome").state(),
        DeviceState::Hold
    );
    assert_eq!(credits(&out, 3), []);
}

#[test]
fn epochs_outside_the_window_do_not_count() {
    let mut core = fighting(2, 1_000);
    let rec = record(DeviceState::Active);
    connect(&mut core, 1, &rec, &[9; 16], [0; 3], 1);
    core.on_tick(10_000);
    connect(&mut core, 2, &rec, &[9; 16], [0; 3], 2);
    let out = handshake(&mut core, 3, &rec, &[9; 16], [0; 3]);
    assert!(!alerts(&out).contains(&Alert::EpochFight(DEVICE)));
}

#[test]
fn epochs_the_store_remembers_count_toward_a_fight() {
    let mut core = fighting(2, 3_600_000);
    let mut rec = record(DeviceState::Active);
    rec.epochs_issued_ms = vec![0, 0];
    let out = handshake(&mut core, 1, &rec, &[9; 16], [0; 3]);
    assert!(alerts(&out).contains(&Alert::EpochFight(DEVICE)));
}

// What an asynchronous executor can answer: late, in separate groups, `Failed` or `Stale`.

#[test]
fn a_fresh_epoch_answered_stale_closes_and_the_device_loads_again() {
    let mut core = reference();
    let out = handshake(&mut core, 1, &record(DeviceState::Active), &[], [0; 3]);
    let requests = commits(&out);
    assert_eq!(
        answer(&mut core, &requests[0], Outcome::Stale),
        [Output::Close(1)]
    );
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&[], [0; 3]));
    assert!(matches!(
        core.take_outputs().as_slice(),
        [Output::Load { .. }]
    ));
}

/// Session 3 of a device whose two earlier sessions each took a fresh epoch: the third fights.
fn third_fresh_epoch(
    core: &mut sl_server_core::machine::Core,
) -> Vec<sl_server_core::store::CommitRequest> {
    let rec = record(DeviceState::Active);
    for sid in 1..=2 {
        connect(core, sid, &rec, &[9; 16], [0; 3], sid);
    }
    let out = handshake(core, 3, &rec, &[9; 16], [0; 3]);
    assert!(alerts(&out).contains(&Alert::EpochFight(DEVICE)));
    commits(&out)
}

#[test]
fn a_failed_state_change_leaves_the_device_active_and_it_fights_again() {
    let mut core = fighting(2, 3_600_000);
    let requests = third_fresh_epoch(&mut core);
    assert!(matches!(
        requests[0].kind,
        CommitKind::SetState {
            from: DeviceState::Active,
            state: DeviceState::Hold
        }
    ));
    answer(&mut core, &requests[0], Outcome::Failed);
    let out = answer(&mut core, &requests[1], committed(3));
    let welcome = welcome_in(&out, 3).expect("Welcome");
    assert_eq!(
        welcome.state(),
        DeviceState::Active,
        "no Hold the store does not hold"
    );
    assert_eq!(credits(&out, 3).len(), 3);
    let out = handshake(&mut core, 4, &record(DeviceState::Active), &[9; 16], [0; 3]);
    assert!(
        alerts(&out).contains(&Alert::EpochFight(DEVICE)),
        "fought again"
    );
}

#[test]
fn a_stale_state_change_withholds_the_welcome_and_the_device_loads_again() {
    let mut core = fighting(2, 3_600_000);
    let requests = third_fresh_epoch(&mut core);
    answer(&mut core, &requests[0], Outcome::Stale);
    // An executor that put the epoch in another group can still commit it.
    let out = answer(&mut core, &requests[1], committed(3));
    assert!(welcome_in(&out, 3).is_none() && closed(&out, 3));
    core.on_connect(4, [0xB1; 32]);
    core.on_message(4, hello(&[], [0; 3]));
    assert!(matches!(
        core.take_outputs().as_slice(),
        [Output::Load { .. }]
    ));
}

#[test]
fn a_failed_fresh_epoch_does_not_count_toward_a_fight() {
    let mut core = fighting(2, 3_600_000);
    let rec = record(DeviceState::Active);
    for sid in 1..=2 {
        let out = handshake(&mut core, sid, &rec, &[9; 16], [0; 3]);
        answer(&mut core, &commits(&out)[0], Outcome::Failed);
    }
    // Two epochs asked for and none taken: the third is the first to count.
    let out = handshake(&mut core, 3, &rec, &[9; 16], [0; 3]);
    assert!(!alerts(&out).contains(&Alert::EpochFight(DEVICE)));
}

#[test]
fn a_state_change_during_a_load_is_not_lost() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_state_changed(&DEVICE, DeviceState::Revoked);
    // The load read the store before the change reached it.
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let nonce = challenge_in(&core.take_outputs(), 1).expect("a Challenge");
    let signature = signer()
        .sign(&auth_message(&nonce, &DEVICE, HOST, &[0xB1; 32]))
        .to_vec();
    core.on_message(1, Envelope::of(Body::Auth(Auth { signature })));
    let out = core.take_outputs();
    assert!(closed(&out, 1) && sent(&out, 1).is_empty(), "{out:?}");
    assert_eq!(alerts(&out), [Alert::RevokedDevice(DEVICE)]);
}

#[test]
fn a_session_holds_no_more_than_sixteen_messages_while_it_waits() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let auth = || {
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        }))
    };
    for _ in 0..16 {
        core.on_message(1, auth());
    }
    assert_eq!(core.take_outputs().len(), 1, "only the Load");
    core.on_message(1, auth());
    assert_eq!(core.take_outputs(), [Output::Close(1)]);
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    assert!(core.take_outputs().is_empty(), "nobody waits any more");
}

#[test]
fn after_a_restart_an_answer_for_an_old_commit_is_ignored() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let old = commits(&handshake(&mut core, 1, &rec, &[], [0; 3]));
    core.restart();
    let new = commits(&handshake(&mut core, 2, &rec, &[], [0; 3]));
    assert!(new[0].id > old[0].id, "no commit id is used twice");
    assert!(answer(&mut core, &old[0], committed(1)).is_empty());
    assert!(welcome_in(&answer(&mut core, &new[0], committed(2)), 2).is_some());
}

#[test]
fn the_core_tells_the_state_it_holds_for_a_loaded_device_and_none_for_others() {
    let mut core = reference();
    assert_eq!(core.cached_state(&DEVICE), None, "not loaded yet");
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Hold))));
    assert_eq!(core.cached_state(&DEVICE), Some(DeviceState::Hold));
    core.on_state_changed(&DEVICE, DeviceState::Revoked);
    assert_eq!(core.cached_state(&DEVICE), Some(DeviceState::Revoked));
}

#[test]
fn a_reregistered_device_loses_its_session_and_its_cached_record() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    connect(&mut core, 1, &rec, &[], [0; 3], 1);
    core.on_reregistered(&DEVICE);
    assert!(evicted(&core.take_outputs(), 1));
    assert_eq!(core.cached_state(&DEVICE), None);
}

fn new_signer() -> sl_proto::auth::KeySigner {
    sl_proto::auth::KeySigner::from_seed([6; 32])
}

fn new_record() -> sl_server_core::store::DeviceRecord {
    let mut rec = record(DeviceState::Active);
    rec.public_key = new_signer().public_key();
    rec
}

fn auth_with(
    core: &mut sl_server_core::machine::Core,
    sid: u64,
    nonce: &[u8],
    key: &sl_proto::auth::KeySigner,
) {
    let signature = key
        .sign(&auth_message(nonce, &DEVICE, HOST, &[0xB1; 32]))
        .to_vec();
    core.on_message(sid, Envelope::of(Body::Auth(Auth { signature })));
}

#[test]
fn a_reregistration_during_a_load_discards_the_record_and_loads_again() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_reregistered(&DEVICE);
    // The load read the old record: it is dropped, the waiter keeps waiting, and a fresh
    // load is asked for.
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let out = core.take_outputs();
    assert!(matches!(out.as_slice(), [Output::Load { .. }]), "{out:?}");
    core.assert_load_invariants();
    assert_eq!(
        core.cached_state(&DEVICE),
        None,
        "no stale record is cached"
    );
    core.on_loaded(DEVICE, Ok(Some(new_record())));
    let nonce = challenge_in(&core.take_outputs(), 1).expect("a Challenge");
    auth_with(&mut core, 1, &nonce, &new_signer());
    let out = core.take_outputs();
    assert!(alerts(&out).is_empty(), "{out:?}");
    let out = commit_all(&mut core, &out, 1);
    assert!(
        welcome_in(&out, 1).is_some(),
        "the device with the new key gets in"
    );
}

#[test]
fn a_hello_after_a_reregistration_waits_for_the_stale_record_to_go() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    assert_eq!(pending.len(), 1);
    core.on_reregistered(&DEVICE);
    assert!(evicted(&core.take_outputs(), 1));
    // Commits are still in flight, so the old record is still held; it must not be
    // challenged from.
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&epoch, [0; 3]));
    assert!(core.take_outputs().is_empty(), "no Challenge, no Load yet");
    core.assert_load_invariants();
    let out = answer(&mut core, &pending[0], committed(2));
    assert!(matches!(out.as_slice(), [Output::Load { .. }]), "{out:?}");
    core.on_loaded(DEVICE, Ok(Some(new_record())));
    let nonce = challenge_in(&core.take_outputs(), 2).expect("a Challenge");
    auth_with(&mut core, 2, &nonce, &new_signer());
    let out = core.take_outputs();
    assert!(alerts(&out).is_empty(), "{out:?}");
    let out = commit_all(&mut core, &out, 3);
    assert!(welcome_in(&out, 2).is_some());
}

#[test]
fn a_reregistration_during_a_load_nobody_waits_for_caches_nothing() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_reregistered(&DEVICE);
    core.on_disconnect(1);
    core.assert_load_invariants();
    // The load that lands read the old record; nobody waits, so it is dropped.
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    assert!(core.take_outputs().is_empty());
    assert_eq!(core.cached_state(&DEVICE), None);
    core.assert_load_invariants();
    // The next Hello loads again, and the new key is the one that proves the device.
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&[], [0; 3]));
    let out = core.take_outputs();
    assert!(matches!(out.as_slice(), [Output::Load { .. }]), "{out:?}");
    core.on_loaded(DEVICE, Ok(Some(new_record())));
    let nonce = challenge_in(&core.take_outputs(), 2).expect("a Challenge");
    auth_with(&mut core, 2, &nonce, &new_signer());
    let out = core.take_outputs();
    assert!(alerts(&out).is_empty(), "{out:?}");
    assert!(welcome_in(&commit_all(&mut core, &out, 1), 2).is_some());
    core.assert_load_invariants();
}

#[test]
fn a_hello_waiting_on_a_stale_record_that_disconnects_strands_nothing() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let epoch = connect(&mut core, 1, &rec, &[], [0; 3], 1).epoch;
    let pending = commits(&send(&mut core, 1, frame(START, Class::P0, 0, 1)));
    core.on_reregistered(&DEVICE);
    core.take_outputs();
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&epoch, [0; 3]));
    core.assert_load_invariants();
    core.on_disconnect(2);
    core.assert_load_invariants();
    // The commit lands: the stale record goes, and nobody waits, so no load is asked for.
    let out = answer(&mut core, &pending[0], committed(2));
    assert!(
        out.iter().all(|o| !matches!(o, Output::Load { .. })),
        "{out:?}"
    );
    core.assert_load_invariants();
    // A later Hello is loaded and welcomed with the new key.
    core.on_connect(3, [0xB1; 32]);
    core.on_message(3, hello(&epoch, [0; 3]));
    let out = core.take_outputs();
    assert!(matches!(out.as_slice(), [Output::Load { .. }]), "{out:?}");
    core.on_loaded(DEVICE, Ok(Some(new_record())));
    let nonce = challenge_in(&core.take_outputs(), 3).expect("a Challenge");
    auth_with(&mut core, 3, &nonce, &new_signer());
    let out = core.take_outputs();
    assert!(alerts(&out).is_empty(), "{out:?}");
    assert!(welcome_in(&commit_all(&mut core, &out, 3), 3).is_some());
    core.assert_load_invariants();
}

#[test]
fn an_auth_over_another_channel_is_refused() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let nonce = challenge_in(&core.take_outputs(), 1).expect("a Challenge");
    // Signed for a different channel: a relay forwarding a genuine device's Auth.
    let signature = signer()
        .sign(&auth_message(&nonce, &DEVICE, HOST, &[0xB2; 32]))
        .to_vec();
    core.on_message(1, Envelope::of(Body::Auth(Auth { signature })));
    let out = core.take_outputs();
    assert!(out.contains(&Output::Close(1)), "{out:?}");
    assert!(
        out.contains(&Output::Alert(Alert::BadSignature(DEVICE))),
        "{out:?}"
    );
}

fn challenge_sent(out: &[Output], sid: u64) -> Challenge {
    sent(out, sid)
        .into_iter()
        .find_map(|b| match b {
            Body::Challenge(c) => Some(c),
            _ => None,
        })
        .expect("a Challenge")
}

#[test]
fn the_challenge_proves_the_identity_for_this_channel() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let challenge = challenge_sent(&core.take_outputs(), 1);
    let store = TrustStore::open_baseline(&test_identity::trust_store()).unwrap();
    let nonce: [u8; 32] = challenge.nonce.as_slice().try_into().unwrap();
    let check = |binding: &[u8; 32], host: &str| {
        verify_identity(
            &store,
            &challenge.identity_cert,
            &challenge.identity_sig,
            &Challenged {
                binding,
                nonce: &nonce,
                device_id: &DEVICE,
                hostname: host,
                hardware_id: test_identity::HARDWARE_ID,
            },
        )
    };
    assert_eq!(check(&[0xB1; 32], HOST), Ok(()));
    assert!(check(&[0xB2; 32], HOST).is_err(), "bound to this channel");
    assert!(check(&[0xB1; 32], "other.sim").is_err());
}

#[test]
fn a_production_core_proves_the_identity_it_was_given() {
    let identity = test_identity::identity_with(7, &[HOST], &test_identity::RELEASE_SEED);
    let mut core = with_config(Config::production(HOST, GRANT, identity.clone()));
    core.on_connect(1, [0xB3; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let challenge = challenge_sent(&core.take_outputs(), 1);
    assert_eq!(challenge.identity_cert, identity.cert());
    let nonce: [u8; 32] = challenge.nonce.as_slice().try_into().unwrap();
    assert_eq!(
        challenge.identity_sig,
        identity.sign_challenge(&[0xB3; 32], &nonce, &DEVICE, HOST)
    );
}

#[test]
fn a_registration_racing_the_load_of_an_unknown_id_is_not_cached_as_unknown() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    // Registered while the load is under way; the load read the store before the registration.
    core.on_reregistered(&DEVICE);
    core.on_loaded(DEVICE, Ok(None));
    let out = core.take_outputs();
    assert!(
        !core.is_known_unknown(&DEVICE),
        "the new device is not remembered as unknown"
    );
    assert!(
        matches!(out.as_slice(), [Output::Load { .. }]),
        "the waiter gets a fresh load: {out:?}"
    );
    core.assert_load_invariants();
    core.on_loaded(DEVICE, Ok(Some(new_record())));
    let nonce = challenge_in(&core.take_outputs(), 1).expect("a Challenge");
    auth_with(&mut core, 1, &nonce, &new_signer());
    let out = core.take_outputs();
    assert!(alerts(&out).is_empty(), "{out:?}");
    assert!(
        welcome_in(&commit_all(&mut core, &out, 1), 1).is_some(),
        "the new device gets in"
    );
}

#[test]
fn a_registration_racing_an_unknown_load_nobody_waits_for_lets_the_next_hello_load() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    core.take_outputs();
    core.on_reregistered(&DEVICE);
    core.on_disconnect(1);
    core.on_loaded(DEVICE, Ok(None));
    assert!(core.take_outputs().is_empty());
    assert!(!core.is_known_unknown(&DEVICE));
    core.assert_load_invariants();
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&[], [0; 3]));
    let out = core.take_outputs();
    assert!(matches!(out.as_slice(), [Output::Load { .. }]), "{out:?}");
}
