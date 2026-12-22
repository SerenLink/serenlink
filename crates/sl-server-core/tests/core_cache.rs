//! What the core keeps about devices between sessions: ids the store does not know
//! and records of quiet devices.
mod common;

use common::*;
use sl_proto::wire::{Auth, Body, Envelope};
use sl_server_core::machine::{Config, Output};

fn loads(out: &[Output]) -> usize {
    out.iter()
        .filter(|o| matches!(o, Output::Load { .. }))
        .count()
}

/// Hello for DEVICE on `sid`; the store answers "unknown" if asked. Returns the Hello's outputs.
fn hello_unknown(core: &mut sl_server_core::machine::Core, sid: u64) -> Vec<Output> {
    core.on_connect(sid, [0xB1; 32]);
    core.on_message(sid, hello(&[], [0; 3]));
    let mut out = core.take_outputs();
    if loads(&out) > 0 {
        core.on_loaded(DEVICE, Ok(None));
        out.extend(core.take_outputs());
    }
    out
}

#[test]
fn an_unknown_id_is_loaded_once_then_challenged_from_the_cache() {
    let mut core = reference();
    let first = hello_unknown(&mut core, 1);
    assert_eq!(loads(&first), 1);
    assert!(challenge_in(&first, 1).is_some());
    let second = hello_unknown(&mut core, 2);
    assert_eq!(loads(&second), 0, "the second Hello costs no load");
    assert!(
        challenge_in(&second, 2).is_some(),
        "and is challenged all the same"
    );
    core.on_message(
        2,
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        })),
    );
    assert!(closed(&core.take_outputs(), 2), "and refused at its Auth");
}

#[test]
fn an_unknown_id_is_loaded_again_after_its_ttl() {
    let mut core = reference();
    hello_unknown(&mut core, 1);
    core.on_tick(60_000);
    assert_eq!(loads(&hello_unknown(&mut core, 2)), 1);
}

#[test]
fn a_registration_clears_the_entry() {
    let mut core = reference();
    hello_unknown(&mut core, 1);
    core.forget_unknown(&DEVICE);
    assert!(!core.is_known_unknown(&DEVICE));
    hello_unknown(&mut core, 2);
    core.on_reregistered(&DEVICE);
    assert!(
        !core.is_known_unknown(&DEVICE),
        "the registry's notice clears it too"
    );
}

#[test]
fn a_full_cache_drops_the_entry_expiring_first() {
    let mut core = with_config(Config {
        unknown_max: 2,
        ..Config::reference(HOST, GRANT)
    });
    let ids = [[0xd1; 16], [0xd2; 16], [0xd3; 16]];
    let first_seen = |core: &mut sl_server_core::machine::Core, sid: u64, id: [u8; 16]| {
        core.on_connect(sid, [0xB1; 32]);
        let mut h = hello(&[], [0; 3]);
        if let Some(Body::Hello(ref mut x)) = h.body {
            x.device_id = id.to_vec();
        }
        core.on_message(sid, h);
        let _ = core.take_outputs();
        core.on_loaded(id, Ok(None));
        let _ = core.take_outputs();
    };
    first_seen(&mut core, 1, ids[0]); // expires at 60_000
    core.on_tick(10);
    first_seen(&mut core, 2, ids[1]); // expires at 60_010
    core.on_tick(20);
    first_seen(&mut core, 3, ids[2]); // full: drops ids[0]
    assert!(
        !core.is_known_unknown(&ids[0]),
        "the earliest-expiring entry went"
    );
    assert!(core.is_known_unknown(&ids[1]));
    assert!(core.is_known_unknown(&ids[2]));
}

#[test]
fn restart_clears_the_cache() {
    let mut core = reference();
    hello_unknown(&mut core, 1);
    core.restart();
    assert!(!core.is_known_unknown(&DEVICE));
}

use sl_proto::auth::{Signer, auth_message};
use sl_proto::ids::Class;
use sl_proto::wire::DeviceState;
use sl_server_core::store::ClassRecord;
use sl_server_core::types::Lsn;

fn production_like(idle: u64) -> sl_server_core::machine::Core {
    with_config(Config {
        idle_evict_ms: Some(idle),
        ..Config::reference(HOST, GRANT)
    })
}

#[test]
fn a_device_with_no_session_and_nothing_pending_is_evicted_at_once_in_reference() {
    let mut core = reference();
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    core.on_disconnect(1);
    let _ = core.take_outputs();
    assert!(!core.is_cached(&DEVICE));
}

#[test]
fn a_device_is_kept_while_its_session_lasts() {
    let mut core = reference();
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    core.on_tick(10_000_000);
    assert!(core.is_cached(&DEVICE));
}

#[test]
fn a_challenged_device_is_kept_until_its_auth() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let _ = core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let _ = core.take_outputs();
    core.on_tick(10_000_000);
    assert!(
        core.is_cached(&DEVICE),
        "evicting it would refuse a valid Auth"
    );
}

#[test]
fn unarchived_marks_keep_a_device() {
    let mut core = reference();
    let w = connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    let out = send_batch(&mut core, 1, &w, sl_proto::ids::Class::P0, 0);
    commit_all(&mut core, &out, 20);
    core.on_disconnect(1);
    core.on_tick(10_000_000);
    assert!(core.is_cached(&DEVICE), "its unbacked queue is not empty");
    core.on_archived(Lsn(20));
    let _ = core.take_outputs();
    assert!(!core.is_cached(&DEVICE), "archived: now quiet");
}

#[test]
fn damage_history_keeps_a_device() {
    let mut core = with_config(Config {
        limits: sl_server_core::limits::Limits::production(),
        ..Config::reference(HOST, GRANT)
    });
    let w = connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    let out = send_damaged_batch(&mut core, 1, &w, sl_proto::ids::Class::P0, 0);
    assert!(closed(&out, 1));
    core.on_tick(10_000_000);
    assert!(core.is_cached(&DEVICE));
}

#[test]
fn in_production_a_device_is_evicted_only_after_the_ttl_and_the_sweep() {
    let mut core = production_like(3_600_000);
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    core.on_disconnect(1);
    core.on_tick(3_599_999);
    assert!(core.is_cached(&DEVICE));
    core.on_tick(3_600_100);
    assert!(
        core.is_cached(&DEVICE),
        "idle long enough, but the sweep ran under 15 minutes ago"
    );
    core.on_tick(3_599_999 + 900_000);
    assert!(!core.is_cached(&DEVICE));
}

#[test]
fn an_evicted_device_is_loaded_again_and_welcomed_with_the_same_marks() {
    let mut core = reference();
    let rec = record(DeviceState::Active);
    let first = connect(&mut core, 1, &rec, &[], [0; 3], 10);
    let a = batch(START, Class::P0, 0, 1);
    let out = send(&mut core, 1, a.clone());
    commit_all(&mut core, &out, 20);
    core.on_archived(Lsn(20));
    core.on_disconnect(1);
    let _ = core.take_outputs();
    assert!(!core.is_cached(&DEVICE));
    core.on_connect(2, [0xB1; 32]);
    core.on_message(2, hello(&first.epoch, [1, 0, 0]));
    assert_eq!(
        loads(&core.take_outputs()),
        1,
        "the next Hello loads the record again"
    );
    let mut stored = rec.clone();
    stored.epoch = Some(first.epoch.as_slice().try_into().unwrap());
    stored.classes[0] = ClassRecord {
        committed_next: 1,
        backed_up_next: 1,
        last: Some((0, a.hash.as_slice().try_into().unwrap())),
        chain: Some(chain_of(&a)),
        commit_lsn: Lsn(20),
    };
    core.on_loaded(DEVICE, Ok(Some(stored)));
    let nonce = challenge_in(&core.take_outputs(), 2).expect("a Challenge");
    let signature = signer()
        .sign(&auth_message(&nonce, &DEVICE, HOST, &[0xB1; 32]))
        .to_vec();
    core.on_message(2, Envelope::of(Body::Auth(Auth { signature })));
    let again = welcome_in(&core.take_outputs(), 2).expect("welcomed without a new epoch");
    assert_eq!(again.epoch, first.epoch);
    let p0 = &again.marks[0];
    assert_eq!((p0.committed_next, p0.backed_up_next), (1, 1));
    assert_eq!(p0.chain, a.chain);
}

#[test]
fn a_bad_signature_leaves_nothing_cached_in_reference() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let _ = core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let _ = core.take_outputs();
    core.on_message(
        1,
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        })),
    );
    assert!(closed(&core.take_outputs(), 1));
    assert!(!core.is_cached(&DEVICE), "evicted at once, with no tick");
}

#[test]
fn a_refused_device_leaves_nothing_cached_in_reference() {
    struct Shut;
    impl sl_server_core::admission::Admission for Shut {
        fn admit(&mut self, _: &[u8; 16], _: u64) -> bool {
            false
        }
    }
    let mut core = reference().with_admission(Box::new(Shut));
    let out = handshake(&mut core, 1, &record(DeviceState::Active), &[], [0; 3]);
    assert!(out.contains(&Output::Refuse(1)));
    assert!(!core.is_cached(&DEVICE), "evicted at once, with no tick");
}

#[test]
fn a_device_whose_session_the_registry_ended_is_evicted_at_once_in_reference() {
    let mut core = reference();
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    core.on_state_changed(&DEVICE, DeviceState::Hold);
    assert!(evicted(&core.take_outputs(), 1));
    assert!(!core.is_cached(&DEVICE));
}

#[test]
fn a_session_the_registry_ended_starts_the_idle_clock() {
    let mut core = production_like(3_600_000);
    connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    core.on_tick(1_000_000);
    core.on_state_changed(&DEVICE, DeviceState::Hold);
    assert!(evicted(&core.take_outputs(), 1));
    core.on_tick(3_700_000);
    assert!(core.is_cached(&DEVICE), "idle only since the session ended");
    core.on_tick(4_600_000);
    assert!(!core.is_cached(&DEVICE));
}

#[test]
fn a_record_loaded_after_its_session_left_is_not_kept_in_reference() {
    let mut core = reference();
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let _ = core.take_outputs();
    core.on_disconnect(1);
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    assert!(!core.is_cached(&DEVICE));
}

#[test]
fn a_retired_device_with_unarchived_commits_is_evicted_once_its_session_ends() {
    let mut core = reference();
    let w = connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    let out = send_batch(&mut core, 1, &w, Class::P0, 0);
    commit_all(&mut core, &out, 20);
    // The same sequence with other content: the epoch is retired and the session closed.
    let out = send(&mut core, 1, batch(START, Class::P0, 0, 99));
    assert!(closed(&out, 1));
    commit_all(&mut core, &out, 30);
    assert!(
        !core.is_cached(&DEVICE),
        "no backup mark is taken for a retired epoch, so its unbacked queue holds nothing"
    );
}

#[test]
fn commit_ids_follow_the_configured_stride() {
    let mut core = with_config(Config {
        commit_ids: (6, 4),
        ..Config::reference(HOST, GRANT)
    });
    let out = handshake(&mut core, 1, &record(DeviceState::Active), &[], [0; 3]);
    let ids: Vec<u64> = commits(&out).iter().map(|c| c.id).collect();
    assert_eq!(ids, vec![6], "the first epoch's commit");
    commit_all(&mut core, &out, 10);
    core.on_disconnect(1);
    // Config::reference evicts a quiet device at once, so this Hello loads the record afresh.
    let out = handshake(&mut core, 2, &record(DeviceState::Active), &[], [0; 3]);
    let ids: Vec<u64> = commits(&out).iter().map(|c| c.id).collect();
    assert_eq!(ids.len(), 1, "a fresh epoch after the eviction");
    assert!(ids.iter().all(|id| id % 4 == 2 && *id > 6));
    // A restart keeps the counter: the next commit is past every id already issued.
    core.restart();
    let out = handshake(&mut core, 3, &record(DeviceState::Active), &[], [0; 3]);
    let fresh: Vec<u64> = commits(&out).iter().map(|c| c.id).collect();
    assert_eq!(fresh.len(), 1, "a fresh epoch after the restart");
    assert!(
        fresh.iter().all(|id| id % 4 == 2 && *id > ids[0]),
        "ids {fresh:?} reuse {ids:?}"
    );
}

#[test]
#[should_panic(expected = "a commit-id step of 0 reuses ids")]
fn a_zero_commit_id_step_is_refused() {
    let _ = with_config(Config {
        commit_ids: (1, 0),
        ..Config::reference(HOST, GRANT)
    });
}

fn unwitnessed(idle: u64) -> sl_server_core::machine::Core {
    with_config(Config {
        idle_evict_ms: Some(idle),
        backups_witnessed: false,
        ..Config::reference(HOST, GRANT)
    })
}

/// A stored record of DEVICE whose P0 committed one batch no backup mark covers.
fn unarchived_record() -> (sl_server_core::store::DeviceRecord, [u8; 16]) {
    let epoch = [0xE1; 16];
    let a = batch(START, Class::P0, 0, 1);
    let mut rec = record(DeviceState::Active);
    rec.epoch = Some(epoch);
    rec.classes[0] = ClassRecord {
        committed_next: 1,
        backed_up_next: 0,
        last: Some((0, a.hash.as_slice().try_into().unwrap())),
        chain: Some(chain_of(&a)),
        commit_lsn: Lsn(20),
    };
    (rec, epoch)
}

#[test]
fn without_a_witness_an_uploading_device_is_evicted_once_its_session_ends() {
    let mut core = unwitnessed(0);
    let w = connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    let out = send_batch(&mut core, 1, &w, Class::P0, 0);
    commit_all(&mut core, &out, 20);
    core.on_disconnect(1);
    let _ = core.take_outputs();
    assert!(
        !core.is_cached(&DEVICE),
        "nothing will ever archive its commits, so they do not keep it"
    );
}

#[test]
fn without_a_witness_committed_ends_are_not_queued() {
    let mut core = unwitnessed(3_600_000);
    let w = connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    let mut prev = welcome_chain(&w, Class::P0);
    for seq in 0..5 {
        let b = batch(prev, Class::P0, seq, seq as i64 + 1);
        prev = chain_of(&b);
        let out = send(&mut core, 1, b);
        commit_all(&mut core, &out, 20 + seq);
    }
    assert_eq!(
        core.unbacked_len(&DEVICE),
        Some(0),
        "the queue does not grow per commit"
    );
}

#[test]
fn without_a_witness_a_record_loaded_with_unarchived_marks_queues_nothing() {
    let (rec, epoch) = unarchived_record();
    let mut witnessed = with_config(Config {
        idle_evict_ms: Some(3_600_000),
        ..Config::reference(HOST, GRANT)
    });
    connect(&mut witnessed, 1, &rec, &epoch, [1, 0, 0], 10);
    assert_eq!(
        witnessed.unbacked_len(&DEVICE),
        Some(1),
        "with a witness the mark waits"
    );
    let mut core = unwitnessed(3_600_000);
    connect(&mut core, 1, &rec, &epoch, [1, 0, 0], 10);
    assert_eq!(core.unbacked_len(&DEVICE), Some(0));
    core.on_disconnect(1);
    core.on_tick(3_600_000 + 900_000);
    assert!(!core.is_cached(&DEVICE), "evicted by the sweep");
}
