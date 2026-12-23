//! The impostor ops: a relay and a forged server never get a session, and the forged server's
//! Welcome trims nothing, on both servers.
use sl_core::session::Phase;
use sl_hunt::driver::{Driver, Target, check_on};
use sl_hunt::op::{GenOptions, Op, Op::*, Profile, Scenario, generate};
use sl_hunt::oracle::{Event, Invariant};
use sl_proto::ids::Class;

fn scenario(ops: Vec<Op>) -> Scenario {
    Scenario {
        profile: Profile::ServerIdentity,
        devices: 1,
        capacity: 64 << 20,
        zstd: true,
        ops,
    }
}

#[test]
fn a_relay_never_gets_a_session() {
    let s = scenario(vec![
        Record {
            dev: 0,
            seconds: 30,
        },
        Flush { dev: 0 },
        Relay { dev: 0 },
        Pump { dev: 0 },
        Backup,
        Pump { dev: 0 },
    ]);
    for target in [Target::Ref, Target::Gateway] {
        check_on(&s, target);
    }
}

#[test]
fn a_forged_server_trims_nothing() {
    let s = scenario(vec![
        Record {
            dev: 0,
            seconds: 30,
        },
        Flush { dev: 0 },
        ForgedServer { dev: 0 },
        Connect { dev: 0 },
        Pump { dev: 0 },
    ]);
    for target in [Target::Ref, Target::Gateway] {
        check_on(&s, target);
    }
}

/// The relay's Hello reaches the server, which answers with a Challenge for its own channel;
/// the device refuses it and drops the link, and nothing it holds leaves its log.
#[test]
fn a_relayed_device_refuses_the_challenge_and_keeps_its_data() {
    let mut d = Driver::new(1, 64 << 20, true);
    let ops = [
        Record {
            dev: 0,
            seconds: 30,
        },
        Flush { dev: 0 },
        Relay { dev: 0 },
    ];
    for (i, op) in ops.iter().enumerate() {
        d.op_step(i, op).expect("no failure");
    }
    let held = d.devices[0].observe().expect("readable").map(|c| c.len());
    assert!(d.links[0].impostor, "the relay is the link's connection");
    assert!(d.links[0].is_open());
    let snap = d.op_step(3, &Pump { dev: 0 }).expect("no failure");
    assert_eq!(d.devices[0].phase(), Phase::Disconnected);
    assert!(
        !d.links[0].is_open() && !d.links[0].impostor,
        "the device dropped the relay"
    );
    assert_eq!(
        d.transcripts()[0].len(),
        1,
        "the server sent only its Challenge"
    );
    assert_eq!(
        snap.devices[0]
            .held
            .as_ref()
            .map(|h| h.clone().map(|c| c.len())),
        Some(held)
    );
}

/// The forged Welcome reaches a device that refused the forged Challenge: it is ignored. The
/// device has a real epoch and holds frames, uploaded and not yet backed up, and more never
/// sent, which the Welcome claims are all backed up; it trims nothing and keeps its epoch.
#[test]
fn a_forged_welcome_reaches_a_device_that_refused_the_challenge() {
    let mut d = Driver::new(1, 64 << 20, true);
    let ops = [
        Record {
            dev: 0,
            seconds: 30,
        },
        Flush { dev: 0 },
        Connect { dev: 0 },
        Pump { dev: 0 },
        Record {
            dev: 0,
            seconds: 30,
        },
        Flush { dev: 0 },
    ];
    for (i, op) in ops.iter().enumerate() {
        d.op_step(i, op).expect("no failure");
    }
    let epoch = d.devices[0].log().epoch();
    assert!(
        epoch.is_some(),
        "the honest session gave the device an epoch"
    );
    let ends = Class::ALL.map(|c| d.devices[0].log().next_seq(c));
    let held = d.devices[0].observe().expect("readable");
    assert!(
        held.iter().all(|c| !c.is_empty()),
        "every class holds frames: {held:?}"
    );
    let snap = d
        .op_step(ops.len(), &ForgedServer { dev: 0 })
        .expect("no failure");
    assert_eq!(d.devices[0].phase(), Phase::Disconnected);
    assert!(snap.devices[0].impostor);
    assert_eq!(
        d.devices[0].log().epoch(),
        epoch,
        "the epoch is the honest server's"
    );
    assert_eq!(Class::ALL.map(|c| d.devices[0].log().next_seq(c)), ends);
    assert_eq!(
        snap.devices[0].held.as_ref(),
        Some(&held),
        "nothing was trimmed"
    );
}

#[test]
fn the_server_identity_profile_generates_both_impostors() {
    assert_eq!(
        Profile::parse("server-identity"),
        Some(Profile::ServerIdentity)
    );
    let mut relays = 0;
    let mut forged = 0;
    for seed in 0..20 {
        for op in generate(Profile::ServerIdentity, seed, &GenOptions::default()).ops {
            match op {
                Relay { .. } => relays += 1,
                ForgedServer { .. } => forged += 1,
                _ => {}
            }
        }
    }
    assert!(relays > 0 && forged > 0, "relays {relays}, forged {forged}");
    assert_eq!(Relay { dev: 0 }.kind(), "Impostor");
    assert_eq!(ForgedServer { dev: 0 }.kind(), "Impostor");
    assert!(!Relay { dev: 0 }.is_byzantine() && !ForgedServer { dev: 0 }.is_byzantine());
}

#[test]
fn no_existing_profile_generates_an_impostor() {
    for p in Profile::ALL
        .into_iter()
        .filter(|p| *p != Profile::ServerIdentity)
    {
        for seed in 0..50 {
            let s = generate(p, seed, &GenOptions::default());
            assert!(
                !s.ops.iter().any(|o| o.kind() == "Impostor"),
                "{p:?} seed {seed}"
            );
        }
    }
}

/// `ImpostorAccepted` fires on a device whose impostor connection is past `AwaitChallenge`.
#[test]
fn impostor_accepted_fires_past_await_challenge() {
    let mut d = Driver::new(1, 64 << 20, true);
    let mut snap = d.snapshot();
    snap.devices[0].impostor = true;
    for (phase, bad) in [
        (Phase::Disconnected, false),
        (Phase::AwaitChallenge, false),
        (Phase::AwaitWelcome, true),
        (Phase::Active, true),
    ] {
        snap.devices[0].phase = phase;
        let mut o = sl_hunt::oracle::Oracle::new();
        let got = o
            .observe(0, "Test", &snap, &[] as &[Event])
            .err()
            .map(|f| f.invariant);
        assert_eq!(got, bad.then_some(Invariant::ImpostorAccepted), "{phase:?}");
    }
    snap.devices[0].impostor = false;
    snap.devices[0].phase = Phase::Active;
    assert!(
        sl_hunt::oracle::Oracle::new()
            .observe(0, "Test", &snap, &[])
            .is_ok()
    );
}

/// `ImpostorAccepted` also fires on a Server time anchor taken on an impostor's connection,
/// whatever the phase now, and after the connection is gone.
#[test]
fn impostor_accepted_fires_on_an_anchor_from_an_impostor() {
    let mut d = Driver::new(1, 64 << 20, true);
    let mut snap = d.snapshot();
    assert_eq!(snap.devices[0].impostor_anchors, 0);
    for impostor in [true, false] {
        snap.devices[0].impostor = impostor;
        snap.devices[0].phase = Phase::Disconnected;
        snap.devices[0].impostor_anchors = 1;
        let got = sl_hunt::oracle::Oracle::new()
            .observe(0, "Test", &snap, &[] as &[Event])
            .err()
            .map(|f| f.invariant);
        assert_eq!(
            got,
            Some(Invariant::ImpostorAccepted),
            "impostor {impostor}"
        );
    }
}

/// The counter the check reads is live: an honest session takes a Server anchor, and neither
/// impostor gives one.
#[test]
fn honest_sessions_take_anchors_and_impostors_give_none() {
    let mut d = Driver::new(1, 64 << 20, true);
    let ops = [
        Record {
            dev: 0,
            seconds: 30,
        },
        Connect { dev: 0 },
        Pump { dev: 0 },
        Relay { dev: 0 },
        Pump { dev: 0 },
        ForgedServer { dev: 0 },
        Pump { dev: 0 },
    ];
    let mut snap = None;
    for (i, op) in ops.iter().enumerate() {
        snap = Some(d.op_step(i, op).expect("no failure"));
        if i == 2 {
            assert_eq!(
                d.devices[0].server_anchors, 1,
                "the honest Welcome gave an anchor"
            );
        }
    }
    assert_eq!(d.devices[0].server_anchors, 1, "no impostor gave one");
    assert_eq!(snap.unwrap().devices[0].impostor_anchors, 0);
}
