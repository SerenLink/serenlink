//! The hunt on the gateway: the same scenarios, the gateway's own faults, and the reference
//! server untouched by them.
use sl_hunt::driver::{Driver, Target, run, run_on};
use sl_hunt::op::{Dir, GenOptions, Op, Profile, Scenario, generate};
use sl_proto::ids::Class;
use sl_sim::server::{Fault, ProtocolServer};

fn scenario(ops: Vec<Op>) -> Scenario {
    Scenario {
        profile: Profile::Gateway,
        devices: 1,
        capacity: 64 << 20,
        zstd: true,
        ops,
    }
}

fn short() -> GenOptions {
    GenOptions {
        steps: Some(150),
        ..GenOptions::default()
    }
}

#[test]
fn baseline_seeds_pass_on_the_gateway() {
    for seed in 0..10 {
        let s = generate(Profile::Baseline, seed, &short());
        if let Err(f) = run_on(&s, Target::Gateway) {
            panic!("baseline seed {seed}: {f}");
        }
    }
}

#[test]
fn every_profile_replays_exactly_on_the_gateway() {
    for profile in Profile::ALL {
        let s = generate(profile, 11, &short());
        assert_eq!(
            run_on(&s, Target::Gateway),
            run_on(&s, Target::Gateway),
            "{profile:?}"
        );
    }
}

#[test]
fn existing_profiles_never_generate_the_gateways_own_ops() {
    for profile in Profile::ALL.into_iter().filter(|p| !p.has_gateway_ops()) {
        for seed in 0..50 {
            let s = generate(profile, seed, &GenOptions::default());
            assert!(
                !s.ops.iter().any(Op::is_gateway_only),
                "{profile:?} seed {seed}"
            );
        }
    }
}

#[test]
fn the_gateway_profile_generates_each_of_them() {
    let ops: Vec<Op> = (0..20)
        .flat_map(|seed| generate(Profile::Gateway, seed, &GenOptions::default()).ops)
        .collect();
    assert!(ops.iter().any(|op| matches!(op, Op::CommitDelay { .. })));
    assert!(ops.iter().any(|op| matches!(op, Op::CommitFail { .. })));
    assert!(ops.iter().any(|op| matches!(op, Op::GatewayCrash { .. })));
}

#[test]
fn the_quiet_gateway_profile_holds_delays_and_failures_and_stays_quiet() {
    assert_eq!(Profile::parse("gateway-quiet"), Some(Profile::GatewayQuiet));
    let scenarios: Vec<Scenario> = (0..20)
        .map(|seed| generate(Profile::GatewayQuiet, seed, &GenOptions::default()))
        .collect();
    let ops: Vec<&Op> = scenarios.iter().flat_map(|s| &s.ops).collect();
    assert!(ops.iter().any(|op| matches!(op, Op::CommitDelay { .. })));
    assert!(ops.iter().any(|op| matches!(op, Op::CommitFail { .. })));
    assert!(
        scenarios.iter().all(sl_hunt::driver::quiet),
        "UnexpectedAlert is checked"
    );
}

#[test]
fn held_commits_are_not_committed_until_released() {
    let mut d = Driver::gateway(1, 64 << 20, true);
    let ops = [
        Op::Record {
            dev: 0,
            seconds: 10,
        },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
        Op::Record {
            dev: 0,
            seconds: 70,
        },
        Op::Flush { dev: 0 },
        Op::CommitDelay { ops: 3 },
        Op::Pump { dev: 0 },
    ];
    let mut snap = None;
    for (i, op) in ops.iter().enumerate() {
        snap = Some(d.op_step(i, op).expect("no failure"));
    }
    let id = d.devices[0].device_id;
    let held = snap.unwrap().committed[&id][Class::P0.index()];
    let snap = d
        .op_step(ops.len(), &Op::Record { dev: 0, seconds: 1 })
        .unwrap();
    assert!(
        snap.committed[&id][Class::P0.index()] > held,
        "released after the third tick"
    );
}

#[test]
fn a_failed_commit_and_a_crash_lose_nothing() {
    let prefix = vec![
        Op::Record {
            dev: 0,
            seconds: 10,
        },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
        Op::Record {
            dev: 0,
            seconds: 70,
        },
        Op::Flush { dev: 0 },
    ];
    let mut cases = vec![vec![
        Op::CommitFail { dev: 0, all: false },
        Op::Pump { dev: 0 },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
    ]];
    for keep in [true, false] {
        cases.push(vec![
            Op::CommitDelay { ops: 5 },
            Op::Pump { dev: 0 },
            Op::GatewayCrash { keep },
            Op::Connect { dev: 0 },
            Op::Pump { dev: 0 },
        ]);
    }
    for tail in cases {
        let mut ops = prefix.clone();
        ops.extend(tail);
        let s = scenario(ops);
        if let Err(f) = run_on(&s, Target::Gateway) {
            panic!("{:?}: {f}", s.ops);
        }
    }
}

/// Found by the gateway profile, seed 430. The clone (device 3) authenticates while device 2,
/// of the same id, is connected: the gateway evicts device 2's session, and device 3's waits
/// for a fresh epoch whose commit is held. Device 3 then reconnects, which cuts the waiting
/// session, and its new session sits in `Quiescing` while the commit is in flight. The epoch
/// lands with no Welcome naming it and the marks start again at zero under it: a new epoch,
/// not a regression, and nothing is lost. The oracle accepts the fall only because eviction
/// and `Quiescing` leave no session running under the replaced epoch's marks.
#[test]
fn an_epoch_that_lands_after_its_session_ended_is_not_a_regression() {
    let s = Scenario {
        devices: 3,
        ..scenario(vec![
            Op::Record { dev: 2, seconds: 3 },
            Op::CloneDevice { dev: 2 },
            Op::Connect { dev: 3 },
            Op::Connect { dev: 2 },
            Op::Pump { dev: 2 },
            Op::CommitDelay { ops: 4 },
            Op::Pump { dev: 3 },
            Op::Connect { dev: 3 },
            // Device 4 does not exist, so this does nothing but end an op: the tick that
            // releases the held epoch.
            Op::Flush { dev: 4 },
        ])
    };
    if let Err(f) = run_on(&s, Target::Gateway) {
        panic!("{f}");
    }
}

#[test]
fn the_reference_server_ignores_the_gateways_own_ops() {
    let mut d = Driver::new(1, 64 << 20, true);
    assert!(!d.server.inject(Fault::Crash {
        keep_in_flight: true
    }));
    let s = scenario(vec![
        Op::Record {
            dev: 0,
            seconds: 10,
        },
        Op::Connect { dev: 0 },
        Op::CommitDelay { ops: 2 },
        Op::CommitFail { dev: 0, all: true },
        Op::Pump { dev: 0 },
        Op::GatewayCrash { keep: false },
        Op::Pump { dev: 0 },
    ]);
    assert!(run(&s).is_ok());
}

#[test]
fn the_credit_profile_puts_credit_in_flight_and_is_honest() {
    assert_eq!(Profile::Credit.grant(), [sl_hunt::op::CREDIT_GRANT; 3]);
    let scenarios: Vec<Scenario> = (0..20)
        .map(|seed| generate(Profile::Credit, seed, &GenOptions::default()))
        .collect();
    assert!(
        scenarios
            .iter()
            .flat_map(|s| &s.ops)
            .any(|op| matches!(op, Op::SlowRead { .. }))
    );
    assert!(
        scenarios.iter().all(sl_hunt::driver::honest),
        "CreditClose is checked"
    );
}

#[test]
fn a_device_reading_slowly_behind_held_commits_keeps_its_session() {
    // A long offline stretch is one frame a class, and then each minute is another. The device
    // reads nothing for four minutes, so the credit for two frames runs out, and then its
    // Credits come one at a time behind commits that land in bursts: every frame is taken, on
    // both servers.
    let mut ops: Vec<Op> = (0..20)
        .map(|_| Op::Record {
            dev: 0,
            seconds: 29,
        })
        .collect();
    ops.extend([Op::Flush { dev: 0 }, Op::Connect { dev: 0 }]);
    for _ in 0..10 {
        for _ in 0..4 {
            ops.extend([
                Op::Record {
                    dev: 0,
                    seconds: 66,
                },
                Op::Deliver {
                    dev: 0,
                    dir: Dir::Up,
                    n: 2,
                },
            ]);
        }
        ops.push(Op::SlowRead {
            dev: 0,
            rounds: 50,
            release: 16,
        });
    }
    let s = Scenario {
        profile: Profile::Credit,
        ..scenario(ops)
    };
    assert!(sl_hunt::driver::honest(&s));
    for target in [Target::Ref, Target::Gateway] {
        if let Err(f) = run_on(&s, target) {
            panic!("{target:?}: {f}");
        }
    }
}
