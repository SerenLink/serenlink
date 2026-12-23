//! The driver end to end: data flows, cuts lose only what was in flight, shrinking
//! shrinks, and a seed replays exactly.
use sl_hunt::driver::{Driver, run};
use sl_hunt::op::{Dir, GenOptions, Op, Profile, Scenario, generate};
use sl_hunt::shrink::minimize;

fn scenario(ops: Vec<Op>) -> Scenario {
    Scenario {
        profile: Profile::Baseline,
        devices: 1,
        capacity: 64 << 20,
        zstd: true,
        ops,
    }
}

#[test]
fn recorded_data_reaches_the_server_and_is_trimmed_after_backup() {
    let s = scenario(vec![
        Op::Record {
            dev: 0,
            seconds: 40,
        },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
        Op::Backup,
        Op::Pump { dev: 0 },
    ]);
    let mut d = Driver::new(1, 64 << 20, true);
    for op in &s.ops {
        d.apply(op);
    }
    let snap = d.snapshot();
    let ledger = &snap.devices[0].ledger;
    assert!(ledger.len() >= 10);
    let stored: usize = snap.stored[&d.devices[0].device_id]
        .iter()
        .map(Vec::len)
        .sum();
    assert_eq!(stored, ledger.len());
    assert!(
        snap.devices[0]
            .held
            .as_ref()
            .unwrap()
            .iter()
            .all(Vec::is_empty)
    );
    assert!(run(&s).is_ok());
}

#[test]
fn a_cut_loses_what_was_in_flight_and_the_heal_recovers_it() {
    let up = |n| Op::Deliver {
        dev: 0,
        dir: Dir::Up,
        n,
    };
    let down = |n| Op::Deliver {
        dev: 0,
        dir: Dir::Down,
        n,
    };
    let s = scenario(vec![
        Op::Record {
            dev: 0,
            seconds: 10,
        },
        Op::Connect { dev: 0 },
        up(1),
        down(1),
        up(1),
        down(3),
        up(2),
        Op::Cut { dev: 0 },
    ]);
    let mut d = Driver::new(1, 64 << 20, true);
    for op in &s.ops {
        d.apply(op);
    }
    assert!(!d.links[0].is_open());
    assert!(!d.devices[0].connected());
    assert!(run(&s).is_ok());
}

#[test]
fn minimize_finds_the_smallest_failing_scenario() {
    let s = generate(Profile::Everything, 3, &GenOptions::default());
    let fails = |c: &Scenario| {
        c.ops.iter().any(|op| matches!(op, Op::Backup))
            && c.ops.iter().any(|op| matches!(op, Op::Restore))
    };
    assert!(fails(&s));
    let small = minimize(&s, fails);
    assert_eq!(small.ops.len(), 2);
    assert_eq!(small.devices, 1);
}

#[test]
fn the_same_seed_replays_exactly() {
    let opts = GenOptions {
        steps: Some(150),
        ..GenOptions::default()
    };
    for profile in Profile::ALL {
        let s = generate(profile, 11, &opts);
        assert_eq!(run(&s), run(&s), "{profile:?}");
    }
}

#[test]
fn baseline_seeds_pass() {
    let opts = GenOptions {
        steps: Some(150),
        ..GenOptions::default()
    };
    for seed in 0..10 {
        let s = generate(Profile::Baseline, seed, &opts);
        if let Err(f) = run(&s) {
            panic!("baseline seed {seed}: {f}");
        }
    }
}

/// Written the way a printed repro is: if `Op`'s Debug output stops being valid Rust, this
/// stops compiling.
#[test]
fn the_repro_syntax_compiles_and_runs() {
    #[allow(unused_imports)]
    use sl_hunt::op::{Dir::*, Op::*};
    let s = Scenario {
        profile: Profile::Baseline,
        devices: 1,
        capacity: 1048576,
        zstd: true,
        ops: vec![
            Record { dev: 0, seconds: 3 },
            Connect { dev: 0 },
            Deliver {
                dev: 0,
                dir: Up,
                n: 1,
            },
            Deliver {
                dev: 0,
                dir: Down,
                n: 1,
            },
        ],
    };
    sl_hunt::check(&s);
}
