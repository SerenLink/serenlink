//! The parts the driver is built from: the hunt device, link faults, generators and the
//! printed repro.
use sl_hunt::device::HuntDevice;
use sl_hunt::link::Link;
use sl_hunt::op::{Dir, GenOptions, Op, Profile, Scenario, generate};

#[test]
fn a_device_records_seals_and_sees_its_own_blocks() {
    let mut d = HuntDevice::new(0, 64 << 20, true);
    d.record(30);
    d.flush();
    let held = d.observe().expect("a healthy log reads");
    let n: usize = held.iter().map(Vec::len).sum();
    assert!(
        n >= 10,
        "a block of P0 and of P1 every five seconds, got {n}"
    );
    assert_eq!(n, d.ledger.len());
}

#[test]
fn a_power_cut_reboots_and_keeps_every_durable_block() {
    let mut d = HuntDevice::new(0, 64 << 20, false);
    d.record(10);
    let before = d.ledger.clone();
    d.cut_power_after(30);
    d.record(10);
    assert!(d.boot_id > 1, "the cut forced a reboot");
    let held = d.observe().unwrap();
    for r in &before {
        assert!(
            held[r.class].iter().any(|h| h.hash == r.hash),
            "block {:?} lost",
            r.hash
        );
    }
}

#[test]
fn a_clone_shares_identity_and_history_and_then_diverges() {
    let mut d = HuntDevice::new(0, 64 << 20, true);
    d.record(10);
    d.flush();
    let mut twin = d.clone_device(1);
    assert_eq!(twin.device_id, d.device_id);
    assert_eq!(twin.clone_of, Some(0));
    let key = |r: &sl_hunt::device::SealRec| (r.class, r.first_seq, r.hash);
    let mut mine: Vec<_> = d.ledger.iter().map(key).collect();
    // The image was running, so the twin also declares the power it lost.
    let mut theirs: Vec<_> = twin.ledger[..mine.len()].iter().map(key).collect();
    mine.sort_unstable();
    theirs.sort_unstable();
    assert_eq!(theirs, mine, "the twin knows every block the image holds");
    assert_eq!(twin.ledger.len(), mine.len() + 1);
    twin.record(5);
    twin.flush();
    let newest = twin.ledger.last().unwrap();
    assert!(!d.ledger.iter().any(|r| r.hash == newest.hash));
}

#[test]
fn corruption_hides_a_record_from_the_reader() {
    let mut d = HuntDevice::new(0, 64 << 20, true);
    d.record(10);
    d.flush();
    let before: usize = d.observe().unwrap().iter().map(Vec::len).sum();
    d.corrupt(sl_proto::ids::Class::P0, 0);
    let after: usize = d.observe().unwrap().iter().map(Vec::len).sum();
    assert_eq!(after + 1, before);
}

#[test]
fn link_faults_do_what_they_say() {
    let mut link = Link::default();
    link.send(Dir::Up, vec![1]);
    link.send(Dir::Up, vec![2]);
    link.duplicate(Dir::Up);
    assert_eq!(Vec::from(link.up.clone()), [vec![1], vec![1], vec![2]]);
    link.up.pop_front();
    link.reorder(Dir::Up);
    assert_eq!(Vec::from(link.up.clone()), [vec![2], vec![1]]);
    link.bit_flip(Dir::Up, 3);
    assert_eq!(link.up[0], vec![2 ^ (1 << 3)]);
    link.reset();
    assert!(link.up.is_empty());
    link.replay(Dir::Up, 1);
    assert_eq!(
        Vec::from(link.up.clone()),
        [vec![2]],
        "history survives a reset"
    );
}

#[test]
fn generation_is_deterministic_and_respects_without() {
    for profile in Profile::ALL {
        let a = generate(profile, 9, &GenOptions::default());
        assert_eq!(a, generate(profile, 9, &GenOptions::default()));
        assert_eq!(a.ops.len(), 400);
    }
    let opts = GenOptions {
        without: vec!["Record".into(), "Byzantine".into()],
        ..GenOptions::default()
    };
    let s = generate(Profile::Byzantine, 5, &opts);
    assert!(
        !s.ops
            .iter()
            .any(|op| matches!(op, Op::Record { .. }) || op.is_byzantine())
    );
}

#[test]
fn a_repro_prints_as_rust() {
    let s = Scenario {
        profile: Profile::Baseline,
        devices: 1,
        capacity: 1 << 20,
        zstd: true,
        ops: vec![
            Op::Record { dev: 0, seconds: 3 },
            Op::Deliver {
                dev: 0,
                dir: Dir::Down,
                n: 1,
            },
        ],
    };
    let text = s.to_test("LINK-001", "Undelivered");
    assert!(text.contains("#[ignore = \"LINK-001\"]"));
    assert!(text.contains("fn link_001_undelivered()"));
    assert!(text.contains("Record { dev: 0, seconds: 3 },"));
    assert!(text.contains("Deliver { dev: 0, dir: Down, n: 1 },"));
    assert!(text.contains("sl_hunt::check(&s);"));
}
