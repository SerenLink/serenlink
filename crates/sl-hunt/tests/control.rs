//! The control profile: publishing, fleet defaults, pins and configuration reach devices;
//! forged offers and chunks are refused or survived; deferral and sink loss; and the two
//! control-lane invariants, `BadApply` and `OfferStuck`, fire when they should.
use sl_hunt::device::HOSTNAME;
use sl_hunt::differential::{Comparison, differential};
use sl_hunt::driver::{Driver, Sent, Target, run_on};
use sl_hunt::op::{Dir, GenOptions, Op, Op::*, Profile, Scenario, generate};
use sl_hunt::oracle::{DeviceView, Event, Install, Invariant, Oracle, Snapshot};
use sl_proto::artifact::{ArtifactKind, Outcome, Reason};
use sl_proto::manifest::Manifest;
use sl_proto::refusal::Refusal;
use sl_proto::trust::TrustStore;
use sl_proto::wire::{Body, Envelope};
use sl_server_core::test_identity::{self, RELEASE_SEED, ROGUE_SEED};
use sl_sim::refserver::Alert;
use sl_sim::server::ProtocolServer;

/// How many Chunks the server sent device `dev`.
fn chunks_sent(d: &Driver, dev: usize) -> usize {
    d.transcripts()[dev]
        .iter()
        .filter(|s| match s {
            Sent::Msg(bytes) => matches!(
                prost::Message::decode(bytes.as_slice()).map(|e: Envelope| e.body),
                Ok(Some(Body::Chunk(_)))
            ),
            Sent::Close => false,
        })
        .count()
}

/// The ops only the control profile generates, by `Op::kind`.
const CONTROL_OPS: [&str; 10] = [
    "Publish",
    "Fleet",
    "Pin",
    "ConfigSet",
    "ForgeOffer",
    "ForgeChunk",
    "SinkLoss",
    "Defer",
    "FinishDeferred",
    "Rotate",
];

fn scenario(ops: Vec<Op>) -> Scenario {
    Scenario {
        profile: Profile::Control,
        devices: 2,
        capacity: 64 << 20,
        zstd: true,
        ops,
    }
}

/// A driver on the reference server whose devices have the control lane, after `ops`.
fn driven(ops: &[Op]) -> Driver {
    let mut d = Driver::new(2, 64 << 20, true);
    d.enable_control();
    for (i, op) in ops.iter().enumerate() {
        if let Err(f) = d.op_step(i, op) {
            panic!("{f}");
        }
    }
    d
}

/// Device 0 connected, active and idle.
fn active() -> Vec<Op> {
    vec![Connect { dev: 0 }, Pump { dev: 0 }]
}

#[test]
fn control_profile_runs_clean() {
    assert_eq!(Profile::parse("control"), Some(Profile::Control));
    for seed in 0..20 {
        let s = generate(Profile::Control, seed, &GenOptions::default());
        for target in [Target::Ref, Target::Gateway] {
            if let Err(f) = run_on(&s, target) {
                panic!("control seed {seed} on {target:?}: {f}");
            }
        }
    }
}

#[test]
fn the_control_profile_generates_each_op_and_no_other_profile_does() {
    let ops: Vec<Op> = (0..20)
        .flat_map(|seed| generate(Profile::Control, seed, &GenOptions::default()).ops)
        .collect();
    for kind in CONTROL_OPS {
        assert!(ops.iter().any(|op| op.kind() == kind), "{kind}");
    }
    for p in Profile::ALL.into_iter().filter(|p| *p != Profile::Control) {
        for seed in 0..50 {
            let s = generate(p, seed, &GenOptions::default());
            assert!(
                !s.ops.iter().any(|op| CONTROL_OPS.contains(&op.kind())),
                "{p:?} seed {seed}"
            );
        }
    }
}

#[test]
fn published_artifacts_reach_an_active_device() {
    let mut ops = active();
    ops.extend([
        // Firmware version 2, the fleet default, over three chunks.
        Publish { kind: 2 },
        Fleet { kind: 1, set: true },
        Pump { dev: 0 },
        // A trust store, version 2.
        Publish { kind: 3 },
        Fleet { kind: 2, set: true },
        Pump { dev: 0 },
        // Tables version 2, pinned for device 0 alone.
        Publish { kind: 1 },
        Pin {
            dev: 0,
            kind: 0,
            set: true,
        },
        Pump { dev: 0 },
        // Device 0's first configuration.
        Publish { kind: 0 },
        ConfigSet { dev: 0 },
        Pump { dev: 0 },
    ]);
    let d = driven(&ops);
    let dev = &d.devices[0];
    assert_eq!(dev.running(ArtifactKind::Firmware), 2);
    assert_eq!(dev.running(ArtifactKind::Trust), 2);
    assert_eq!(dev.trust_store().version, 2);
    assert_eq!(dev.running(ArtifactKind::Tables), 2);
    assert_eq!(dev.running(ArtifactKind::Configuration), 1);
    assert_eq!(
        dev.sink().mem.applied().len(),
        3,
        "firmware, tables, configuration"
    );
    let reports = d.server.reports(&dev.device_id);
    assert_eq!(reports.len(), 4);
    assert!(
        reports.iter().all(|r| r.outcome == Outcome::Applied),
        "{reports:?}"
    );
    assert_eq!(
        d.devices[1].running(ArtifactKind::Firmware),
        1,
        "device 1 never connected"
    );
    check_scenario(ops);
}

fn check_scenario(ops: Vec<Op>) {
    let s = scenario(ops);
    for target in [Target::Ref, Target::Gateway] {
        if let Err(f) = run_on(&s, target) {
            panic!("{target:?}: {f}");
        }
    }
    assert_eq!(differential(&s), Comparison::Agree);
}

/// A release-key rotation: device 0 is online and offered the store first, then both; device 1
/// is offline through it and offered both at its next Hello. Each takes both in one session,
/// refusing nothing (no artifact alert is left unexplained), and a trust store published
/// afterwards keeps the new key, so what it signed still verifies.
#[test]
fn a_rotation_lands_whether_online_or_not() {
    let mut ops = active();
    ops.extend([
        Rotate { kind: 0 },
        Pump { dev: 0 },
        Connect { dev: 1 },
        Pump { dev: 1 },
    ]);
    let d = driven(&ops);
    for dev in 0..2 {
        assert_eq!(d.devices[dev].trust_store().version, 2, "device {dev}");
        assert_eq!(
            d.devices[dev].running(ArtifactKind::Tables),
            2,
            "device {dev}"
        );
    }
    ops.extend([
        Publish { kind: 3 },
        Fleet { kind: 2, set: true },
        Pump { dev: 0 },
        Rotate { kind: 1 },
        Pump { dev: 0 },
    ]);
    let d = driven(&ops);
    assert_eq!(d.devices[0].trust_store().version, 4);
    assert_eq!(d.devices[0].running(ArtifactKind::Firmware), 2);
    check_scenario(ops);
}

/// A device whose trust store is pinned below the rotation may rightly refuse what the new key
/// signed: the refusal is explained, and `OfferStuck` excuses what it cannot verify.
#[test]
fn a_device_pinned_below_a_rotation_refuses_what_it_cannot_verify() {
    let mut ops = active();
    ops.extend([
        Publish { kind: 3 },
        Pin {
            dev: 0,
            kind: 2,
            set: true,
        },
        Pump { dev: 0 },
        Rotate { kind: 0 },
        Pump { dev: 0 },
    ]);
    let d = driven(&ops);
    assert_eq!(d.devices[0].trust_store().version, 2);
    assert_eq!(d.devices[0].running(ArtifactKind::Tables), 1);
    check_scenario(ops);
}

/// A pin cleared back to an older fleet default: the server filters by what the device
/// reported applied this session, so the older version is not offered, nothing is refused, and
/// the status still says applied.
#[test]
fn a_pin_cleared_back_to_an_older_default_is_not_offered() {
    let mut ops = active();
    let tables = Publish { kind: 1 };
    ops.extend([
        tables,
        Fleet { kind: 0, set: true },
        Pump { dev: 0 },
        tables,
        Pin {
            dev: 0,
            kind: 0,
            set: true,
        },
        Pump { dev: 0 },
        Pin {
            dev: 0,
            kind: 0,
            set: false,
        },
        Pump { dev: 0 },
    ]);
    let d = driven(&ops);
    let dev = &d.devices[0];
    assert_eq!(dev.running(ArtifactKind::Tables), 3);
    let reports = d.server.reports(&dev.device_id);
    assert_eq!(
        reports
            .iter()
            .map(|r| (r.version, r.outcome, r.reason))
            .collect::<Vec<_>>(),
        [(3, Outcome::Applied, Reason::None as u32)]
    );
    check_scenario(ops);
}

/// Each forged manifest is refused for its reason, and nothing new runs.
#[test]
fn forged_offers_are_refused() {
    // `how % 4` picks the forgery, `how / 4 % 4` the kind.
    for (how, kind, reason) in [
        (0, ArtifactKind::Configuration, Refusal::ThresholdNotMet),
        (4, ArtifactKind::Tables, Refusal::ThresholdNotMet),
        (9, ArtifactKind::Firmware, Refusal::NotNewer),
        (13, ArtifactKind::Trust, Refusal::NotNewer),
        (2, ArtifactKind::Configuration, Refusal::WrongHardware),
        (10, ArtifactKind::Firmware, Refusal::WrongHardware),
        (3, ArtifactKind::Configuration, Refusal::TooLarge),
        (7, ArtifactKind::Trust, Refusal::TooLarge),
    ] {
        let mut ops = active();
        ops.extend([ForgeOffer { dev: 0, how }, Pump { dev: 0 }]);
        let d = driven(&ops);
        let dev = &d.devices[0];
        let reports = d.server.reports(&dev.device_id);
        assert_eq!(reports.len(), 1, "how {how}: {reports:?}");
        let r = &reports[0];
        assert_eq!(
            (r.kind, r.outcome, r.reason),
            (kind, Outcome::Refused, reason.code().into()),
            "how {how}"
        );
        assert!(dev.sink().mem.applied().is_empty(), "how {how}");
        assert_eq!(dev.trust_store().version, 1, "how {how}");
        assert_eq!(
            ArtifactKind::ALL.map(|k| dev.running(k)),
            [0, 1, 1, 1],
            "how {how}"
        );
        check_scenario(ops);
    }
}

/// A forged offer holds the genuine one too, so the download it carries goes on.
#[test]
fn a_forged_offer_beside_a_genuine_one_does_not_stop_it() {
    let mut ops = active();
    ops.extend([
        Publish { kind: 2 },
        Fleet { kind: 1, set: true },
        ForgeOffer { dev: 0, how: 8 },
        Pump { dev: 0 },
    ]);
    let d = driven(&ops);
    assert_eq!(d.devices[0].running(ArtifactKind::Firmware), 2);
    check_scenario(ops);
}

/// The genuine chunk in the down queue, damaged three ways: the device fetches the whole
/// body again after a corrupt one fails the hash, and drops a misplaced or overlong one and
/// asks for it again. Each time the firmware it applies is the one published (`BadApply`
/// checks the body). The body is three chunks.
#[test]
fn forged_chunks_in_the_queue_are_survived() {
    for (how, chunks) in [(0u8, 6), (1, 4), (2, 4)] {
        let ops = vec![
            Publish { kind: 2 },
            Fleet { kind: 1, set: true },
            Connect { dev: 0 },
            Deliver {
                dev: 0,
                dir: Dir::Up,
                n: 1,
            },
            Deliver {
                dev: 0,
                dir: Dir::Down,
                n: 1,
            },
            Deliver {
                dev: 0,
                dir: Dir::Up,
                n: 1,
            },
            // The Welcome, its Credits and the Offer.
            Deliver {
                dev: 0,
                dir: Dir::Down,
                n: 10,
            },
            // The Fetch; its Chunk waits in the down queue.
            Deliver {
                dev: 0,
                dir: Dir::Up,
                n: 1,
            },
            ForgeChunk { dev: 0, how },
            Pump { dev: 0 },
        ];
        let d = driven(&ops[..ops.len() - 2]);
        assert!(
            d.links[0].down.len() == 1,
            "how {how}: one Chunk queued, {} messages",
            d.links[0].down.len()
        );
        let d = driven(&ops);
        assert_eq!(d.devices[0].running(ArtifactKind::Firmware), 2, "how {how}");
        assert_eq!(chunks_sent(&d, 0), chunks, "how {how}");
        check_scenario(ops);
    }
}

/// A forged Chunk answering the device's own Fetch before the server's does.
#[test]
fn a_forged_chunk_answering_the_fetch_is_survived() {
    for how in [0u8, 1, 2] {
        let mut ops = active();
        ops.extend([
            Publish { kind: 2 },
            Fleet { kind: 1, set: true },
            Deliver {
                dev: 0,
                dir: Dir::Down,
                n: 1,
            },
            // The device's Fetch, sent (it waits in the up queue) and not yet answered.
            Deliver {
                dev: 0,
                dir: Dir::Up,
                n: 0,
            },
            ForgeChunk { dev: 0, how },
            Pump { dev: 0 },
        ]);
        let d = driven(&ops);
        assert_eq!(d.devices[0].running(ArtifactKind::Firmware), 2, "how {how}");
        check_scenario(ops);
    }
}

/// A deferred apply waits for the gates, then runs and is reported.
#[test]
fn a_deferred_apply_runs_once_finished() {
    let mut ops = vec![Defer { dev: 0, on: true }];
    ops.extend(active());
    ops.extend([
        Publish { kind: 2 },
        Fleet { kind: 1, set: true },
        Pump { dev: 0 },
    ]);
    let d = driven(&ops);
    let dev = &d.devices[0];
    assert_eq!(dev.running(ArtifactKind::Firmware), 1);
    assert_eq!(dev.sink().deferred.len(), 1);
    assert!(d.server.reports(&dev.device_id).is_empty());
    ops.extend([FinishDeferred { dev: 0 }, Pump { dev: 0 }]);
    let d = driven(&ops);
    let dev = &d.devices[0];
    assert_eq!(dev.running(ArtifactKind::Firmware), 2);
    assert!(dev.sink().deferred.is_empty());
    let reports = d.server.reports(&dev.device_id);
    assert_eq!(
        reports
            .iter()
            .map(|r| (r.version, r.outcome))
            .collect::<Vec<_>>(),
        [(2, Outcome::Applied)]
    );
    check_scenario(ops);
}

/// A deferral is RAM: a reboot forgets it (here with the body, the sink losing its partials),
/// so the gates opening afterwards apply and report nothing, and the next session fetches the
/// body again and the sink defers it again.
#[test]
fn a_deferral_forgotten_at_a_reboot_is_fetched_again() {
    let mut ops = vec![Defer { dev: 0, on: true }];
    ops.extend(active());
    ops.extend([
        Publish { kind: 2 },
        Fleet { kind: 1, set: true },
        Pump { dev: 0 },
        SinkLoss { dev: 0 },
        Reboot { dev: 0 },
        FinishDeferred { dev: 0 },
        Connect { dev: 0 },
        Pump { dev: 0 },
    ]);
    let d = driven(&ops);
    let dev = &d.devices[0];
    let reports = d.server.reports(&dev.device_id);
    assert_eq!(
        reports
            .iter()
            .map(|r| (r.version, r.outcome, r.reason))
            .collect::<Vec<_>>(),
        []
    );
    assert_eq!(chunks_sent(&d, 0), 6, "three chunks, fetched twice");
    // Still deferring: the new session fetched it again and deferred it again.
    assert_eq!(dev.running(ArtifactKind::Firmware), 1);
    assert_eq!(dev.sink().deferred.len(), 1);
    check_scenario(ops);
}

/// A sink that keeps its partials resumes a download across a reboot.
#[test]
fn a_download_resumes_across_a_reboot() {
    let mut ops = active();
    ops.extend([
        Publish { kind: 1 },
        Fleet { kind: 0, set: true },
        Deliver {
            dev: 0,
            dir: Dir::Down,
            n: 1,
        },
        Deliver {
            dev: 0,
            dir: Dir::Up,
            n: 1,
        },
        Deliver {
            dev: 0,
            dir: Dir::Down,
            n: 1,
        },
        Reboot { dev: 0 },
        Connect { dev: 0 },
        Pump { dev: 0 },
    ]);
    let d = driven(&ops);
    assert_eq!(d.devices[0].running(ArtifactKind::Tables), 2);
    check_scenario(ops);
}

/// The differential runs a forged op on neither server, and agrees.
#[test]
fn the_differential_skips_forged_ops() {
    let mut ops = active();
    ops.extend([
        ForgeOffer { dev: 0, how: 0 },
        ForgeChunk { dev: 0, how: 1 },
        Pump { dev: 0 },
    ]);
    assert_eq!(differential(&scenario(ops)), Comparison::Agree);
    for seed in 0..10 {
        let s = generate(Profile::Control, seed, &GenOptions::default());
        assert!(s.ops.iter().any(Op::is_forged_control));
        assert_eq!(differential(&s), Comparison::Agree, "seed {seed}");
    }
}

/// `OfferStuck`: devices without the control lane ignore every Offer, so after the heal they
/// still run what the factory gave them.
#[test]
fn offer_stuck_fires_on_a_device_that_ignores_offers() {
    let s = Scenario {
        profile: Profile::Baseline,
        ..scenario(vec![Publish { kind: 2 }, Fleet { kind: 1, set: true }])
    };
    let f = run_on(&s, Target::Ref).expect_err("no device can run what it is offered");
    assert_eq!(f.invariant, Invariant::OfferStuck, "{f}");
    assert_eq!(f.op_kind, "Heal");
    assert!(run_on(&scenario(s.ops.clone()), Target::Ref).is_ok());
}

const DEV: [u8; 16] = [3; 16];

fn view(applied: Vec<(Manifest, [u8; 32])>, trust: TrustStore) -> Snapshot {
    Snapshot {
        devices: vec![DeviceView {
            device_id: DEV,
            ledger: Vec::new(),
            held: Some(Default::default()),
            phase: sl_core::session::Phase::Disconnected,
            impostor: false,
            impostor_anchors: 0,
            applied,
            installs: Vec::new(),
            trust,
        }],
        ..Snapshot::default()
    }
}

/// `m` published, signed by the release key made from `signer`.
fn published_by(m: &Manifest, signer: [u8; 32]) -> Event {
    Event::Published {
        kind: m.kind,
        version: m.version,
        signed: test_identity::sign_manifest(m, &[signer]),
        sha256: m.sha256,
        store: None,
    }
}

fn published(m: &Manifest) -> Event {
    published_by(m, RELEASE_SEED)
}

fn firmware(version: u32, body: &[u8]) -> (Manifest, [u8; 32]) {
    let m = test_identity::manifest_for(ArtifactKind::Firmware, version, body);
    let sha = m.sha256;
    (m, sha)
}

/// Observe `snap` after `events`; the invariant it fails, if any.
fn verdict(events: &[Event], snap: &Snapshot) -> Option<Invariant> {
    Oracle::new()
        .observe(0, "Test", snap, events)
        .err()
        .map(|f| f.invariant)
}

#[test]
fn bad_apply_fires_on_anything_unsigned_older_foreign_or_unpublished() {
    let trust = test_identity::trust();
    let (good, sha) = firmware(2, b"two");
    assert_eq!(
        verdict(
            &[published(&good)],
            &view(vec![(good.clone(), sha)], trust.clone())
        ),
        None
    );

    // Never published.
    assert_eq!(
        verdict(&[], &view(vec![(good.clone(), sha)], trust.clone())),
        Some(Invariant::BadApply)
    );
    // Another body than the one published.
    assert_eq!(
        verdict(
            &[published(&good)],
            &view(vec![(good.clone(), [9; 32])], trust.clone())
        ),
        Some(Invariant::BadApply)
    );
    // Another manifest than the one published.
    let relabelled = Manifest {
        protocol_versions: vec![1],
        ..good.clone()
    };
    assert_eq!(
        verdict(
            &[published(&good)],
            &view(vec![(relabelled, sha)], trust.clone())
        ),
        Some(Invariant::BadApply)
    );
    // Signed by a key no store holds.
    assert_eq!(
        verdict(
            &[published_by(&good, ROGUE_SEED)],
            &view(vec![(good.clone(), sha)], trust.clone())
        ),
        Some(Invariant::BadApply)
    );
    // Not newer than what ran before.
    let (three, sha3) = firmware(3, b"three");
    let events = [published(&good), published(&three)];
    assert_eq!(
        verdict(
            &events,
            &view(
                vec![(three.clone(), sha3), (good.clone(), sha)],
                trust.clone()
            )
        ),
        Some(Invariant::BadApply)
    );
    assert_eq!(
        verdict(
            &events,
            &view(
                vec![(good.clone(), sha), (three.clone(), sha3)],
                trust.clone()
            )
        ),
        None
    );
    // For other hardware.
    let other = Manifest {
        hardware_id: "sl-other".into(),
        ..good.clone()
    };
    assert_eq!(
        verdict(&[published(&other)], &view(vec![(other, sha)], trust)),
        Some(Invariant::BadApply)
    );
}

#[test]
fn bad_apply_fires_on_a_trust_store_never_published_or_older() {
    let baseline = test_identity::trust();
    assert_eq!(verdict(&[], &view(Vec::new(), baseline.clone())), None);
    let two = TrustStore {
        version: 2,
        ..baseline.clone()
    };
    assert_eq!(
        verdict(&[], &view(Vec::new(), two.clone())),
        Some(Invariant::BadApply)
    );
    let store = Event::Published {
        kind: ArtifactKind::Trust,
        version: 2,
        signed: Vec::new(),
        sha256: [0; 32],
        store: Some(two.to_payload()),
    };
    let mut o = Oracle::new();
    assert!(
        o.observe(0, "Test", &view(Vec::new(), two), &[store])
            .is_ok()
    );
    let back = o.observe(1, "Test", &view(Vec::new(), baseline), &[]);
    assert_eq!(back.err().map(|f| f.invariant), Some(Invariant::BadApply));
}

/// Spec 4.5: what is past its `fresh_until`, by the device's own GNSS time, is not applied.
#[test]
fn bad_apply_fires_on_an_artifact_known_to_be_stale() {
    let (forever, sha) = firmware(2, b"two");
    let m = Manifest {
        fresh_until_ms: Some(1_000),
        ..forever
    };
    let at = |utc_ms: Option<u64>| {
        let mut snap = view(vec![(m.clone(), sha)], test_identity::trust());
        snap.devices[0].installs = vec![Install {
            kind: m.kind,
            version: m.version,
            utc_ms,
        }];
        verdict(&[published(&m)], &snap)
    };
    assert_eq!(at(None), None, "no anchor says what time it is");
    assert_eq!(at(Some(1_000)), None);
    assert_eq!(at(Some(1_001)), Some(Invariant::BadApply));
}

/// What the profile publishes expires while its devices run: some of it is refused as stale, on
/// arrival or when the gates open on it, and nothing else is refused so.
#[test]
fn some_artifacts_of_the_control_profile_expire() {
    let stale = u32::from(Refusal::Stale.code());
    let mut refused = 0;
    for seed in 0..20 {
        let s = generate(Profile::Control, seed, &GenOptions::default());
        let mut d = Driver::new(s.devices, s.capacity, s.zstd);
        d.expect(&s);
        for (i, op) in s.ops.iter().enumerate() {
            d.op_step(i, op).unwrap_or_else(|f| panic!("{f}"));
        }
        let alerts = ProtocolServer::alerts(&d.server);
        refused += alerts
            .iter()
            .filter(|a| matches!(a, Alert::Artifact { reason, .. } if *reason == stale))
            .count();
    }
    assert!(refused > 0);
}

/// A control-lane failure shrinks to its ops, and the printed test names them as Rust.
#[test]
fn a_control_failure_shrinks_and_prints() {
    let mut s = generate(
        Profile::Baseline,
        1,
        &GenOptions {
            steps: Some(30),
            ..GenOptions::default()
        },
    );
    s.ops.extend([
        Publish { kind: 2 },
        Defer { dev: 1, on: false },
        Fleet { kind: 1, set: true },
    ]);
    let f = run_on(&s, Target::Ref).expect_err("no device takes the offer");
    let (small, f2) = sl_hunt::shrink::shrink_on(&s, &f, Target::Ref);
    assert_eq!(f2.signature(), "OfferStuck:Heal");
    assert_eq!(
        small.ops,
        [Publish { kind: 2 }, Fleet { kind: 1, set: true },]
    );
    let test = small.to_test("CTL-001", "OfferStuck");
    assert!(
        test.contains("Publish { kind: 2 }") && test.contains("Fleet { kind: 1, set: true }"),
        "{test}"
    );
}

/// The byzantine server serves what it forged. A device that took a forged manifest (here one
/// validly signed but never published, which a correct device does take) fetches it from the
/// byzantine server, never the honest one, applies the forged body, and `BadApply` fires: an
/// accepted forgery cannot pass unseen.
#[test]
fn an_accepted_forgery_is_served_and_caught() {
    let mut d = driven(&active());
    let body = vec![0x77; 40 * 1024];
    let m = test_identity::manifest_for(ArtifactKind::Firmware, 5, &body);
    let signed = test_identity::sign_manifest(&m, &[RELEASE_SEED]);
    d.offer_forged(0, signed, body, Refusal::ThresholdNotMet);
    let f = d
        .op_step(2, &Pump { dev: 0 })
        .expect_err("the forged firmware was applied");
    assert_eq!(f.invariant, Invariant::BadApply, "{f}");
    assert!(f.detail.contains("never published"), "{f}");
    assert_eq!(d.devices[0].running(ArtifactKind::Firmware), 5);
    assert_eq!(chunks_sent(&d, 0), 0, "the honest server saw no Fetch");
}

/// A forged manifest the device refuses is never fetched, so its body is never served.
#[test]
fn a_refused_forgery_is_never_fetched() {
    let mut ops = active();
    ops.extend([ForgeOffer { dev: 0, how: 0 }, Pump { dev: 0 }]);
    let d = driven(&ops);
    assert_eq!(d.links[0].forged.len(), 1);
    assert!(d.devices[0].last_fetch.is_none());
}

/// A server that ignores fleet changes: both servers sharing such a bug would agree, so only
/// the driver's own intent can catch it.
struct IgnoresFleet(sl_sim::refserver::RefServer);

mod wrapper {
    use std::borrow::Cow;

    use sl_proto::artifact::ArtifactKind;
    use sl_proto::ids::Class;
    use sl_proto::wire::{DeviceState, Envelope};
    use sl_server_core::store::{ArtifactReport, FrameRow, Registration};
    use sl_server_core::types::Deferred;
    use sl_sim::refserver::{Alert, DeviceKey, Reply, SessionId, StoredBlock};
    use sl_sim::server::{Fault, ProtocolServer};

    use super::IgnoresFleet;

    impl ProtocolServer for IgnoresFleet {
        fn register(&mut self, device: DeviceKey, reg: Registration) {
            ProtocolServer::register(&mut self.0, device, reg)
        }
        fn set_state(&mut self, device: &DeviceKey, state: DeviceState) {
            ProtocolServer::set_state(&mut self.0, device, state)
        }
        fn set_clock(&mut self, now_ms: u64) {
            ProtocolServer::set_clock(&mut self.0, now_ms)
        }
        fn connect(&mut self, binding: [u8; 32]) -> SessionId {
            ProtocolServer::connect(&mut self.0, binding)
        }
        fn disconnect(&mut self, sid: SessionId) {
            ProtocolServer::disconnect(&mut self.0, sid)
        }
        fn on_message(&mut self, sid: SessionId, msg: Envelope) -> Reply {
            ProtocolServer::on_message(&mut self.0, sid, msg)
        }
        fn advance_backup(&mut self) -> Vec<(SessionId, Envelope)> {
            ProtocolServer::advance_backup(&mut self.0)
        }
        fn restore_from_backup(&mut self) {
            ProtocolServer::restore_from_backup(&mut self.0)
        }
        fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]> {
            ProtocolServer::stored(&self.0, device, class)
        }
        fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
            ProtocolServer::quarantined(&self.0, device, class)
        }
        fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow> {
            ProtocolServer::frames(&self.0, device, class)
        }
        fn release_quarantined(
            &mut self,
            device: &DeviceKey,
            class: Class,
        ) -> Vec<(SessionId, Envelope)> {
            ProtocolServer::release_quarantined(&mut self.0, device, class)
        }
        fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
            ProtocolServer::committed_next(&self.0, device, class)
        }
        fn epoch(&self, device: &DeviceKey) -> Option<[u8; 16]> {
            ProtocolServer::epoch(&self.0, device)
        }
        fn alerts(&self) -> &[Alert] {
            ProtocolServer::alerts(&self.0)
        }
        fn skipped(&self) -> u64 {
            ProtocolServer::skipped(&self.0)
        }
        fn arrivals(&self) -> &[(DeviceKey, Class)] {
            ProtocolServer::arrivals(&self.0)
        }
        fn inject(&mut self, fault: Fault) -> bool {
            ProtocolServer::inject(&mut self.0, fault)
        }
        fn take_deferred(&mut self) -> Vec<Deferred> {
            ProtocolServer::take_deferred(&mut self.0)
        }
        fn publish(&mut self, signed: &[u8], body: &[u8]) {
            ProtocolServer::publish(&mut self.0, signed, body)
        }
        fn set_fleet(&mut self, _kind: ArtifactKind, _hardware_id: &str, _version: Option<u32>) {}
        fn set_device_artifact(
            &mut self,
            device: &DeviceKey,
            kind: ArtifactKind,
            version: Option<u32>,
        ) {
            ProtocolServer::set_device_artifact(&mut self.0, device, kind, version)
        }
        fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
            ProtocolServer::reports(&self.0, device)
        }
    }
}

#[test]
fn offer_stuck_fires_on_a_server_that_offers_other_than_the_ops_asked() {
    let s = scenario(vec![Publish { kind: 2 }, Fleet { kind: 1, set: true }]);
    let server = IgnoresFleet(sl_sim::refserver::RefServer::new(
        HOSTNAME,
        sl_hunt::op::GRANT,
    ));
    let mut d = Driver::with_server(server, s.devices, s.capacity, s.zstd);
    d.expect(&s);
    for (i, op) in s.ops.iter().enumerate() {
        d.op_step(i, op).expect("no failure before the heal");
    }
    let f = d.heal_step(s.ops.len()).expect_err("nothing was offered");
    assert_eq!(f.invariant, Invariant::OfferStuck, "{f}");
    assert!(f.detail.contains("the ops say [(3, 2)]"), "{f}");
}

fn artifact_alert(outcome: Outcome, reason: u32) -> sl_sim::refserver::Alert {
    sl_sim::refserver::Alert::Artifact {
        device: DEV,
        kind: ArtifactKind::Firmware,
        version: 4,
        outcome,
        reason,
    }
}

/// In the control profile an artifact alert must be explained by what caused it; other
/// alerts still count against a quiet scenario.
#[test]
fn an_unexplained_artifact_alert_is_unexpected() {
    use sl_hunt::oracle::Expected;
    let fw = |v| (ArtifactKind::Firmware, v);
    let unsigned = u32::from(Refusal::ThresholdNotMet.code());
    let not_newer = u32::from(Refusal::NotNewer.code());
    let (hash, apply, storage) = (
        Reason::Hash as u32,
        Reason::Apply as u32,
        Reason::Storage as u32,
    );
    for (outcome, reason, why, ok) in [
        (Outcome::Refused, unsigned, None, false),
        (
            Outcome::Refused,
            unsigned,
            Some(Expected::Refused(fw(4).0, 4, unsigned)),
            true,
        ),
        (
            Outcome::Refused,
            not_newer,
            Some(Expected::Refused(fw(3).0, 3, not_newer)),
            false,
        ),
        // A forgery of the same kind and version, refused for another reason, explains nothing.
        (
            Outcome::Refused,
            unsigned,
            Some(Expected::Refused(fw(4).0, 4, not_newer)),
            false,
        ),
        (
            Outcome::Failed,
            hash,
            Some(Expected::Hash(fw(4).0, 4)),
            true,
        ),
        (
            Outcome::Failed,
            hash,
            Some(Expected::Refused(fw(4).0, 4, hash)),
            false,
        ),
        (
            Outcome::Failed,
            apply,
            Some(Expected::Apply(fw(4).0, 4)),
            true,
        ),
        // Not even a power cut explains it: the reboot loses the report.
        (Outcome::Failed, storage, None, false),
    ] {
        let mut snap = view(Vec::new(), test_identity::trust());
        snap.alert_log = vec![artifact_alert(outcome, reason)];
        snap.alerts = 1;
        let mut o = Oracle::new();
        o.artifact_alerts = true;
        let events: Vec<Event> = why
            .map(|why| Event::Expect {
                device_id: DEV,
                why,
            })
            .into_iter()
            .collect();
        o.observe(0, "Test", &snap, &events)
            .expect("no safety failure");
        let got = o.finish(1, &snap, true).err().map(|f| f.invariant);
        assert_eq!(
            got,
            (!ok).then_some(Invariant::UnexpectedAlert),
            "{outcome:?} {reason} {why:?}"
        );
    }
}
