//! The hunt on protocol 2's own faults: the two invariants for them on hand-built snapshots,
//! each op on its own, and a server that quarantines frames nobody damaged.
use std::borrow::Cow;
use std::collections::HashSet;

use prost::Message;
use sl_core::record::{HEADER_LEN, TRAILER_LEN};
use sl_core::session::Phase;
use sl_core::storage::Storage;
use sl_hunt::device::SealRec;
use sl_hunt::driver::{Driver, Sent, Target, run_on, server_for};
use sl_hunt::op::{Dir, Edge, FrameDamage, GenOptions, Op, Profile, Scenario, generate};
use sl_hunt::oracle::{DeviceView, Failure, Invariant, Missing, Oracle, Restart, Snapshot, Span};
use sl_proto::artifact::ArtifactKind;
use sl_proto::ids::Class;
use sl_proto::wire::{Body, DeviceState, Envelope, Frame};
use sl_server_core::store::{ArtifactReport, FrameRow, Registration};
use sl_server_core::types::{Alert, Deferred, DeviceKey, Reply, SessionId, StoredBlock};
use sl_sim::gateway::SimGateway;
use sl_sim::refserver::RefServer;
use sl_sim::server::{Fault, NewServer, ProtocolServer};

const DEV: [u8; 16] = [1; 16];

fn rec(first_seq: u64, count: u32, tag: u8) -> SealRec {
    SealRec {
        class: 0,
        first_seq,
        count,
        hash: [tag; 32],
    }
}

/// One device that sealed `ledger` in class 0, all of it on the server.
fn snap(ledger: &[SealRec]) -> Snapshot {
    let mut s = Snapshot::default();
    let keys: Vec<_> = ledger.iter().map(SealRec::key).collect();
    s.stored.insert(DEV, [keys.clone(), Vec::new(), Vec::new()]);
    s.frames
        .insert(DEV, [vec![Ok(keys)], Vec::new(), Vec::new()]);
    s.devices.push(DeviceView {
        device_id: DEV,
        ledger: ledger.to_vec(),
        held: Some([ledger.to_vec(), Vec::new(), Vec::new()]),
        phase: Phase::Disconnected,
        impostor: false,
        impostor_anchors: 0,
        applied: Vec::new(),
        installs: Vec::new(),
        trust: sl_server_core::test_identity::trust(),
    });
    s
}

fn observed(s: &Snapshot) -> Option<Invariant> {
    let seen = Oracle::new().observe(0, "Test", s, &[]);
    seen.err().map(|f| f.invariant)
}

fn finished(s: &Snapshot) -> Option<Invariant> {
    let seen = Oracle::new().finish(1, s, true);
    seen.err().map(|f| f.invariant)
}

#[test]
fn a_stored_frame_must_open_to_what_its_device_sealed() {
    let made = [rec(0, 2, 1), rec(2, 3, 2)];
    assert_eq!(observed(&snap(&made)), None);

    let mut never_sealed = snap(&made);
    never_sealed.frames.get_mut(&DEV).unwrap()[0].push(Ok(vec![rec(5, 1, 9).key()]));
    assert_eq!(observed(&never_sealed), Some(Invariant::UnopenedFrame));

    // The right hash at another sequence is another block.
    let mut elsewhere = snap(&made);
    elsewhere.frames.get_mut(&DEV).unwrap()[0].push(Ok(vec![(1, [1; 32])]));
    assert_eq!(observed(&elsewhere), Some(Invariant::UnopenedFrame));

    // So is one of another class.
    let mut other_class = snap(&made);
    other_class.frames.get_mut(&DEV).unwrap()[1].push(Ok(vec![made[0].key()]));
    assert_eq!(observed(&other_class), Some(Invariant::UnopenedFrame));

    let mut shut = snap(&made);
    shut.frames.get_mut(&DEV).unwrap()[0].push(Err("BadSignature".into()));
    assert_eq!(observed(&shut), Some(Invariant::UnopenedFrame));
}

fn off(from: (u32, u64), to: (u32, u64)) -> Span {
    Span { from, to }
}

/// A restart that lost nothing with the memory.
fn idle(off: Span) -> Restart {
    let lost = [None; 3];
    Restart { off, lost }
}

#[test]
fn a_restart_without_a_gap_is_a_hidden_outage() {
    let made = [rec(0, 2, 1), rec(2, 1, 2)];
    let mut s = snap(&made);
    s.restarts = vec![vec![idle(off((1, 5_000), (2, 9_000)))]];
    assert_eq!(finished(&s), Some(Invariant::HiddenOutage));

    let mut says = |span: Span| {
        let block = made[1].key();
        s.missing.insert(DEV, vec![Missing { block, span }]);
        finished(&s)
    };
    // Exactly, more widely, and across a further restart.
    assert_eq!(says(off((1, 5_000), (2, 9_000))), None);
    assert_eq!(says(off((1, 0), (2, 9_500))), None);
    assert_eq!(says(off((1, 5_000), (3, 0))), None);
    // Too late a start, too early an end, or another boot's outage.
    let hidden = Some(Invariant::HiddenOutage);
    assert_eq!(says(off((1, 5_001), (2, 9_000))), hidden);
    assert_eq!(says(off((1, 5_000), (2, 8_999))), hidden);
    assert_eq!(says(off((2, 0), (3, 9_000))), hidden);
}

/// The newest record is of one class. What another class lost from before it has to be told too.
#[test]
fn a_gap_that_starts_after_a_classs_oldest_lost_value_hides_it() {
    let made = [rec(0, 2, 1), rec(2, 1, 2)];
    let hidden = Some(Invariant::HiddenOutage);
    for class in 0..3 {
        let mut lost = [None; 3];
        lost[class] = Some((1, 1_000));
        let mut s = snap(&made);
        let off_from = |from| off((1, from), (2, 9_000));
        s.restarts = vec![vec![Restart {
            off: off_from(5_000),
            lost,
        }]];
        let mut says = |spans: &[Span]| {
            let block = made[1].key();
            let missing = spans.iter().map(|&span| Missing { block, span });
            s.missing.insert(DEV, missing.collect());
            finished(&s)
        };
        assert_eq!(says(&[]), hidden);
        assert_eq!(says(&[off_from(5_000)]), hidden);
        assert_eq!(says(&[off_from(1_001)]), hidden);
        assert_eq!(says(&[off_from(1_000)]), None);
        // Two gaps, in any order, tell it if they meet, and not if there is a hole between them.
        let first = off((1, 0), (1, 4_000));
        assert_eq!(says(&[off_from(4_000), first]), None);
        assert_eq!(says(&[off_from(4_001), first]), hidden);
    }
}

#[test]
fn a_clones_gap_does_not_declare_the_originals_outage() {
    let made = [rec(0, 2, 1)];
    let mut s = snap(&made);
    let mut twin = s.devices[0].clone();
    let own = rec(2, 1, 7);
    twin.ledger.push(own);
    s.devices.push(twin);
    s.stored.get_mut(&DEV).unwrap()[0].push(own.key());
    let span = off((1, 5_000), (101, 9_000));
    let block = own.key();
    s.missing.insert(DEV, vec![Missing { block, span }]);
    s.restarts = vec![Vec::new(), vec![idle(span)]];
    assert_eq!(finished(&s), None);
    s.restarts[0].push(idle(off((1, 5_000), (2, 9_000))));
    assert_eq!(finished(&s), Some(Invariant::HiddenOutage));
}

fn scenario(profile: Profile, ops: Vec<Op>) -> Scenario {
    Scenario {
        profile,
        devices: 1,
        capacity: 1 << 20,
        zstd: false,
        ops,
    }
}

/// Run `ops` on a server of the kind the byzantine profile gets, up to the heal.
fn after<S: NewServer>(ops: &[Op]) -> Driver<S> {
    let server = server_for::<S>(Profile::Byzantine);
    let mut d = Driver::with_server(server, 1, 1 << 20, false);
    for (i, op) in ops.iter().enumerate() {
        d.op_step(i, op).unwrap_or_else(|f| panic!("{f}"));
    }
    d
}

/// The whole scenario on each server, and the two side by side.
fn passes_everywhere(ops: &[Op]) {
    let s = scenario(Profile::Byzantine, ops.to_vec());
    for target in [Target::Ref, Target::Gateway] {
        if let Err(f) = run_on(&s, target) {
            panic!("{target:?}: {f}");
        }
    }
    let compared = sl_hunt::differential::differential(&s);
    assert_eq!(compared, sl_hunt::differential::Comparison::Agree);
}

fn damage(how: FrameDamage) -> Vec<Op> {
    vec![
        Op::Record {
            dev: 0,
            seconds: 12,
        },
        Op::Flush { dev: 0 },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
        Op::Record {
            dev: 0,
            seconds: 90,
        },
        Op::DamageFrame { device: 0, how },
        Op::Pump { dev: 0 },
    ]
}

/// What a server makes of the first frame of `damage`: how many it quarantines.
fn each_damage<S: NewServer>() {
    for how in FrameDamage::ALL {
        let d = after::<S>(&damage(how));
        let id = d.devices[0].device_id;
        let kept: usize = Class::ALL
            .iter()
            .map(|c| d.server.quarantined(&id, *c))
            .sum();
        let alerts = d.server.alerts().to_vec();
        if how == FrameDamage::Envelope {
            assert_eq!(kept, 0, "{how:?}: a damaged message is not kept");
            assert!(
                alerts.iter().any(|a| matches!(a, Alert::Damaged { .. })),
                "{alerts:?}"
            );
        } else {
            assert_eq!(kept, 1, "{how:?}: {alerts:?}");
        }
        passes_everywhere(&damage(how));
    }
}

#[test]
fn each_frame_damage_does_what_it_says() {
    each_damage::<RefServer>();
    each_damage::<SimGateway>();
}

/// The record a class ends in is hit in one edge, and the loss, if any, is declared at the next
/// boot. `Corrupt` then hits every other byte of the class, and the record's other edge never.
#[test]
fn a_rotted_edge_leaves_the_other_edge_alone() {
    for part in [Edge::Header, Edge::Trailer] {
        for class in 0..3 {
            let mut d = after::<RefServer>(&[
                Op::Record {
                    dev: 0,
                    seconds: 30,
                },
                Op::Flush { dev: 0 },
            ]);
            let class = Class::ALL[class];
            let device = &mut d.devices[0];
            let bytes = |d: &sl_hunt::device::HuntDevice| {
                let storage = d.log().storage();
                let (start, end) = (storage.start(class), storage.end(class));
                let mut held = vec![0; (end - start) as usize];
                storage.read(class, start, &mut held).unwrap();
                held
            };
            let before = bytes(device);
            let newest = device.log().front_records(class, u64::MAX).unwrap();
            let start = device.log().storage().start(class);
            let header = (newest.last().unwrap().offset - start) as usize;
            device.rot_edge(class, part, 5);
            let changed = |now: &[u8]| -> Vec<usize> {
                (0..before.len())
                    .filter(|i| before[*i] != now[*i])
                    .collect()
            };
            let (header, trailer) = (
                header..header + HEADER_LEN,
                before.len() - TRAILER_LEN..before.len(),
            );
            let (hit, other) = match part {
                Edge::Header => (header, trailer),
                Edge::Trailer => (trailer, header),
            };
            let rotted = changed(&bytes(device));
            assert_eq!(rotted.len(), 5, "{part:?} {class:?}");
            assert!(
                rotted.iter().all(|i| hit.contains(i)),
                "{part:?} {class:?}: {rotted:?}"
            );
            for at in 0..2 * before.len() as u64 {
                device.corrupt(class, at);
            }
            let rotted = changed(&bytes(device));
            assert_eq!(rotted.len(), before.len() - other.len());
            assert!(
                !rotted.iter().any(|i| other.contains(i)),
                "{part:?} {class:?}"
            );
            device.rot_edge(class, part, 8);
            assert_eq!(changed(&bytes(device)).len(), rotted.len());
        }
    }
}

#[test]
fn a_rotted_edge_is_declared() {
    for part in [Edge::Header, Edge::Trailer] {
        for class in 0..3 {
            for bits in 2..=8 {
                let rot = Op::RotEdge {
                    device: 0,
                    class,
                    part,
                    bits,
                };
                passes_everywhere(&[
                    Op::Record {
                        dev: 0,
                        seconds: 40,
                    },
                    rot,
                ]);
                let at_boot = [
                    Op::Record {
                        dev: 0,
                        seconds: 40,
                    },
                    rot,
                    Op::Reboot { dev: 0 },
                ];
                passes_everywhere(&at_boot);
            }
        }
    }
}

/// Wherever the power goes while a boot declares the time before it, the outage is told whole.
#[test]
fn a_cut_at_boot_hides_no_outage() {
    for bytes in 0..700 {
        let ops = [
            Op::Record {
                dev: 0,
                seconds: 12,
            },
            Op::JumpClock { dev: 0, ms: 60_000 },
            Op::CutAtBoot { device: 0, bytes },
            Op::Record { dev: 0, seconds: 6 },
        ];
        let mut d = after::<RefServer>(&ops);
        assert_eq!(d.devices[0].boot_id, 3, "it restarted twice");
        let snap = d.heal_step(ops.len()).unwrap();
        assert_eq!(snap.restarts[0].len(), 2);
        d.finish(ops.len(), &snap, true)
            .unwrap_or_else(|f| panic!("{bytes}: {f}"));
    }
}

/// The power goes at each byte of what one tick writes, so between two classes' blocks too. The
/// oracle knows what each class lost, and the gaps tell it.
#[test]
fn a_cut_between_two_classes_writes_hides_no_loss() {
    let mut older = [false; 3];
    for after_bytes in 0..900 {
        // The blocks opened at 7 s are sealed at 12 s, and P2's of 10 s at 15 s.
        let ops = [
            Op::Record {
                dev: 0,
                seconds: 11,
            },
            Op::PowerCut {
                dev: 0,
                after_bytes,
            },
            Op::Record { dev: 0, seconds: 9 },
        ];
        let mut d = after::<RefServer>(&ops);
        let snap = d.heal_step(ops.len()).unwrap();
        for restart in &snap.restarts[0] {
            for (older, lost) in older.iter_mut().zip(restart.lost) {
                *older |= lost.is_some_and(|from| from < restart.off.from);
            }
        }
        d.finish(ops.len(), &snap, true)
            .unwrap_or_else(|f| panic!("{after_bytes}: {f}"));
    }
    assert!(older[1] && older[2], "{older:?}: no cut fell between them");
}

/// The clock jumps while every class has values in memory, and the power goes at each byte of the
/// tick after it. What was given before the jump is judged like the rest, and the gaps tell it.
#[test]
fn a_cut_after_a_jump_of_the_clock_hides_no_loss() {
    let mut before = [false; 3];
    for after_bytes in 0..1_200 {
        let ops = [
            Op::Record {
                dev: 0,
                seconds: 11,
            },
            Op::JumpClock { dev: 0, ms: 60_000 },
            Op::PowerCut {
                dev: 0,
                after_bytes,
            },
            Op::Record { dev: 0, seconds: 1 },
            Op::Reboot { dev: 0 },
        ];
        let mut d = after::<RefServer>(&ops);
        let snap = d.heal_step(ops.len()).unwrap();
        for restart in &snap.restarts[0] {
            for (before, lost) in before.iter_mut().zip(restart.lost) {
                *before |= lost.is_some_and(|(boot, ms)| boot == 1 && ms <= 11_000);
            }
        }
        d.finish(ops.len(), &snap, true)
            .unwrap_or_else(|f| panic!("{after_bytes}: {f}"));
    }
    assert_eq!(before, [true; 3], "no cut lost what came before the jump");
}

/// The classes the last messages sent to the device give credit for.
fn credited(sent: &[Sent]) -> Vec<u32> {
    sent.iter()
        .filter_map(|s| match s {
            Sent::Msg(bytes) => Envelope::decode(bytes.as_slice()).unwrap().body,
            Sent::Close => None,
        })
        .filter_map(|body| match body {
            Body::Credit(c) => Some(c.class),
            _ => None,
        })
        .collect()
}

/// Damaged frames fill the quarantine of every class, so a new session gets no credit; what the
/// operator releases gets it, a class at a time.
fn a_release_gives_the_credit_back<S: NewServer>() {
    let mut ops = vec![Op::Connect { dev: 0 }, Op::Pump { dev: 0 }];
    // Each round damages the next frame of each class: P0's goes first, and is taken, then P1's.
    for _ in 0..40 {
        ops.push(Op::Record {
            dev: 0,
            seconds: 90,
        });
        for _ in 0..3 {
            ops.push(Op::DamageFrame {
                device: 0,
                how: FrameDamage::Signature,
            });
            ops.push(Op::Deliver {
                dev: 0,
                dir: Dir::Up,
                n: 1,
            });
        }
        ops.push(Op::Pump { dev: 0 });
    }
    let mut d = after::<S>(&ops);
    let id = d.devices[0].device_id;
    for class in Class::ALL {
        assert!(d.server.quarantined(&id, class) > 0, "{class:?}");
    }
    let at = d.transcripts()[0].len();
    d.apply(&Op::Connect { dev: 0 });
    d.apply(&Op::Pump { dev: 0 });
    assert_eq!(credited(&d.transcripts()[0][at..]), [0u32; 0]);
    let at = d.transcripts()[0].len();
    for class in 0..3 {
        d.apply(&Op::ReleaseQuarantine { device: 0, class });
        assert_eq!(d.server.quarantined(&id, Class::ALL[usize::from(class)]), 0);
    }
    assert_eq!(credited(&d.transcripts()[0][at..]), [0, 1, 2]);
    passes_everywhere(&ops);
    ops.extend([Op::Connect { dev: 0 }, Op::Pump { dev: 0 }]);
    ops.extend((0..3).map(|class| Op::ReleaseQuarantine { device: 0, class }));
    ops.extend([
        Op::Backup,
        Op::Record {
            dev: 0,
            seconds: 90,
        },
        Op::Pump { dev: 0 },
        Op::Restore,
    ]);
    passes_everywhere(&ops);
}

#[test]
fn a_release_gives_the_credit_back_on_each_server() {
    a_release_gives_the_credit_back::<RefServer>();
    a_release_gives_the_credit_back::<SimGateway>();
}

/// A device that speaks only the old protocol may update and nothing else: the server takes no
/// data until it speaks the new one.
fn an_old_protocol_sends_no_data<S: NewServer>() {
    let old = [
        Op::Record {
            dev: 0,
            seconds: 12,
        },
        Op::Flush { dev: 0 },
        Op::OldProtocol {
            device: 0,
            on: true,
        },
        Op::Connect { dev: 0 },
        Op::Pump { dev: 0 },
        Op::Backup,
        Op::Record {
            dev: 0,
            seconds: 90,
        },
        Op::Pump { dev: 0 },
    ];
    let mut d = after::<S>(&old);
    let id = d.devices[0].device_id;
    assert_eq!(d.devices[0].phase(), Phase::UpdateOnly);
    let sent = d.transcripts()[0].iter().filter_map(|s| match s {
        Sent::Msg(bytes) => Envelope::decode(bytes.as_slice()).unwrap().body,
        Sent::Close => panic!("the server closed the session"),
    });
    let names: Vec<_> = sent.map(|b| matches!(b, Body::UpdateRequired(_))).collect();
    assert!(names.contains(&true));
    for class in Class::ALL {
        assert!(d.server.stored(&id, class).is_empty());
    }
    d.apply(&Op::OldProtocol {
        device: 0,
        on: false,
    });
    d.apply(&Op::Connect { dev: 0 });
    d.apply(&Op::Pump { dev: 0 });
    assert!(!d.server.stored(&id, Class::P0).is_empty());
    // After the heal everything is delivered, whether or not the op ended it.
    passes_everywhere(&old);
}

#[test]
fn an_old_protocol_sends_no_data_on_each_server() {
    an_old_protocol_sends_no_data::<RefServer>();
    an_old_protocol_sends_no_data::<SimGateway>();
}

/// A server that sets aside every P2 frame, though nobody damaged them, and keeps it as it came.
struct SetsAside {
    inner: SimGateway,
    spoilt: HashSet<Vec<u8>>,
}

/// The signature ends the frame.
fn flip_signature(frame: &mut [u8]) {
    *frame.last_mut().expect("a frame has bytes") ^= 0x80;
}

impl SetsAside {
    /// The frame as the inner server must refuse it, if its message arrived whole.
    fn spoil(&mut self, mut f: Frame) -> Frame {
        if f.frame.is_empty() || f.clone().with_check().check != f.check {
            return f;
        }
        flip_signature(&mut f.frame);
        self.spoilt.insert(f.frame.clone());
        f.with_check()
    }
}

impl ProtocolServer for SetsAside {
    fn register(&mut self, device: DeviceKey, reg: Registration) {
        ProtocolServer::register(&mut self.inner, device, reg)
    }
    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) {
        ProtocolServer::set_state(&mut self.inner, device, state)
    }
    fn set_clock(&mut self, now_ms: u64) {
        ProtocolServer::set_clock(&mut self.inner, now_ms)
    }
    fn connect(&mut self, binding: [u8; 32]) -> SessionId {
        ProtocolServer::connect(&mut self.inner, binding)
    }
    fn disconnect(&mut self, sid: SessionId) {
        ProtocolServer::disconnect(&mut self.inner, sid)
    }
    fn on_message(&mut self, sid: SessionId, msg: Envelope) -> Reply {
        let msg = match msg.body {
            Some(Body::Frame(f)) if f.class == Class::P2 as u32 => {
                Envelope::of(Body::Frame(self.spoil(f)))
            }
            body => Envelope { body },
        };
        ProtocolServer::on_message(&mut self.inner, sid, msg)
    }
    fn advance_backup(&mut self) -> Vec<(SessionId, Envelope)> {
        ProtocolServer::advance_backup(&mut self.inner)
    }
    fn restore_from_backup(&mut self) {
        ProtocolServer::restore_from_backup(&mut self.inner)
    }
    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]> {
        ProtocolServer::stored(&self.inner, device, class)
    }
    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        ProtocolServer::quarantined(&self.inner, device, class)
    }
    fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow> {
        let mut rows = ProtocolServer::frames(&self.inner, device, class);
        for row in &mut rows {
            if self.spoilt.contains(&row.frame) {
                flip_signature(&mut row.frame);
            }
        }
        rows
    }
    fn release_quarantined(
        &mut self,
        device: &DeviceKey,
        class: Class,
    ) -> Vec<(SessionId, Envelope)> {
        ProtocolServer::release_quarantined(&mut self.inner, device, class)
    }
    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        ProtocolServer::committed_next(&self.inner, device, class)
    }
    fn epoch(&self, device: &DeviceKey) -> Option<[u8; 16]> {
        ProtocolServer::epoch(&self.inner, device)
    }
    fn alerts(&self) -> &[Alert] {
        ProtocolServer::alerts(&self.inner)
    }
    fn skipped(&self) -> u64 {
        ProtocolServer::skipped(&self.inner)
    }
    fn arrivals(&self) -> &[(DeviceKey, Class)] {
        ProtocolServer::arrivals(&self.inner)
    }
    fn inject(&mut self, fault: Fault) -> bool {
        ProtocolServer::inject(&mut self.inner, fault)
    }
    fn tick(&mut self) {
        ProtocolServer::tick(&mut self.inner)
    }
    fn quiesce(&mut self) {
        ProtocolServer::quiesce(&mut self.inner)
    }
    fn take_deferred(&mut self) -> Vec<Deferred> {
        ProtocolServer::take_deferred(&mut self.inner)
    }
    fn publish(&mut self, signed: &[u8], body: &[u8]) {
        ProtocolServer::publish(&mut self.inner, signed, body)
    }
    fn set_fleet(&mut self, kind: ArtifactKind, hardware_id: &str, version: Option<u32>) {
        ProtocolServer::set_fleet(&mut self.inner, kind, hardware_id, version)
    }
    fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) {
        ProtocolServer::set_device_artifact(&mut self.inner, device, kind, version)
    }
    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
        ProtocolServer::reports(&self.inner, device)
    }
}

/// Run a scenario on `SetsAside`: how many frames it set aside, and what the oracle said.
fn on_sets_aside(s: &Scenario) -> (usize, Result<(), Failure>) {
    let server = SetsAside {
        inner: server_for(s.profile),
        spoilt: HashSet::new(),
    };
    let mut d = Driver::with_server(server, s.devices, s.capacity, s.zstd);
    d.expect(s);
    let result = (|| {
        for (i, op) in s.ops.iter().enumerate() {
            d.op_step(i, op)?;
        }
        let snap = d.heal_step(s.ops.len())?;
        d.finish(s.ops.len(), &snap, sl_hunt::driver::quiet(s))
    })();
    (d.server.spoilt.len(), result)
}

/// What `DamageFrame` damaged counts as delivered from quarantine. That must not hide a server
/// that quarantines what nobody damaged, in the very profiles the op runs in. Left out are the
/// ops that can excuse a block: rot, after which the device itself declares the loss, and what
/// changes the epoch, after which a row may be an old frame played again. The log is large, for
/// eviction is declared too.
#[test]
fn a_server_that_quarantines_good_frames_is_caught_where_frames_are_damaged() {
    let opts = GenOptions {
        without: ["Corrupt", "RotEdge", "Restore", "CloneDevice"]
            .map(String::from)
            .to_vec(),
        capacity: Some(64 << 20),
        ..GenOptions::default()
    };
    for profile in [Profile::Byzantine, Profile::Storage, Profile::Everything] {
        let mut caught = 0;
        for seed in 0..12 {
            let s = generate(profile, seed, &opts);
            let (set_aside, result) = on_sets_aside(&s);
            if set_aside == 0 {
                continue;
            }
            let Err(f) = result else {
                panic!("{profile:?} seed {seed}: {set_aside} good frames set aside unseen");
            };
            assert!(
                matches!(
                    f.invariant,
                    Invariant::Undelivered | Invariant::PrematureTrim | Invariant::SilentLoss
                ),
                "{profile:?} seed {seed}: {f}"
            );
            let damages = s.ops.iter().any(|op| matches!(op, Op::DamageFrame { .. }));
            caught += u32::from(damages);
        }
        assert!(
            caught >= 6,
            "{profile:?}: caught in {caught} seeds that damage frames"
        );
    }
}

/// A block the driver damaged on its way arrived in its turn, and is stored only when the device
/// uploads it again in the next epoch: after a block that has rotted since.
#[test]
fn a_damaged_block_uploaded_again_may_be_stored_late_and_no_other() {
    let (a, b, c) = (rec(0, 2, 1), rec(2, 3, 2), rec(5, 1, 3));
    let mut s = snap(&[a, b, c]);
    let mut store = |order: &[SealRec], again: &[SealRec]| {
        let class0 = order.iter().map(SealRec::key).collect();
        s.stored.insert(DEV, [class0, Vec::new(), Vec::new()]);
        let again = again.iter().map(SealRec::key).collect();
        let sets = [again, HashSet::new(), HashSet::new()];
        s.damaged_before.insert(DEV, sets);
        observed(&s)
    };
    assert_eq!(store(&[b, a, c], &[]), Some(Invariant::OutOfOrder));
    assert_eq!(store(&[b, a, c], &[a]), None);
    assert_eq!(
        store(&[c, a, b], &[a]),
        Some(Invariant::OutOfOrder),
        "the others are still judged, on either side of it"
    );
}

/// A block that read wrong for a while is declared lost and passed. It reads again after a
/// restart, and is uploaded in its place in the next epoch: after a later one. No other may be.
#[test]
fn a_block_that_read_wrong_for_a_while_may_be_stored_late_and_no_other() {
    use sl_hunt::op::{Dir::*, FrameDamage::*, Op::*};
    let (a, b, c) = (rec(0, 2, 1), rec(2, 3, 2), rec(5, 1, 3));
    let mut late = snap(&[a, b, c]);
    let order = [b, a, c].map(|r| r.key()).to_vec();
    late.stored.insert(DEV, [order, Vec::new(), Vec::new()]);
    assert_eq!(observed(&late), Some(Invariant::OutOfOrder));
    for (hit, seen) in [(a, None), (c, Some(Invariant::OutOfOrder))] {
        let sets = [HashSet::from([hit.key()]), HashSet::new(), HashSet::new()];
        late.misread.insert(DEV, sets);
        assert_eq!(observed(&late), seen);
    }

    let s = Scenario {
        profile: Profile::Storage,
        devices: 1,
        capacity: 64 << 20,
        zstd: false,
        ops: vec![
            Record {
                dev: 0,
                seconds: 18,
            },
            DamageFrame {
                device: 0,
                how: OuterChain,
            },
            Connect { dev: 0 },
            Misread {
                device: 0,
                class: 2,
                at: 0,
            },
            Pump { dev: 0 },
            Record { dev: 0, seconds: 9 },
            Deliver {
                dev: 0,
                dir: Up,
                n: 1,
            },
            Reboot { dev: 0 },
        ],
    };
    for target in [Target::Ref, Target::Gateway] {
        run_on(&s, target).unwrap();
    }
}

/// `Misread` lasts until the device restarts, `Corrupt` for ever, and neither undoes the other.
#[test]
fn a_misread_ends_with_the_next_restart() {
    use sl_hunt::device::HuntDevice;
    let class = Class::P0;
    let mut d = HuntDevice::new(0, 64 << 20, false);
    d.record(29);
    let reads = |d: &HuntDevice| d.log().read_all(class).unwrap().len();
    let all = reads(&d);
    let second = d.log().read_all(class).unwrap()[1].offset;
    d.misread(class, second + 4);
    d.misread(class, second + 4);
    assert_eq!(reads(&d), all - 1);
    assert_eq!(d.misread_blocks()[class.index()].len(), 1);

    // Not in what a clone copies either: it starts over the same bytes.
    let twin = d.clone_device(1);
    assert!(reads(&twin) >= all);
    d.reboot();
    assert!(reads(&d) >= all);
    assert_eq!(d.log().read_all(class).unwrap()[1].offset, second);

    // Rot beside it stays: two bytes, as `open` repairs one.
    d.misread(class, second + 4);
    d.corrupt(class, second + 4);
    d.corrupt(class, second + 6);
    d.reboot();
    let first = |d: &HuntDevice| d.log().read_all(class).unwrap()[1].offset;
    assert_ne!(first(&d), second);
    d.reboot();
    assert_ne!(first(&d), second);
}

/// The same in a scenario: the first frame is damaged and quarantined, the second block rots
/// before it is sent and the third is stored, then rots and has the epoch retired.
#[test]
fn a_damaged_block_is_uploaded_again_after_a_later_one() {
    use sl_hunt::op::{Edge::*, FrameDamage::*, Op::*};
    let s = Scenario {
        profile: Profile::Everything,
        devices: 1,
        capacity: 64 * 1024 * 1024,
        zstd: false,
        ops: vec![
            DamageFrame {
                device: 0,
                how: Codec,
            },
            Record { dev: 0, seconds: 1 },
            Record {
                dev: 0,
                seconds: 11,
            },
            RotEdge {
                device: 0,
                class: 0,
                part: Header,
                bits: 2,
            },
            Record { dev: 0, seconds: 6 },
            Connect { dev: 0 },
            Pump { dev: 0 },
            RotEdge {
                device: 0,
                class: 0,
                part: Header,
                bits: 2,
            },
        ],
    };
    for target in [Target::Ref, Target::Gateway] {
        run_on(&s, target).unwrap();
    }
}
