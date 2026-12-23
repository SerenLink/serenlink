//! What becomes of a frame, on the reference server and on the gateway: the table of spec 5.3 and
//! its notes, and what a frame costs. The frames are built by hand, so that each test can lie in
//! any field.
mod common;

use common::{
    DEVICE, START, credited_classes, credits, handshake, junk, send, server_with, signer,
    welcome_of,
};
use sl_proto::auth::Signer as _;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::{ChainHash, MAX_FRAME_BYTES};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::signed::{Kind, open_one, seal_one};
use sl_proto::value::Value;
use sl_proto::wire::{Body, DeviceState, Envelope, Frame};
use sl_server_core::check::QuarantineReason;
use sl_server_core::store::{FrameRow, FrameStatus};
use sl_server_core::test_identity::{SealAs, frame_of};
use sl_sim::refserver::{Alert, Reply, SessionId};
use sl_sim::server::NewServer;
use sl_sim::world::World;

const GRANT: u64 = 64 * 1024;
/// What the smallest frame costs of its class's credit (spec 5.3).
const LEAST: u64 = 4_096;
/// Records in each block of `Rig::block`.
const RECORDS: u64 = 3;

/// A device with the test key and its session, sending P1.
struct Rig<S> {
    server: S,
    sid: SessionId,
    epoch: [u8; 16],
    /// What the server sent after the last Auth.
    welcome: Vec<Envelope>,
}

impl<S: NewServer> Rig<S> {
    fn active() -> Self {
        Self::in_state(DeviceState::Active)
    }

    fn in_state(state: DeviceState) -> Self {
        let mut rig = Self {
            server: server_with(state, GRANT),
            sid: 0,
            epoch: [0; 16],
            welcome: Vec::new(),
        };
        rig.connect(&[], [0; 3]);
        rig
    }

    fn connect(&mut self, epoch: &[u8], next_seq: [u64; 3]) {
        (self.sid, self.welcome) = handshake(&mut self.server, epoch, next_seq);
        self.epoch = welcome_of(&self.welcome).epoch.try_into().unwrap();
    }

    /// A new session of a device that has written everything the server holds.
    fn reconnect(&mut self) {
        let epoch = self.epoch;
        let next = Class::ALL.map(|class| self.server.committed_next(&DEVICE, class));
        self.connect(&epoch, next);
    }

    /// Block `k` of the device's P1 log: `RECORDS` records, from sequence `RECORDS * k` on.
    fn block(k: u64) -> Block {
        let mut block = Block::new(1, 1, 0);
        for i in 0..RECORDS {
            block.push_sample(1, None, i, Value::I64((RECORDS * k + i) as i64));
        }
        block
    }

    fn chain_before(&self, k: u64) -> ChainHash {
        if k == 0 {
            return START;
        }
        self.frame(0, k).chain_after.try_into().unwrap()
    }

    /// Blocks `first` to `first + count` as one frame, sent with the cursor at its start.
    fn frame(&self, first: u64, count: u64) -> Frame {
        self.sealed(DEVICE, self.epoch, self.chain_before(first), first, count)
    }

    fn sealed(
        &self,
        device: [u8; 16],
        epoch: [u8; 16],
        chain_before: ChainHash,
        first: u64,
        count: u64,
    ) -> Frame {
        let seal_as = SealAs {
            device,
            epoch,
            class: Class::P1,
            first_seq: RECORDS * first,
            chain_before,
        };
        let blocks: Vec<Block> = (first..first + count).map(Self::block).collect();
        frame_of(&signer(), &seal_as, &blocks)
    }

    /// `len` bytes that are not a frame, next in line.
    fn unsigned_frame_of(&self, len: usize) -> Frame {
        junk(Class::P1, self.committed(), len)
    }

    fn send(&mut self, frame: Frame) -> Reply {
        send(&mut self.server, self.sid, frame)
    }

    fn committed(&self) -> u64 {
        self.server.committed_next(&DEVICE, Class::P1)
    }

    fn frames(&self) -> Vec<FrameRow> {
        self.server.frames(&DEVICE, Class::P1)
    }

    fn stored(&self) -> usize {
        self.server.stored(&DEVICE, Class::P1).len()
    }

    fn alerts(&self) -> &[Alert] {
        self.server.alerts()
    }

    fn credited_classes(&self) -> Vec<Class> {
        let classes = credited_classes(&self.welcome).into_iter();
        classes.map(|c| Class::from_u32(c).unwrap()).collect()
    }

    fn release(&mut self) -> Vec<Envelope> {
        let released = self.server.release_quarantined(&DEVICE, Class::P1);
        let sid = self.sid;
        assert!(released.iter().all(|(to, _)| *to == sid));
        released.into_iter().map(|(_, msg)| msg).collect()
    }

    /// Send `bad`, which the server cannot believe: it is kept as it came for `reason`, with one
    /// alert, the mark moves past it, and its whole cost comes back.
    fn quarantines(&mut self, bad: Frame, reason: QuarantineReason) {
        let class = Class::from_u32(bad.class).unwrap();
        let reply = self.send(bad.clone());
        assert_eq!(kinds(&reply), ["Ack", "Credit"], "{reason:?}");
        assert_eq!(credit(&reply), charge(&bad));
        let frames = self.server.frames(&DEVICE, class);
        let kept = frames.last().unwrap();
        assert_eq!(kept.status, FrameStatus::Quarantined(reason));
        assert_eq!(kept.frame, bad.frame);
        assert_eq!(
            (kept.first_seq, kept.end_seq, kept.cursor_seq),
            (bad.first_seq, bad.end_seq, bad.cursor_seq.unwrap())
        );
        let alert = Alert::Quarantined(DEVICE, class, bad.first_seq, reason);
        assert_eq!(self.alerts().last(), Some(&alert));
        assert_eq!(self.server.committed_next(&DEVICE, class), bad.end_seq);
    }
}

/// What a frame costs of its class's credit.
fn charge(f: &Frame) -> u64 {
    (f.frame.len() as u64).max(LEAST)
}

fn kinds(reply: &Reply) -> Vec<&'static str> {
    let kind = |msg: &Envelope| match &msg.body {
        Some(Body::Ack(_)) => "Ack",
        Some(Body::Credit(_)) => "Credit",
        other => panic!("{other:?}"),
    };
    reply.out.iter().map(kind).collect()
}

/// The bytes of the reply's one Credit, which is P1's or that of the frame's class.
fn credit(reply: &Reply) -> u64 {
    match credits(&reply.out)[..] {
        [(_, bytes)] => bytes,
        ref other => panic!("{other:?}"),
    }
}

fn credit_of(out: &[Envelope], class: Class) -> u64 {
    let of_class = credits(out).into_iter().filter(|(c, _)| *c == class as u32);
    of_class.map(|(_, bytes)| bytes).sum()
}

fn a_frame_is_stored_acknowledged_and_its_credit_returned<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let f = r.frame(0, 2);
    let cost = charge(&f);
    let reply = r.send(f);
    assert_eq!(r.committed(), 6);
    assert_eq!(kinds(&reply), ["Ack", "Credit"]);
    assert_eq!(credit(&reply), cost, "all it cost, as the device counts it");
    assert_eq!(r.stored(), 2);
}

fn a_malformed_frame_closes_and_leaves_no_trace<S: NewServer>() {
    let lies: [fn(&mut Frame); 9] = [
        |f| f.class = 3,
        |f| f.check.clear(),
        |f| f.cursor_seq = None,
        |f| f.chain_after.pop().map(|_| ()).unwrap(),
        |f| f.end_seq = f.first_seq,
        |f| f.end_seq = f.first_seq + 65_537,
        |f| f.frame = vec![0; MAX_FRAME_BYTES + 1],
        |f| f.first_seq = f.end_seq + 1,
        |f| f.check.truncate(4),
    ];
    for (i, lie) in lies.into_iter().enumerate() {
        let mut r = Rig::<S>::active();
        let mut f = r.frame(0, 1);
        lie(&mut f);
        if f.check.len() == 8 {
            f = f.with_check();
        }
        let reply = r.send(f);
        assert!(reply.close && reply.out.is_empty(), "lie {i}");
        assert_eq!((r.committed(), r.alerts().len()), (0, 0), "lie {i}");
    }
}

fn damage_in_transit_closes_without_an_ack<S: NewServer>() {
    let mut r = Rig::<S>::active();
    r.send(r.frame(0, 1));
    let good = r.frame(1, 1);
    let mut bad = good.clone();
    let middle = bad.frame.len() / 2;
    bad.frame[middle] ^= 1;

    let reply = r.send(bad);
    assert!(reply.close && reply.out.is_empty(), "no Ack");
    assert_eq!((r.committed(), r.frames().len()), (3, 1), "nothing is kept");
    assert_eq!(r.alerts(), [Alert::Damaged(DEVICE, Class::P1, 3)]);
    assert!(r.send(good.clone()).close, "the session is over");

    // The next Welcome still points at the frame, and the copy the device holds is taken.
    let epoch = r.epoch;
    r.connect(&epoch, [0, 6, 0]);
    assert_eq!(r.epoch, epoch);
    assert_eq!(welcome_of(&r.welcome).marks[1].committed_next, 3);
    assert!(!r.send(good).close);
    assert_eq!((r.committed(), r.stored()), (6, 2));
}

fn a_frame_without_credit_closes<S: NewServer>() {
    // A device on hold is granted nothing for P1.
    let mut r = Rig::<S>::in_state(DeviceState::Hold);
    assert_eq!(r.credited_classes(), [Class::P0]);
    let reply = r.send(r.frame(0, 1));
    assert!(reply.close && reply.out.is_empty());
    assert_eq!((r.committed(), r.frames().len()), (0, 0));
}

fn a_frame_that_overtook_another_closes<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let reply = r.send(r.frame(1, 1));
    assert!(reply.close && reply.out.is_empty(), "its cursor is at 3");
    assert_eq!((r.committed(), r.frames().len()), (0, 0));
    assert_eq!(r.alerts(), [Alert::OutOfOrder(DEVICE, Class::P1, 3)]);
}

fn a_jump_with_the_right_cursor_is_stored<S: NewServer>() {
    let mut r = Rig::<S>::active();
    r.send(r.frame(0, 1));
    // Blocks 1 to 4 are gone from the device, which says that its cursor stood at the mark.
    let mut jump = r.frame(5, 1);
    jump.cursor_seq = Some(3);
    assert!(!r.send(jump.with_check()).close);
    assert_eq!((r.committed(), r.stored()), (18, 2));
    assert!(
        !r.send(r.frame(6, 1)).close,
        "and the chain goes on from it"
    );
    assert!(r.alerts().is_empty());
}

fn a_resend_is_acknowledged_and_not_stored_twice<S: NewServer>() {
    let mut r = Rig::<S>::active();
    r.send(r.frame(0, 1));
    r.send(r.frame(1, 1));
    for k in [0, 1] {
        let resend = r.frame(k, 1);
        let cost = charge(&resend);
        let reply = r.send(resend);
        assert_eq!(kinds(&reply), ["Ack", "Credit"]);
        assert_eq!(credit(&reply), cost, "it cost what any frame costs");
        assert_eq!(common::ack_of(&reply), (6, 0));
    }
    assert_eq!((r.stored(), r.frames().len()), (2, 2));
    assert!(r.alerts().is_empty());
}

fn a_resend_grouped_differently_is_not_a_conflict<S: NewServer>() {
    let mut r = Rig::<S>::active();
    r.send(r.frame(0, 5));
    // It ends below the mark, where the server has no chain to compare.
    assert_eq!(common::ack_of(&r.send(r.frame(0, 3))), (15, 0));
    // This one ends at the mark, on the same chain.
    assert_eq!(common::ack_of(&r.send(r.frame(3, 2))), (15, 0));
    assert_eq!((r.stored(), r.frames().len()), (5, 1));
    assert!(r.alerts().is_empty());
}

/// `frame` contradicts what the server holds: the session closes with an alert that names it, and
/// the next one starts a fresh epoch.
fn conflicts<S: NewServer>(r: &mut Rig<S>, frame: Frame) {
    let first_seq = frame.first_seq;
    let (epoch, mark, kept) = (r.epoch, r.committed(), r.frames().len());
    let reply = r.send(frame);
    assert!(reply.close && reply.out.is_empty());
    assert_eq!((r.committed(), r.frames().len()), (mark, kept));
    let alert = Alert::HashConflict(DEVICE, Class::P1, first_seq);
    assert_eq!(r.alerts().last(), Some(&alert));
    r.reconnect();
    assert_ne!(r.epoch, epoch);
    assert_eq!(welcome_of(&r.welcome).marks[1].committed_next, 0);
}

fn a_resend_ending_at_the_mark_with_another_chain_is_a_conflict<S: NewServer>() {
    let mut r = Rig::<S>::active();
    r.send(r.frame(0, 2));
    let other = r.sealed(DEVICE, r.epoch, [0x55; 32], 1, 1);
    conflicts(&mut r, other);
}

fn a_frame_across_the_mark_is_a_conflict<S: NewServer>() {
    let mut r = Rig::<S>::active();
    r.send(r.frame(0, 2));
    let mut across = r.frame(1, 2);
    across.cursor_seq = Some(6);
    conflicts(&mut r, across.with_check());
}

fn a_continuation_that_does_not_chain_is_a_conflict<S: NewServer>() {
    let mut r = Rig::<S>::active();
    r.send(r.frame(0, 1));
    let other = r.sealed(DEVICE, r.epoch, [0x55; 32], 1, 1);
    conflicts(&mut r, other);
}

fn a_frame_that_cannot_be_opened_is_kept_as_it_came_and_the_next_one_follows<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let mut bad = r.frame(0, 1);
    *bad.frame.last_mut().unwrap() ^= 1; // the signature; the check is taken over it as it is
    let bad = bad.with_check();
    let reply = r.send(bad.clone());
    assert_eq!(kinds(&reply), ["Ack", "Credit"]);
    let kept = &r.frames()[0];
    assert_eq!(kept.frame, bad.frame);
    assert!(matches!(
        kept.status,
        FrameStatus::Quarantined(QuarantineReason::Refused(Refusal::BadSignature))
    ));
    assert!(!r.send(r.frame(1, 1)).close, "its outer chain was right");
    assert_eq!(r.committed(), 6);
}

fn each_outer_field_that_disagrees_with_the_header_is_quarantined<S: NewServer>() {
    let lies: [fn(&mut Frame); 4] = [
        |f| f.class = Class::P2 as u32,
        |f| f.first_seq += 1,
        |f| f.end_seq += 1,
        |f| f.chain_after[0] ^= 1,
    ];
    for lie in lies {
        let mut r = Rig::<S>::active();
        let mut f = r.frame(0, 1);
        lie(&mut f);
        r.quarantines(f.with_check(), QuarantineReason::OuterMismatch);
        assert_eq!(r.stored(), 0);
    }
}

fn a_frame_of_another_device_or_epoch_is_quarantined<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let other = r.sealed([9; 16], r.epoch, START, 0, 1);
    r.quarantines(other, QuarantineReason::WrongDevice);
    let other = r.sealed(DEVICE, [9; 16], r.chain_before(1), 1, 1);
    r.quarantines(other, QuarantineReason::WrongEpoch);
    assert_eq!(r.stored(), 0);
    assert!(!r.send(r.frame(2, 1)).close);
    assert_eq!(r.stored(), 1);
}

fn an_unknown_codec_is_quarantined<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let mut f = r.frame(0, 1);
    let public = signer().public_key();
    let mut payload = open_one(&f.frame, Kind::Frame, MAX_FRAME_BYTES, &public).unwrap();
    // Field 8, the compression, holds 0. Field 9, the list of boots, follows it.
    let at = payload
        .windows(4)
        .position(|w| w == [0x08, 0x00, 0x09, 0x81])
        .unwrap();
    payload[at + 1] = 7;
    f.frame = seal_one(Kind::Frame, payload, &signer());
    let reason = QuarantineReason::Refused(Refusal::Unsupported);
    r.quarantines(f.with_check(), reason);
}

fn a_quarantined_frame_with_a_wrong_chain_brings_a_fresh_epoch_at_the_next<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let mut bad = r.frame(0, 1);
    bad.chain_after = vec![0x55; 32];
    r.quarantines(bad.with_check(), QuarantineReason::OuterMismatch);
    let next = r.frame(1, 1);
    conflicts(&mut r, next);
}

fn a_full_quarantine_costs_the_class_its_credit_and_nothing_else<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let mut credits = 0;
    while credits < 200 {
        let reply = r.send(r.unsigned_frame_of(200 * 1024));
        assert!(!reply.close, "covered by credit, so it is kept");
        if !kinds(&reply).contains(&"Credit") {
            break;
        }
        credits += 1;
    }
    assert!(
        (30..45).contains(&credits),
        "8 MiB of 200 KiB frames: {credits}"
    );
    r.reconnect();
    assert_eq!(
        r.credited_classes(),
        [Class::P0, Class::P2],
        "P1 is full; the others go on"
    );
    let released = r.release();
    assert_eq!(
        credit_of(&released, Class::P1),
        GRANT,
        "what the session was not granted"
    );
    assert!(r.frames().is_empty(), "no frame of it was stored");
    assert!(r.release().is_empty(), "it is given once");
    let last = r.committed();
    assert!(!r.send(r.unsigned_frame_of(10)).close);
    assert_eq!(r.committed(), last + 1);
}

fn a_small_frame_costs_the_least_and_a_large_one_its_length<S: NewServer>() {
    let mut r = Rig::<S>::active();
    let small = r.frame(0, 1);
    assert!((small.frame.len() as u64) < LEAST);
    assert_eq!(credit(&r.send(small)), LEAST);
    for (len, cost) in [
        (4_095, 4_096),
        (4_096, 4_096),
        (4_097, 4_097),
        (200_000, 200_000),
    ] {
        let reply = r.send(r.unsigned_frame_of(len));
        assert_eq!(credit(&reply), cost, "{len} bytes");
    }
}

fn what_small_frames_are_charged_is_what_a_release_gives_back<S: NewServer>() {
    // Fill the quarantine until a small frame more leaves no room for a whole one: from there
    // on nothing comes back, and the class spends its grant.
    let mut r = Rig::<S>::active();
    for _ in 0..30 {
        let reply = r.send(r.unsigned_frame_of(264 * 1024));
        assert_eq!(kinds(&reply), ["Ack", "Credit"]);
    }
    let reply = r.send(r.unsigned_frame_of(8 * 1024));
    assert_eq!(
        kinds(&reply),
        ["Ack", "Credit"],
        "room for exactly one more"
    );

    let allowed = GRANT / LEAST;
    for n in 0..allowed {
        let reply = r.send(r.unsigned_frame_of(10));
        assert_eq!(kinds(&reply), ["Ack"], "small frame {n}");
    }
    let released = r.release();
    assert_eq!(credit_of(&released, Class::P1), allowed * LEAST);

    // The grant is whole again. Full once more, the same number goes and not one frame more.
    for _ in 0..30 {
        r.send(r.unsigned_frame_of(264 * 1024));
    }
    r.send(r.unsigned_frame_of(8 * 1024));
    for _ in 0..allowed {
        assert!(!r.send(r.unsigned_frame_of(10)).close);
    }
    let mark = r.committed();
    assert!(r.send(r.unsigned_frame_of(10)).close, "nothing is left");
    assert_eq!(r.committed(), mark);
}

fn no_class_stalls_over_a_day_of_small_frames<S: NewServer>() {
    // A frame per class a minute, each of them small. If a device and a server counted one of
    // them differently, even by 50 bytes, a class would run out of its grant before the day ends.
    let mut w = World::<S>::new(1, 64 << 20);
    let id = w.boats[0].device_id;
    w.connect(0);
    let sid = w.link(0);
    for turn in 1..=24 * 360 {
        w.boats[0].run(10);
        w.pump(0);
        if turn % 360 == 0 {
            w.backup();
        }
        assert_eq!(w.link(0), sid, "one session all day, turn {turn}");
        let now = w.boats[0].mono_ms;
        for class in Class::ALL {
            let oldest = w.boats[0].log_mut().unsent(class).unwrap().first().copied();
            let waits = oldest.map_or(0, |record| now - record.sealed_at_ms);
            assert!(waits < 60_000, "{class:?} waits {waits} ms, turn {turn}");
        }
    }
    for class in Class::ALL {
        let frames = w.server.frames(&id, class);
        assert!(frames.len() > 1_200, "{class:?}: {}", frames.len());
        let small = frames.iter().filter(|f| (f.frame.len() as u64) < LEAST);
        assert!(small.count() > 1_200, "{class:?}");
    }
    assert!(w.server.alerts().is_empty());
}

sl_sim::every_server! {
    a_frame_is_stored_acknowledged_and_its_credit_returned,
    a_malformed_frame_closes_and_leaves_no_trace,
    damage_in_transit_closes_without_an_ack,
    a_frame_without_credit_closes,
    a_frame_that_overtook_another_closes,
    a_jump_with_the_right_cursor_is_stored,
    a_resend_is_acknowledged_and_not_stored_twice,
    a_resend_grouped_differently_is_not_a_conflict,
    a_resend_ending_at_the_mark_with_another_chain_is_a_conflict,
    a_frame_across_the_mark_is_a_conflict,
    a_continuation_that_does_not_chain_is_a_conflict,
    a_frame_that_cannot_be_opened_is_kept_as_it_came_and_the_next_one_follows,
    each_outer_field_that_disagrees_with_the_header_is_quarantined,
    a_frame_of_another_device_or_epoch_is_quarantined,
    an_unknown_codec_is_quarantined,
    a_quarantined_frame_with_a_wrong_chain_brings_a_fresh_epoch_at_the_next,
    a_full_quarantine_costs_the_class_its_credit_and_nothing_else,
    a_small_frame_costs_the_least_and_a_large_one_its_length,
    what_small_frames_are_charged_is_what_a_release_gives_back,
    no_class_stalls_over_a_day_of_small_frames,
}
