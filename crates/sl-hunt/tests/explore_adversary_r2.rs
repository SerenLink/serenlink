//! Round 2, adversary: a hostile server against the whole device (recorder, log with rot,
//! session), driven through `HuntDevice`. Rewinds only go back (ADV-001 is known), so what is
//! left to find is the new rot / declaration machinery. The oracle: a data-bearing record that
//! leaves the log, was never sent, and is covered by no gap that was ever seen in a P0
//! record, is a loss nobody declared.
use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use sl_core::record::{HEADER_LEN, OVERHEAD};
use sl_core::storage::Storage;
use sl_hunt::device::HuntDevice;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::{ChainHash, block_hash, chain_hash, open};
use sl_proto::wire::{
    Ack, Body, Credit, DeviceState, Envelope, Mark, PROTOCOL_VERSION, Rewind, Welcome,
};
use sl_server_core::test_identity;

#[derive(Clone, Debug)]
enum Act {
    Record(u32),
    Flush,
    /// Whatever is sealed goes at the next poll.
    SendNow,
    CorruptPayload {
        class: u8,
        record: u8,
        at: u16,
    },
    CorruptAny {
        class: u8,
        at: u16,
    },
    PowerCut(u16),
    Reboot,
    Handshake {
        same_epoch: bool,
        marks: Vec<(u8, u8, u8, u8)>,
    },
    Credit {
        class: u8,
        bytes: u64,
    },
    Ack {
        class: u8,
        committed: u8,
        backed: u8,
    },
    RewindBack {
        class: u8,
        back: u8,
    },
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        6 => (1u32..40).prop_map(Act::Record),
        1 => Just(Act::Flush),
        3 => Just(Act::SendNow),
        3 => (0u8..3, any::<u8>(), any::<u16>()).prop_map(|(class, record, at)| Act::CorruptPayload { class, record, at }),
        1 => (0u8..3, any::<u16>()).prop_map(|(class, at)| Act::CorruptAny { class, at }),
        1 => (0u16..600).prop_map(Act::PowerCut),
        1 => Just(Act::Reboot),
        3 => (any::<bool>(), proptest::collection::vec((0u8..3, any::<u8>(), any::<u8>(), 0u8..3), 0..4))
            .prop_map(|(same_epoch, marks)| Act::Handshake { same_epoch, marks }),
        4 => (0u8..3, prop_oneof![Just(0u64), 1u64..20000, Just(u64::MAX)]).prop_map(|(class, bytes)| Act::Credit { class, bytes }),
        5 => (0u8..3, any::<u8>(), any::<u8>()).prop_map(|(class, committed, backed)| Act::Ack { class, committed, backed }),
        2 => (0u8..3, any::<u8>()).prop_map(|(class, back)| Act::RewindBack { class, back }),
    ]
}

struct World {
    dev: HuntDevice,
    epochs: u8,
    /// (class, first_seq, end_seq, chain) of every block sent.
    sent: Vec<(usize, u64, u64, ChainHash)>,
    /// (class, first, end) of every gap ever seen in a P0 record.
    declared: Vec<(usize, u64, u64)>,
    /// (class, first_seq, count) -> data-bearing
    kind: BTreeMap<(usize, u64, u32), bool>,
    present: BTreeSet<(usize, u64, u32)>,
}

impl World {
    fn new(capacity: u64) -> Self {
        let mut w = World {
            dev: HuntDevice::new(0, capacity, false),
            epochs: 0,
            sent: Vec::new(),
            declared: Vec::new(),
            kind: Default::default(),
            present: BTreeSet::new(),
        };
        w.handshake(false, &[]);
        w
    }

    fn records(&self, class: usize) -> Vec<sl_core::log::RecordRef> {
        self.dev
            .log()
            .front_records(Class::ALL[class], u64::MAX)
            .unwrap_or_default()
    }

    fn pick(&self, class: usize, p: u8) -> u64 {
        if p == 255 {
            return u64::MAX;
        }
        let ends: Vec<u64> = self
            .sent
            .iter()
            .filter(|s| s.0 == class)
            .map(|s| s.2)
            .collect();
        if p.is_multiple_of(2) && !ends.is_empty() {
            return ends[(p as usize / 2) % ends.len()];
        }
        let mut b = vec![0u64, self.dev.log().next_seq(Class::ALL[class])];
        for f in self.records(class) {
            b.push(f.header.first_seq);
            b.push(f.header.end_seq());
        }
        b[p as usize % b.len()]
    }

    fn deliver(&mut self, body: Body) -> Vec<Envelope> {
        self.dev.receive(Envelope::of(body))
    }

    fn poll(&mut self) {
        for e in self.dev.poll() {
            if let Some(Body::Frame(f)) = e.body {
                let opened =
                    open(&f.frame, &self.dev.public_key()).expect("the device's own frame opens");
                let mut chain = opened.header.chain_before;
                for b in &opened.blocks {
                    chain = chain_hash(&chain, b.first_seq, b.count, &block_hash(&b.encoded));
                    let end = b.first_seq + u64::from(b.count);
                    self.sent.push((f.class as usize, b.first_seq, end, chain));
                }
            }
        }
    }

    fn handshake(&mut self, same_epoch: bool, marks: &[(u8, u8, u8, u8)]) {
        self.dev.disconnect();
        if self.dev.connect(sl_sim::TEST_BINDING).is_none() {
            return;
        }
        let device_id = self.dev.device_id;
        self.deliver(Body::Challenge(test_identity::challenge(
            sl_hunt::device::HOSTNAME,
            &sl_sim::TEST_BINDING,
            [1; 32],
            &device_id,
        )));
        let epoch = match (same_epoch, self.dev.log().epoch()) {
            (true, Some(e)) => e.to_vec(),
            _ => {
                self.epochs = self.epochs.wrapping_add(1);
                vec![self.epochs; 16]
            }
        };
        let marks: Vec<Mark> = marks
            .iter()
            .map(|&(class, committed, backed, chain_kind)| {
                let c = class as usize;
                let committed = self.pick(c, committed);
                let backed = self.pick(c, backed).min(committed);
                let known = self.sent.iter().find(|k| k.0 == c && k.2 == committed);
                let chain = match (chain_kind, known) {
                    (0, Some(k)) => k.3.to_vec(),
                    (2, _) => Vec::new(),
                    _ => vec![0xAB; 32],
                };
                Mark {
                    class: u32::from(class),
                    committed_next: committed,
                    backed_up_next: backed,
                    chain,
                }
            })
            .collect();
        // A hostile server takes the check over whatever it chooses to claim: the check
        // guards against damage on the way, not against the server.
        let out = self.deliver(Body::Welcome(
            Welcome {
                protocol_version: PROTOCOL_VERSION,
                state: DeviceState::Active as i32,
                server_time_ms: 0,
                epoch,
                marks,
                check: Vec::new(),
                ..Default::default()
            }
            .with_check(),
        ));
        if out.iter().any(|e| matches!(e.body, Some(Body::Resync(_)))) {
            self.epochs = self.epochs.wrapping_add(1);
            self.deliver(Body::Welcome(
                Welcome {
                    protocol_version: PROTOCOL_VERSION,
                    state: DeviceState::Active as i32,
                    server_time_ms: 0,
                    epoch: vec![self.epochs; 16],
                    marks: Vec::new(),
                    check: Vec::new(),
                    ..Default::default()
                }
                .with_check(),
            ));
        }
    }

    fn apply(&mut self, a: &Act) {
        match a {
            Act::Record(s) => self.dev.record(*s),
            Act::Flush => self.dev.flush(),
            Act::SendNow => self.dev.send_now(),
            Act::CorruptPayload { class, record, at } => {
                let c = *class as usize;
                let fr = self.records(c);
                if !fr.is_empty() {
                    let f = fr[*record as usize % fr.len()];
                    let payload_len = f.next_offset - f.offset - OVERHEAD as u64;
                    if payload_len > 0 {
                        let start = self.dev.log().storage().start(Class::ALL[c]);
                        let rel =
                            f.offset - start + HEADER_LEN as u64 + u64::from(*at) % payload_len;
                        self.check();
                        self.dev.corrupt(Class::ALL[c], rel);
                        // A byte that rotted before is not hit again (HARNESS-001): the hit
                        // moves on, and can reach the next record's header, as `CorruptAny` does.
                        self.present = (0..3)
                            .flat_map(|c| {
                                self.records(c)
                                    .into_iter()
                                    .map(move |f| (c, f.header.first_seq, f.header.count))
                            })
                            .collect();
                    }
                }
            }
            Act::CorruptAny { class, at } => {
                self.check();
                self.dev
                    .corrupt(Class::ALL[*class as usize], u64::from(*at));
                // a rotted header makes its record invisible at once: not a destruction
                self.present = (0..3)
                    .flat_map(|c| {
                        self.records(c)
                            .into_iter()
                            .map(move |f| (c, f.header.first_seq, f.header.count))
                    })
                    .collect();
            }
            Act::PowerCut(b) => self.dev.cut_power_after(u64::from(*b)),
            Act::Reboot => {
                self.dev.power_steady();
                self.dev.reboot()
            }
            Act::Handshake { same_epoch, marks } => self.handshake(*same_epoch, marks),
            Act::Credit { class, bytes } => {
                self.deliver(Body::Credit(Credit {
                    class: u32::from(*class),
                    bytes: *bytes,
                }));
            }
            Act::Ack {
                class,
                committed,
                backed,
            } => {
                let c = *class as usize;
                let (co, ba) = (self.pick(c, *committed), self.pick(c, *backed));
                self.deliver(Body::Ack(
                    Ack {
                        class: u32::from(*class),
                        committed_next: co,
                        backed_up_next: ba,
                        check: Vec::new(),
                    }
                    .with_check(),
                ));
            }
            Act::RewindBack { class, back } => {
                // never forward of the end of the last block sent
                let cursor = self
                    .sent
                    .iter()
                    .filter(|s| s.0 == *class as usize)
                    .map(|s| s.2)
                    .max()
                    .unwrap_or(0);
                self.deliver(Body::Rewind(
                    Rewind {
                        class: u32::from(*class),
                        from_seq: if std::env::var("ADV_FORWARD").is_ok() {
                            cursor + u64::from(*back)
                        } else {
                            cursor.saturating_sub(u64::from(*back))
                        },
                        check: Vec::new(),
                    }
                    .with_check(),
                ));
            }
        }
        if !self.dev.connected() {
            self.handshake(true, &[]);
        }
        self.poll();
    }

    /// The first undeclared, unsent loss, if any.
    fn check(&mut self) -> Option<String> {
        for class in Class::ALL {
            let c = class.index();
            let Ok(records) = self.dev.log().read_all(class) else {
                continue;
            };
            for f in records {
                let key = (c, f.header.first_seq, f.header.count);
                if self.kind.contains_key(&key) && class != Class::P0 {
                    continue;
                }
                if let Ok(block) = Block::decode_bounded(&f.block, f.header.count) {
                    for g in &block.gaps {
                        if g.lost_records > 0 {
                            let t = (
                                g.lost_class as usize,
                                g.lost_first_seq,
                                g.lost_first_seq + g.lost_records,
                            );
                            if !self.declared.contains(&t) {
                                self.declared.push(t);
                            }
                        }
                    }
                    self.kind
                        .insert(key, block.record_count() as usize > block.gaps.len());
                }
            }
        }
        let mut now = BTreeSet::new();
        for c in 0..3 {
            for f in self.records(c) {
                now.insert((c, f.header.first_seq, f.header.count));
            }
        }
        let mut found = None;
        for gone in self.present.difference(&now) {
            let data = self.kind.get(gone).copied().unwrap_or(true);
            let end = gone.1 + u64::from(gone.2);
            let was_sent = self
                .sent
                .iter()
                .any(|s| s.0 == gone.0 && s.1 < end && gone.1 < s.2);
            let declared = self
                .declared
                .iter()
                .any(|d| d.0 == gone.0 && d.1 <= gone.1 && end <= d.2);
            if data && !was_sent && !declared {
                found = Some(format!("{gone:?} left the log unsent and undeclared"));
            }
        }
        self.present = now;
        found
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: std::env::var("ADV_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(3000), failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn a_hostile_server_cannot_make_the_device_destroy_undeclared_data(
        cap in prop_oneof![Just(6144u64), Just(8192), Just(16384), Just(1 << 20)],
        acts in proptest::collection::vec(act(), 1..60),
    ) {
        let mut w = World::new(cap);
        for (i, a) in acts.iter().enumerate() {
            w.apply(a);
            if let Some(msg) = w.check() {
                prop_assert!(false, "{msg} after step {i}: {a:?}");
            }
        }
    }
}

/// Found while fixing ADV-003 and ADV-004, and the same two losses by another road: one bit
/// flipped in what a message says of its records instead of in the records. A `first_seq` raised
/// by a flip read as a jump the device had made, so what came behind it was acknowledged as a
/// resend and never stored. A changed `format_version` read as a format to set aside, so the
/// records were quarantined and acknowledged. The device sends a check over the whole message and
/// the server believes none that fails it. This flips bits of the second and third frame of an
/// upload in turn, every bit outside the signed bytes and one in every 32 bytes of those, with a
/// backup straight after, and nothing may be lost.
#[test]
fn adv_003_adv_004_variant_one_bit_flipped_anywhere_in_a_frame_loses_nothing() {
    use sl_hunt::driver::Driver;
    use sl_hunt::op::{Dir::*, Op::*};
    // Returns the length of the message whose bit is flipped.
    let run = |before: u32, flip: Option<usize>| {
        let up = |n| Deliver { dev: 0, dir: Up, n };
        let mut drv = Driver::new(1, 64 << 20, true);
        let mut index = 0;
        let mut step = |drv: &mut Driver, op| {
            index += 1;
            if let Err(f) = drv.op_step(index, &op) {
                panic!("{before} delivered, bit {flip:?}: {f}");
            }
        };
        step(&mut drv, Connect { dev: 0 });
        step(&mut drv, Pump { dev: 0 });
        // A live class sends once a minute, so with no answer meanwhile three frames of P0 wait on
        // the link, each with one of P1 behind it.
        for _ in 0..3 {
            step(
                &mut drv,
                Record {
                    dev: 0,
                    seconds: 61,
                },
            );
            step(&mut drv, up(0));
        }
        assert_eq!(drv.links[0].up.len(), 6);
        step(&mut drv, up(before));
        let front = drv.links[0].up.front_mut().expect("a frame waits");
        let len = front.len();
        if let Some(bit) = flip {
            front[bit / 8] ^= 1 << (bit % 8);
        }
        for op in [up(2), Backup, Pump { dev: 0 }] {
            step(&mut drv, op);
        }
        let healed = drv.heal_step(99).and_then(|_| {
            let snap = drv.snapshot();
            drv.finish(99, &snap, false)
        });
        if let Err(f) = healed {
            panic!("{before} delivered, bit {flip:?}: {f}");
        }
        len
    };
    for before in [1, 2] {
        let len = run(before, None);
        // The outer fields come before the signed bytes, but for the check, which is last.
        let signed = 64..len - 16;
        for bit in (0..8 * len).filter(|bit| !signed.contains(&(bit / 8)) || bit % 257 == 0) {
            run(before, Some(bit));
        }
    }
}

/// One session of a device against the reference server, with one bit of one message from
/// the server flipped on its way: `target` is (which message from the server, counted from
/// the first, and which bit of it). Returns the length of every message the server sent
/// before the heal, in order, and whether anything the device sealed is missing from the server at the end.
///
/// The session covers every kind of message a server sends: a Challenge and a Welcome for a
/// fresh epoch, Credits, an Ack for each frame, the Acks of a backup, an Ack whose backup mark
/// is below its commit mark (the shape of ADV-005), a reconnect whose Welcome carries such
/// marks, and a Rewind, built by hand because the reference server never sends one. Then the
/// server is restored from its backup, so anything the device trimmed that only the live
/// server held is gone from both sides, and the device heals: it seals what it has, connects,
/// uploads and backs up until nothing changes. Nothing is evicted (the store is 64 MiB) and
/// nothing rots, so every block the device ever sealed must end up on the server.
fn server_message_flip(target: Option<(usize, usize)>) -> (Vec<usize>, Option<String>) {
    use sl_hunt::driver::Driver;
    use sl_hunt::op::{Dir::*, Op::*};

    struct Run {
        drv: Driver,
        sent: usize,
        lens: Vec<usize>,
        target: Option<(usize, usize)>,
    }

    impl Run {
        /// Record, and exchange all of it without waiting for more to fill a frame.
        fn record(&mut self, seconds: u32) {
            self.drv.apply(&Record { dev: 0, seconds });
            self.drv.apply(&Flush { dev: 0 });
            self.drv.devices[0].send_now();
            self.exchange();
        }

        /// Deliver both ways, one message from the server at a time, until nothing is left
        /// to say. The targeted message has its bit flipped just before it is delivered.
        fn exchange(&mut self) {
            for _ in 0..1000 {
                self.drv.apply(&Deliver {
                    dev: 0,
                    dir: Up,
                    n: u32::MAX,
                });
                if self.drv.links[0].down.is_empty() {
                    return;
                }
                while let Some(front) = self.drv.links[0].down.front_mut() {
                    self.lens.push(front.len());
                    if let Some((k, bit)) = self.target
                        && k == self.sent
                    {
                        front[bit / 8] ^= 1 << (bit % 8);
                    }
                    self.sent += 1;
                    self.drv.apply(&Deliver {
                        dev: 0,
                        dir: Down,
                        n: 1,
                    });
                }
            }
            panic!("the exchange never went quiet");
        }
    }

    let mut run = Run {
        drv: Driver::new(1, 64 << 20, true),
        sent: 0,
        lens: Vec::new(),
        target,
    };
    let id = run.drv.devices[0].device_id;

    // A fresh epoch, and an upload acknowledged frame by frame.
    run.drv.apply(&Connect { dev: 0 });
    for _ in 0..3 {
        run.record(11);
    }
    // A backup, and its Acks.
    run.drv.apply(&Backup);
    run.exchange();
    let backed_up = run.drv.server.committed_next(&id, Class::P0);
    // More frames: their Acks have a backup mark below their commit mark.
    run.record(11);
    // A reconnect within the epoch: a Welcome whose marks are above zero and apart.
    run.drv.apply(&Connect { dev: 0 });
    run.exchange();
    // The server asks for everything since the backup again.
    if run.drv.links[0].is_open() && !run.drv.links[0].server_closed {
        let rewind = Rewind {
            class: 0,
            from_seq: backed_up,
            check: Vec::new(),
        }
        .with_check();
        use prost::Message;
        let bytes = Envelope::of(Body::Rewind(rewind)).encode_to_vec();
        run.drv.links[0].send(Down, bytes);
        run.exchange();
    }

    // Whatever only the live server held is lost; the device must still hold it.
    run.drv.devices[0].observe();
    run.drv.apply(&Restore);
    run.target = None;
    // No flip reaches a message of the heal, so those are not returned.
    let lens = std::mem::take(&mut run.lens);
    for _ in 0..4 {
        run.drv.apply(&Flush { dev: 0 });
        run.drv.apply(&Connect { dev: 0 });
        run.drv.devices[0].send_now();
        run.exchange();
        run.drv.apply(&Backup);
        run.exchange();
    }
    run.drv.devices[0].observe();

    let mut missing = None;
    for rec in &run.drv.devices[0].ledger {
        let stored = run.drv.server.stored(&id, Class::ALL[rec.class]);
        if !stored.iter().any(|b| (b.first_seq, b.hash) == rec.key()) {
            missing = Some(format!(
                "class {} seq {}..{} sealed and never stored",
                rec.class,
                rec.first_seq,
                rec.end_seq()
            ));
            break;
        }
    }
    (lens, missing)
}

/// The bits to flip in a message of `len` bytes: all of them, except within the release keys'
/// SLH-DSA signature on a Challenge's certificate. That is almost 8 KiB, and any damage to it
/// has one effect, a refused certificate, which sl-proto's tests check byte by byte: one bit in
/// every 32 bytes of it is enough here, where each flip runs a whole session.
fn flips(len: usize) -> impl Iterator<Item = usize> {
    // The signature lies between the certificate's other fields and the server's own signature.
    let sparse = 512..len.saturating_sub(128);
    (0..8 * len).filter(move |bit| !sparse.contains(&(bit / 8)) || bit % 257 == 0)
}

/// ADV-005 and the rest of its kind: one bit flipped in any message from the server. An Ack whose
/// backup mark was raised by a flip, still inside the bounds a device holds an Ack to, trimmed a
/// frame no backup held, and a restore then lost it on both sides. Welcome, Ack and Rewind now
/// carry a check over their fields, and the device acts on none that fails it. This flips every bit
/// of every message the server sends in a session that has all of them, in turn (but see `flips`),
/// and nothing may be lost. `BitFlip` reaches only some bits of a message whose length is even, so the flip is made
/// here directly.
#[test]
fn adv_005_one_bit_flipped_anywhere_in_a_server_message_loses_nothing() {
    let (lens, missing) = server_message_flip(None);
    assert_eq!(missing, None, "the session loses nothing undamaged");
    assert!(lens.len() > 20, "{} messages from the server", lens.len());
    for (k, len) in lens.iter().enumerate() {
        for bit in flips(*len) {
            if let Some(m) = server_message_flip(Some((k, bit))).1 {
                panic!(
                    "message {k} of {}, bit {bit} of {}: {m}",
                    lens.len(),
                    8 * len
                );
            }
        }
    }
}
