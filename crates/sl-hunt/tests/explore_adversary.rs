//! Ground the adversary hunter covered that held. Each property here passes; the ones that did
//! not became findings in `findings_adversary.rs`.
//!
//! - A hostile server (forged Acks, Welcomes with real, wrong or missing chains, marks inside
//!   holes or beyond the log, backward Rewinds, reconnects, fresh epochs) cannot make the device
//!   drop a record it never sent. Forward Rewinds are excluded: they are ADV-001.
//! - A hostile device cannot disturb another device's records on `RefServer`, nor make it
//!   panic or store one block twice.
//! - Any block the recorder could build encodes canonically: decode then encode gives the same
//!   bytes.
use std::collections::BTreeSet;

use proptest::prelude::*;
use sl_core::framer::Limits;
use sl_core::log::DurableLog;
use sl_core::mem_storage::MemStorage;
use sl_core::session::{Phase, Session, SessionConfig};
use sl_proto::auth::{KeySigner, Signer, auth_message};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::{ChainHash, block_hash, chain_hash, open};
use sl_proto::value::Value;
use sl_proto::wire::{
    Ack, Auth, Body, Credit, DeviceState, Envelope, Frame, Hello, Mark, PROTOCOL_VERSION, Resync,
    Rewind, Welcome,
};
use sl_server_core::test_identity::{self, SealAs, frame_of};
use sl_sim::refserver::{RefServer, SessionId};

const ID: [u8; 16] = [4; 16];
const SEED: [u8; 32] = [9; 32];
const OTHER: [u8; 16] = [7; 16];
const OTHER_SEED: [u8; 32] = [3; 32];

fn built(n: u64, salt: u64) -> Block {
    let mut b = Block::new(3, 1, 0);
    for i in 0..n {
        b.push_sample(1, None, i * 1000 + salt, Value::F64(i as f64 * 0.5));
        b.push_sample(2, None, i * 1000, Value::I64((i + salt) as i64));
    }
    b
}

fn encoded(b: &Block) -> Vec<u8> {
    let mut out = Vec::new();
    b.encode(&mut out).unwrap();
    out
}

fn config(id: [u8; 16]) -> SessionConfig {
    SessionConfig {
        device_id: id,
        hostname: "h".into(),
        hardware_id: test_identity::HARDWARE_ID.into(),
        firmware_version: 1,
        config_version: 1,
        table_version: 1,
        boot_id: 3,
        limits: Limits::default(),
        compression: Compression::None,
        max_frames_per_poll: 64,
    }
}

// ---------------------------------------------------------------- hostile server -> device

/// One thing a hostile server does. Sequence picks index into the class's record boundaries
/// (wrapping), with 255 meaning `u64::MAX`.
#[derive(Clone, Debug)]
enum Act {
    Ack {
        class: u8,
        committed: u8,
        backed: u8,
    },
    Credit {
        class: u8,
        bytes: u64,
    },
    /// Rewind to at most where the cursor stands now.
    RewindBack {
        class: u8,
        back: u8,
    },
    Reconnect {
        same_epoch: bool,
        marks: Vec<(u8, u8, u8, u8)>,
    },
    Append {
        class: u8,
        records: u8,
    },
}

fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        3 => (0u8..4, any::<u8>(), any::<u8>()).prop_map(|(class, committed, backed)| Act::Ack { class, committed, backed }),
        2 => (0u8..4, prop_oneof![Just(0u64), 1u64..5000, Just(u64::MAX)]).prop_map(|(class, bytes)| Act::Credit { class, bytes }),
        1 => (0u8..3, any::<u8>()).prop_map(|(class, back)| Act::RewindBack { class, back }),
        2 => (any::<bool>(), proptest::collection::vec((0u8..4, any::<u8>(), any::<u8>(), 0u8..4), 0..5))
            .prop_map(|(same_epoch, marks)| Act::Reconnect { same_epoch, marks }),
        2 => (0u8..3, 1u8..6).prop_map(|(class, records)| Act::Append { class, records }),
    ]
}

struct Device {
    log: DurableLog<MemStorage>,
    s: Session<KeySigner>,
    /// (class, first_seq, hash) of every block ever handed to the server.
    sent: BTreeSet<(usize, u64, ChainHash)>,
    /// (class, end_seq, chain) of every block sent: what a server can know and quote back.
    known_chains: Vec<(usize, u64, ChainHash)>,
    epochs: u8,
    salt: u64,
}

impl Device {
    fn new() -> Self {
        let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
        let mut salt = 0;
        for class in Class::ALL {
            for n in 1..4 {
                salt += 1;
                let raw = encoded(&built(n, salt));
                log.append(class, 3, 0, (2 * n) as u32, &raw).unwrap();
            }
        }
        let mut d = Device {
            log,
            s: Session::new(
                config(ID),
                KeySigner::from_seed(SEED),
                test_identity::trust(),
            ),
            sent: BTreeSet::new(),
            known_chains: Vec::new(),
            epochs: 0,
            salt,
        };
        d.reconnect(false, &[]);
        d
    }

    fn boundaries(&self, class: usize) -> Vec<u64> {
        let mut b: Vec<u64> = vec![0];
        for f in self.log.read_all(Class::ALL[class]).unwrap() {
            b.push(f.header.first_seq);
            b.push(f.end_seq());
        }
        b.push(self.log.next_seq(Class::ALL[class]));
        b.extend(
            self.known_chains
                .iter()
                .filter(|k| k.0 == class)
                .map(|k| k.1),
        );
        b
    }

    fn pick(&self, class: usize, p: u8) -> u64 {
        if p == 255 {
            return u64::MAX;
        }
        // Half the picks are ends of blocks actually sent: the marks a server can claim.
        let ends: Vec<u64> = self
            .known_chains
            .iter()
            .filter(|k| k.0 == class)
            .map(|k| k.1)
            .collect();
        if p.is_multiple_of(2) && !ends.is_empty() {
            return ends[(p as usize / 2) % ends.len()];
        }
        let b = self.boundaries(class);
        b[p as usize % b.len()]
    }

    /// Hand a message to the device; on any error it disconnects, as the shell would.
    fn deliver(&mut self, body: Body) -> Vec<Envelope> {
        match self.s.on_message(Envelope::of(body), &mut self.log) {
            Ok(out) => out,
            Err(_) => {
                self.s.on_disconnected();
                Vec::new()
            }
        }
    }

    fn reconnect(&mut self, same_epoch: bool, marks: &[(u8, u8, u8, u8)]) {
        self.s.on_disconnected();
        self.s
            .on_connected(&self.log, sl_sim::TEST_BINDING, 0)
            .unwrap();
        self.deliver(Body::Challenge(test_identity::challenge(
            "h",
            &sl_sim::TEST_BINDING,
            [1; 32],
            &ID,
        )));
        let epoch = match (same_epoch, self.log.epoch()) {
            (true, Some(e)) => e.to_vec(),
            _ => {
                self.epochs += 1;
                vec![self.epochs; 16]
            }
        };
        let marks: Vec<Mark> = marks
            .iter()
            .map(|&(class, committed, backed, chain_kind)| {
                let c = (class as usize).min(2);
                let committed = self.pick(c, committed);
                let backed = self.pick(c, backed).min(committed);
                // 0: a chain the server could know; 1: garbage; 2: none; 3: wrong length.
                let known = self
                    .known_chains
                    .iter()
                    .find(|k| k.0 == c && k.1 == committed);
                let chain = match (chain_kind, known) {
                    (0, Some(k)) => k.2.to_vec(),
                    (0, None) | (1, _) => vec![0xAB; 32],
                    (2, _) => Vec::new(),
                    _ => vec![1; 7],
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
        let welcome = Body::Welcome(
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
        );
        let out = self.deliver(welcome);
        if out.iter().any(|e| matches!(e.body, Some(Body::Resync(_)))) {
            self.epochs += 1;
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

    fn poll(&mut self) {
        // Late enough that nothing waits for company.
        let Ok(out) = self.s.poll(&mut self.log, 60_000) else {
            return;
        };
        for e in out {
            if let Some(Body::Frame(f)) = e.body {
                let class = f.class as usize;
                let opened = open(&f.frame, &KeySigner::from_seed(SEED).public_key())
                    .expect("the device's own frame opens");
                let mut chain = opened.header.chain_before;
                for b in &opened.blocks {
                    let hash = block_hash(&b.encoded);
                    chain = chain_hash(&chain, b.first_seq, b.count, &hash);
                    self.sent.insert((class, b.first_seq, hash));
                    self.known_chains
                        .push((class, b.first_seq + u64::from(b.count), chain));
                }
            }
        }
    }

    fn held(&self) -> BTreeSet<(usize, u64, ChainHash)> {
        let mut h = BTreeSet::new();
        for class in Class::ALL {
            for f in self.log.read_all(class).unwrap() {
                h.insert((class.index(), f.header.first_seq, f.header.hash));
            }
        }
        h
    }

    fn apply(&mut self, a: &Act) {
        match *a {
            Act::Ack {
                class,
                committed,
                backed,
            } => {
                let c = (class as usize).min(2);
                let committed = self.pick(c, committed);
                let backed = self.pick(c, backed);
                self.deliver(Body::Ack(
                    Ack {
                        class: u32::from(class),
                        committed_next: committed,
                        backed_up_next: backed,
                        check: Vec::new(),
                    }
                    .with_check(),
                ));
            }
            Act::Credit { class, bytes } => {
                self.deliver(Body::Credit(Credit {
                    class: u32::from(class),
                    bytes,
                }));
            }
            Act::RewindBack { class, back } => {
                let c = Class::ALL[class as usize];
                let cursor = match self.log.unsent(c).unwrap().first() {
                    Some(h) => h.first_seq,
                    None => self.log.next_seq(c),
                };
                self.deliver(Body::Rewind(
                    Rewind {
                        class: u32::from(class),
                        from_seq: cursor.saturating_sub(u64::from(back)),
                        check: Vec::new(),
                    }
                    .with_check(),
                ));
            }
            Act::Reconnect {
                same_epoch,
                ref marks,
            } => {
                let marks = marks.clone();
                self.reconnect(same_epoch, &marks);
            }
            Act::Append { class, records } => {
                self.salt += 1;
                let raw = encoded(&built(u64::from(records), self.salt));
                let n = 2 * u32::from(records);
                let _ = self.log.append(Class::ALL[class as usize], 3, 0, n, &raw);
            }
        }
        // A server that closed the connection lets the device back in at once, honestly, so
        // the rest of the sequence still lands on an active session.
        if self.s.phase() != Phase::Active {
            self.reconnect(true, &[]);
        }
        if self.s.phase() != Phase::Active {
            self.reconnect(false, &[]);
        }
        self.poll();
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn a_hostile_server_cannot_make_the_device_drop_what_it_never_sent(acts in proptest::collection::vec(act(), 1..40)) {
        let mut d = Device::new();
        let mut before = d.held();
        for a in &acts {
            d.apply(a);
            let now = d.held();
            for gone in before.difference(&now) {
                prop_assert!(d.sent.contains(gone), "{gone:?} dropped though never sent, after {a:?}");
            }
            before = now;
        }
    }
}

// ---------------------------------------------------------------- hostile device -> server

/// Run the handshake; returns the session and the epoch the server is in.
fn handshake(server: &mut RefServer, id: [u8; 16], seed: [u8; 32]) -> (SessionId, [u8; 16]) {
    let sid = server.connect(sl_sim::TEST_BINDING);
    let hello = Hello {
        protocol_versions: vec![PROTOCOL_VERSION],
        hardware_id: test_identity::HARDWARE_ID.into(),
        device_id: id.to_vec(),
        epoch: Vec::new(),
        cursors: Vec::new(),
        firmware_version: 1,
        config_version: 1,
        table_version: 1,
        trust_version: 1,
        ..Default::default()
    };
    let reply = server.on_message(sid, Envelope::of(Body::Hello(hello)));
    let Some(Body::Challenge(c)) = &reply.out[0].body else {
        panic!("no challenge")
    };
    let signature = KeySigner::from_seed(seed)
        .sign(&auth_message(&c.nonce, &id, "h", &sl_sim::TEST_BINDING))
        .to_vec();
    let reply = server.on_message(sid, Envelope::of(Body::Auth(Auth { signature })));
    let Some(Body::Welcome(w)) = &reply.out[0].body else {
        panic!("no welcome")
    };
    (sid, w.epoch.as_slice().try_into().unwrap())
}

/// What a hostile device, which holds its own key and nobody else's, does to a frame it builds
/// before it sends it, and what it says around it.
#[derive(Clone, Debug)]
enum Hostile {
    Frame {
        class: u32,
        seq: u8,
        /// Added to the outer `end_seq`.
        end_delta: i8,
        chain_ok: bool,
        /// Sealed as this: 0 what is true, 1 another device's id, 2 another epoch, 3 another
        /// class, 4 signed with a key that is not the device's.
        lie: u8,
        /// Records of each block.
        blocks: Vec<u8>,
        /// Bytes of the signed frame to damage.
        damage: Vec<u16>,
        /// Where the frame says the cursor stood, if it says.
        cursor: Option<u8>,
        /// Whether the cursor is the sequence the frame starts at.
        cursor_ok: bool,
    },
    Resync,
    Reconnect,
    Raw(Vec<u8>),
}

fn hostile() -> impl Strategy<Value = Hostile> {
    prop_oneof![
        6 => (
            0u32..4,
            prop_oneof![Just(0u8), any::<u8>()],
            prop_oneof![4 => Just(0i8), 1 => -2i8..3],
            any::<bool>(),
            prop_oneof![6 => Just(0u8), 1 => 1u8..5],
            proptest::collection::vec(1u8..20, 1..4),
            prop_oneof![4 => Just(vec![]), 1 => proptest::collection::vec(any::<u16>(), 1..3)],
            any::<Option<u8>>(),
            any::<bool>(),
        )
            .prop_map(
                |(class, seq, end_delta, chain_ok, lie, blocks, damage, cursor, cursor_ok)| {
                    Hostile::Frame {
                        class, seq, end_delta, chain_ok, lie, blocks, damage, cursor, cursor_ok,
                    }
                }
            ),
        1 => Just(Hostile::Resync),
        1 => Just(Hostile::Reconnect),
        1 => proptest::collection::vec(any::<u8>(), 0..64).prop_map(Hostile::Raw),
    ]
}

/// What a stranger's records look like from outside.
type View = Vec<(Vec<ChainHash>, u64, usize)>;

fn view(server: &RefServer, id: &[u8; 16]) -> View {
    Class::ALL
        .iter()
        .map(|c| {
            (
                server.stored_hashes(id, *c),
                server.committed_next(id, *c),
                server.quarantined(id, *c),
            )
        })
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn a_hostile_device_cannot_touch_another_devices_records(steps in proptest::collection::vec(hostile(), 1..40)) {
        let mut server = RefServer::new("h", [64 << 10; 3]);
        server.register(ID, test_identity::registration(&ID, KeySigner::from_seed(SEED).public_key(), DeviceState::Active));
        server.register(OTHER, test_identity::registration(&OTHER, KeySigner::from_seed(OTHER_SEED).public_key(), DeviceState::Active));

        // The honest device uploads two frames and stays connected.
        let (honest, epoch) = handshake(&mut server, OTHER, OTHER_SEED);
        let mut chain = [0u8; 32];
        let mut seq = 0;
        for n in 1..3u64 {
            let seal_as = SealAs { device: OTHER, epoch, class: Class::P0, first_seq: seq, chain_before: chain };
            let frame = frame_of(&KeySigner::from_seed(OTHER_SEED), &seal_as, &[built(n, 100 + n)]);
            chain = frame.chain_after.as_slice().try_into().unwrap();
            seq = frame.end_seq;
            let reply = server.on_message(honest, Envelope::of(Body::Frame(frame)));
            prop_assert!(!reply.close);
        }
        let other_before = view(&server, &OTHER);

        let (mut sid, mut epoch) = handshake(&mut server, ID, SEED);
        let mut salt = 0;
        for step in steps {
            let msg = match step {
                Hostile::Frame { class, seq, end_delta, chain_ok, lie, blocks, damage, cursor, cursor_ok } => {
                    let sealed_class = Class::ALL[(class as usize).min(2)];
                    let mark = server.committed_next(&ID, sealed_class);
                    // On the mark, behind it, past it, or as far as sequences go.
                    let first_seq = match seq {
                        0 => mark,
                        255 => u64::MAX - 1000,
                        n => u64::from(n),
                    };
                    let blocks: Vec<Block> = blocks.iter().map(|n| {
                        salt += 1;
                        built(u64::from(*n), salt)
                    }).collect();
                    // The chain after the last frame of this epoch.
                    let chain_before = match server.frames(&ID, sealed_class).last() {
                        _ if !chain_ok => [0xCD; 32],
                        Some(last) if mark > 0 => last.chain_after,
                        _ => [0; 32],
                    };
                    let seal_as = SealAs {
                        device: if lie == 1 { OTHER } else { ID },
                        epoch: if lie == 2 { [0xEE; 16] } else { epoch },
                        class: if lie == 3 { Class::ALL[(sealed_class.index() + 1) % 3] } else { sealed_class },
                        first_seq,
                        chain_before,
                    };
                    let seed = if lie == 4 { [0x77; 32] } else { SEED };
                    let mut frame = frame_of(&KeySigner::from_seed(seed), &seal_as, &blocks);
                    for at in damage {
                        let i = usize::from(at) % frame.frame.len();
                        frame.frame[i] ^= 1 << (at % 8);
                    }
                    // A hostile device takes the check over whatever it chooses to claim.
                    Envelope::of(Body::Frame(Frame {
                        class,
                        end_seq: frame.end_seq.saturating_add_signed(i64::from(end_delta)),
                        cursor_seq: if cursor_ok { Some(first_seq) } else { cursor.map(|c| u64::from(c) % 8) },
                        check: Vec::new(),
                        ..frame
                    }.with_check()))
                }
                Hostile::Resync => Envelope::of(Body::Resync(Resync {})),
                Hostile::Reconnect => {
                    server.disconnect(sid);
                    (sid, epoch) = handshake(&mut server, ID, SEED);
                    continue;
                }
                Hostile::Raw(bytes) => {
                    use prost::Message;
                    Envelope::decode(bytes.as_slice()).unwrap_or_default()
                }
            };
            let reply = server.on_message(sid, msg);
            for e in &reply.out {
                // A Resync is answered with a Welcome to a new epoch.
                if let Some(Body::Welcome(w)) = &e.body {
                    epoch = w.epoch.as_slice().try_into().unwrap();
                }
            }
            if reply.close {
                (sid, epoch) = handshake(&mut server, ID, SEED);
            }
            for class in Class::ALL {
                let stored = server.stored(&ID, class);
                let unique: BTreeSet<_> = stored.iter().map(|b| (b.epoch, b.first_seq, b.hash)).collect();
                prop_assert_eq!(unique.len(), stored.len(), "a block stored twice");
                for b in stored {
                    prop_assert_eq!(block_hash(&encoded(&b.block)), b.hash, "stored block does not match its hash");
                }
            }
        }
        prop_assert_eq!(view(&server, &OTHER), other_before, "the honest device's records changed");
    }
}

// ---------------------------------------------------------------- canonical blocks

fn value() -> impl Strategy<Value = Value> {
    prop_oneof![
        any::<u32>().prop_map(|b| Value::F32(f32::from_bits(b))),
        any::<u64>().prop_map(|b| Value::F64(f64::from_bits(b))),
        any::<i64>().prop_map(Value::I64),
        any::<bool>().prop_map(Value::Bool),
        any::<u32>().prop_map(Value::Enum),
        (any::<i32>(), any::<i32>())
            .prop_map(|(lat_e7, lon_e7)| Value::Position { lat_e7, lon_e7 }),
        proptest::collection::vec(any::<u8>(), 0..20).prop_map(Value::Blob),
    ]
}

fn scale() -> impl Strategy<Value = Option<i8>> {
    proptest::option::of(-3i8..3)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2000, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn any_built_block_round_trips_byte_for_byte(
        boot in any::<u32>(),
        samples in proptest::collection::vec((0u32..4, any::<u64>(), value(), scale()), 0..40),
    ) {
        let mut b = Block::new(boot, 1, 0);
        // A signal has one value type for the whole of a block.
        let mut types = [None; 4];
        for (id, t, v, scale) in samples {
            if *types[id as usize].get_or_insert(v.value_type()) == v.value_type() {
                b.push_sample(id, scale, t, v);
            }
        }
        let raw = encoded(&b);
        let back = Block::decode_bounded(&raw, b.record_count()).expect("an encoded block decodes");
        prop_assert_eq!(back.record_count(), b.record_count());
        let again = encoded(&back);
        prop_assert_eq!(raw, again);
    }
}
