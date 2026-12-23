//! Decoders and message handlers fed hostile bytes: nothing may panic, a decode that
//! succeeds must re-encode consistently, and corruption must never invent a frame.
use proptest::prelude::*;
use sl_core::frame::{FrameHeader, HEADER_LEN};
use sl_core::log::DurableLog;
use sl_core::mem_storage::MemStorage;
use sl_core::meta::Meta;
use sl_core::session::{Session, SessionConfig};
use sl_core::storage::Storage;
use sl_proto::auth::{KeySigner, Signer, auth_message};
use sl_proto::block::{Block, block_hash};
use sl_proto::compress::{Compression, compress, decompress};
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::wire::{
    Ack, Auth, Batch, Body, Challenge, Credit, DeviceState, Envelope, Hello, Mark, Resync, Rewind,
    Welcome,
};
use sl_server_core::test_identity;
use sl_sim::refserver::{RefServer, SessionId};

fn sample_block(n: u64) -> Vec<u8> {
    let mut b = Block::new(3, 1);
    for i in 0..n {
        b.push_sample(1, i * 1000, Value::F64(i as f64 * 0.5));
        b.push_sample(2, i * 1000, Value::Blob(vec![i as u8; (i % 5) as usize]));
    }
    let mut out = Vec::new();
    b.encode(&mut out);
    out
}

/// Bytes that are a valid encoding with damage: truncated, flipped or spliced.
fn mutated(valid: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
    let len = valid.len();
    prop_oneof![
        (0..=len).prop_map({
            let v = valid.clone();
            move |n| v[..n].to_vec()
        }),
        (0..len, any::<u8>()).prop_map({
            let v = valid.clone();
            move |(i, x)| {
                let mut v = v.clone();
                v[i] ^= x | 1;
                v
            }
        }),
        (0..len, proptest::collection::vec(any::<u8>(), 0..16)).prop_map(move |(i, junk)| {
            let mut v = valid.clone();
            v.splice(i..i, junk);
            v
        }),
    ]
}

fn small_or_extreme() -> impl Strategy<Value = u64> {
    prop_oneof![0u64..200, Just(u64::MAX), Just(u64::MAX - 1), any::<u64>()]
}

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..max)
}

/// Junk for a message's check, and whether to replace it with the true one.
fn check() -> impl Strategy<Value = (Vec<u8>, bool)> {
    (bytes(10), any::<bool>())
}

fn body() -> impl Strategy<Value = Body> {
    prop_oneof![
        // Half the time a message's check is the true one, so the rest of it is looked at.
        (0u32..5, small_or_extreme(), small_or_extreme(), check()).prop_map(
            |(class, committed_next, backed_up_next, (check, honest))| {
                let ack = Ack {
                    class,
                    committed_next,
                    backed_up_next,
                    check,
                };
                Body::Ack(if honest { ack.with_check() } else { ack })
            }
        ),
        (0u32..5, small_or_extreme(), check()).prop_map(|(class, from_seq, (check, honest))| {
            let rewind = Rewind {
                class,
                from_seq,
                check,
            };
            Body::Rewind(if honest { rewind.with_check() } else { rewind })
        }),
        (0u32..5, small_or_extreme())
            .prop_map(|(class, bytes)| Body::Credit(Credit { class, bytes })),
        (bytes(40), bytes(80), bytes(80)).prop_map(|(nonce, identity_cert, identity_sig)| {
            Body::Challenge(Challenge {
                nonce,
                identity_cert,
                identity_sig,
            })
        }),
        any::<[u8; 32]>().prop_map(|nonce| Body::Challenge(test_identity::challenge(
            "h",
            &sl_sim::TEST_BINDING,
            nonce,
            &ID
        ))),
        Just(Body::Resync(Resync {})),
        (
            0u32..3,
            0i32..6,
            bytes(20),
            proptest::collection::vec(
                (0u32..5, small_or_extreme(), small_or_extreme(), bytes(20)),
                0..5
            ),
            check()
        )
            .prop_map(|(protocol_version, state, epoch, marks, (check, honest))| {
                let welcome = Welcome {
                    protocol_version,
                    state,
                    server_time_ms: 0,
                    epoch,
                    marks: marks
                        .into_iter()
                        .map(|(class, committed_next, backed_up_next, chain)| Mark {
                            class,
                            committed_next,
                            backed_up_next,
                            chain,
                        })
                        .collect(),
                    check,
                    ..Default::default()
                };
                Body::Welcome(if honest {
                    welcome.with_check()
                } else {
                    welcome
                })
            }),
        (
            0u32..5,
            small_or_extreme(),
            prop_oneof![0u32..100, Just(u32::MAX)],
            0u32..3,
            0u32..4,
            bytes(20),
            prop_oneof![bytes(300), mutated(sample_block(20))],
            bytes(20),
            proptest::option::of(small_or_extreme()),
            (bytes(10), any::<bool>())
        )
            .prop_map(
                |(
                    class,
                    first_seq,
                    count,
                    format_version,
                    compression,
                    hash,
                    block,
                    chain,
                    cursor_seq,
                    check,
                )| {
                    let mut batch = Batch {
                        class,
                        first_seq,
                        count,
                        format_version,
                        compression,
                        hash,
                        block,
                        chain,
                        cursor_seq,
                        check: check.0,
                    };
                    // Half the time the check is the true one, so the rest is looked at.
                    if check.1 {
                        batch.check = batch.header_check().to_vec();
                    }
                    Body::Batch(batch)
                }
            ),
        (bytes(20), bytes(20)).prop_map(|(device_id, epoch)| Body::Hello(Hello {
            protocol_versions: vec![1],
            device_id,
            epoch,
            cursors: Vec::new(),
            firmware_version: 0,
            config_version: 0,
            table_version: 0,
            trust_version: 0,
            ..Default::default()
        })),
        bytes(80).prop_map(|signature| Body::Auth(Auth { signature })),
    ]
}

fn message() -> impl Strategy<Value = Envelope> {
    prop_oneof![
        body().prop_map(Envelope::of),
        Just(Envelope { body: None }),
        bytes(200).prop_map(|b| {
            use prost::Message;
            Envelope::decode(b.as_slice()).unwrap_or_default()
        }),
    ]
}

const ID: [u8; 16] = [4; 16];
const SEED: [u8; 32] = [9; 32];

fn session() -> Session<KeySigner> {
    Session::new(
        SessionConfig {
            device_id: ID,
            hostname: "h".into(),
            hardware_id: test_identity::HARDWARE_ID.into(),
            firmware_version: 1,
            config_version: 1,
            table_version: 1,
            max_batches_per_poll: 8,
        },
        KeySigner::from_seed(SEED),
        test_identity::trust(),
    )
}

/// A log holding a few real frames in every class.
fn filled_log() -> DurableLog<MemStorage> {
    let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
    for class in Class::ALL {
        for n in 1..5 {
            let raw = sample_block(n);
            log.append(class, 0, block_hash(&raw), (2 * n) as u32, &raw)
                .unwrap();
        }
    }
    log
}

/// A session driven to Active against a log, as a real handshake would.
fn active_session(log: &mut DurableLog<MemStorage>) -> Session<KeySigner> {
    let mut s = session();
    s.on_connected(log, sl_sim::TEST_BINDING, 0).unwrap();
    s.on_message(
        Envelope::of(Body::Challenge(test_identity::challenge(
            "h",
            &sl_sim::TEST_BINDING,
            [1; 32],
            &ID,
        ))),
        log,
    )
    .unwrap();
    s.on_message(
        Envelope::of(Body::Welcome(
            Welcome {
                protocol_version: 1,
                state: DeviceState::Active as i32,
                server_time_ms: 0,
                epoch: vec![5; 16],
                marks: Vec::new(),
                check: Vec::new(),
                ..Default::default()
            }
            .with_check(),
        )),
        log,
    )
    .unwrap();
    s
}

/// A server with one registered device whose session is Active.
fn active_server() -> (RefServer, SessionId) {
    let mut server = RefServer::new("h", [64 << 10; 3]);
    server.register(
        ID,
        test_identity::registration(
            &ID,
            KeySigner::from_seed(SEED).public_key(),
            DeviceState::Active,
        ),
    );
    let sid = server.connect(sl_sim::TEST_BINDING);
    let hello = Hello {
        protocol_versions: vec![1],
        device_id: ID.to_vec(),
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
    let signature = KeySigner::from_seed(SEED)
        .sign(&auth_message(&c.nonce, &ID, "h", &sl_sim::TEST_BINDING))
        .to_vec();
    let reply = server.on_message(sid, Envelope::of(Body::Auth(Auth { signature })));
    assert!(!reply.close, "handshake completes");
    (server, sid)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn block_decode_never_panics_and_round_trips(b in prop_oneof![bytes(400), mutated(sample_block(12))]) {
        if let Ok(block) = Block::decode(&b) {
            let mut once = Vec::new();
            block.encode(&mut once);
            let again = Block::decode(&once).expect("an encoded block decodes");
            let mut twice = Vec::new();
            again.encode(&mut twice);
            prop_assert_eq!(once, twice);
        }
    }

    #[test]
    fn decompress_never_panics_or_exceeds_its_limit(
        b in prop_oneof![bytes(400), mutated(compress(Compression::Zstd, &sample_block(40)).unwrap())],
        limit in 0usize..4096,
    ) {
        for c in [Compression::None, Compression::Zstd] {
            if let Ok(out) = decompress(c, &b, limit) {
                prop_assert!(out.len() <= limit);
            }
        }
    }

    #[test]
    fn frame_headers_and_metadata_parse_safely(raw in proptest::collection::vec(any::<u8>(), HEADER_LEN), meta in bytes(300)) {
        let raw: [u8; HEADER_LEN] = raw.try_into().unwrap();
        if let Some(h) = FrameHeader::parse(&raw) {
            prop_assert_eq!(FrameHeader::parse(&h.encode()), Some(h));
        }
        if let Some(m) = Meta::decode(&meta) {
            prop_assert_eq!(Meta::decode(&m.encode()), Some(m));
        }
    }

    #[test]
    fn a_log_of_garbage_opens_without_panicking(
        classes in proptest::collection::vec(bytes(600), 3),
        slots in proptest::collection::vec(proptest::option::of(bytes(300)), 2),
    ) {
        let mut storage = MemStorage::new(1 << 20);
        for (class, data) in Class::ALL.into_iter().zip(&classes) {
            storage.append(class, data).unwrap();
        }
        for (slot, data) in slots.iter().enumerate() {
            if let Some(data) = data {
                storage.write_meta(slot, data).unwrap();
            }
        }
        if let Ok((log, _)) = DurableLog::open(storage) {
            for class in Class::ALL {
                let frames = log.read_all(class).unwrap_or_default();
                prop_assert!(frames.windows(2).all(|w| w[0].end_seq() <= w[1].header.first_seq));
            }
        }
    }

    #[test]
    fn corruption_never_invents_a_frame(hits in proptest::collection::vec((0usize..3, any::<u64>()), 1..6)) {
        let log = filled_log();
        let before: Vec<Vec<[u8; 16]>> =
            Class::ALL.iter().map(|c| log.read_all(*c).unwrap().iter().map(|f| f.header.hash).collect()).collect();
        let mut storage = log.into_storage();
        for (class, at) in hits {
            let class = Class::ALL[class];
            let (start, end) = (storage.start(class), storage.end(class));
            storage.corrupt(class, start + at % (end - start));
        }
        let (log, _) = DurableLog::open(storage).expect("a corrupted log still opens");
        for class in Class::ALL {
            for f in log.read_all(class).unwrap() {
                prop_assert!(before[class.index()].contains(&f.header.hash), "a frame appeared from nowhere");
            }
        }
    }

    #[test]
    fn a_session_survives_any_message_in_any_phase(msgs in proptest::collection::vec(message(), 1..12), active in any::<bool>()) {
        let mut log = filled_log();
        let mut s = if active { active_session(&mut log) } else { session() };
        if !active {
            s.on_connected(&log, sl_sim::TEST_BINDING, 0).unwrap();
        }
        for m in msgs {
            if s.on_message(m, &mut log).is_err() {
                break;
            }
            let _ = s.poll(&mut log);
        }
    }

    #[test]
    fn the_server_survives_any_message_in_any_phase(msgs in proptest::collection::vec(message(), 1..12), active in any::<bool>()) {
        let (mut server, sid) = if active {
            active_server()
        } else {
            let mut server = RefServer::new("h", [64 << 10; 3]);
            server.register(ID, test_identity::registration(&ID, KeySigner::from_seed(SEED).public_key(), DeviceState::Active));
            let sid = server.connect(sl_sim::TEST_BINDING);
            (server, sid)
        };
        for m in msgs {
            if server.on_message(sid, m).close {
                break;
            }
        }
    }
}
