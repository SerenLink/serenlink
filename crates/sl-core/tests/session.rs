mod common;

use std::cell::Cell;
use std::rc::Rc;

use common::keys;
use sl_core::framer::Limits;
use sl_core::log::DurableLog;
use sl_core::mem_storage::MemStorage;
use sl_core::record::HEADER_LEN;
use sl_core::session::{Phase, Session, SessionConfig, SessionError};
use sl_core::storage::{Storage, StorageError};
use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::{KeySigner, Signer, auth_message, verify};
use sl_proto::block::{Block, Leap};
use sl_proto::compress::Compression;
use sl_proto::frame::{self, SealedBlock};
use sl_proto::identity::ServerIdentity;
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::wire::{
    Ack, Body, Challenge, Chunk, Credit, DeviceState, Envelope, Frame, MIN_FRAME_CHARGE, Mark,
    Offer, PROTOCOL_VERSION, Resync, Rewind, UpdateRequired, Welcome,
};

const DEVICE: [u8; 16] = [0xd1; 16];
const HOST: &str = "ingest.example";
const EPOCH: [u8; 16] = [0xe1; 16];
const BOOT: u32 = 6;
/// What each of the frames here costs, as they are all small.
const CHARGE: u64 = MIN_FRAME_CHARGE;
/// A time by which every record sealed at 0 has waited long enough.
const LATER: u64 = 60_000;

/// One record to a frame, unless a test says otherwise.
fn cfg() -> SessionConfig {
    SessionConfig {
        device_id: DEVICE,
        hostname: HOST.into(),
        hardware_id: keys::HARDWARE_ID.into(),
        firmware_version: 1,
        config_version: 2,
        table_version: 3,
        boot_id: BOOT,
        limits: Limits {
            max_records: 1,
            ..Limits::default()
        },
        compression: Compression::None,
        max_frames_per_poll: 8,
    }
}

/// A session that puts as many records in a frame as fit.
fn grouping() -> Session<KeySigner> {
    let cfg = SessionConfig {
        limits: Limits::default(),
        ..cfg()
    };
    Session::new(cfg, KeySigner::from_seed([5; 32]), keys::store(1, &[]))
}

fn session() -> Session<KeySigner> {
    Session::new(cfg(), KeySigner::from_seed([5; 32]), keys::store(1, &[]))
}

/// A Challenge with nonce `[7; 32]`, proved by `id` for `binding` and `host`.
fn challenge_from(id: &ServerIdentity, binding: [u8; 32], host: &str) -> Envelope {
    let nonce = [7u8; 32];
    Envelope::of(Body::Challenge(Challenge {
        nonce: nonce.to_vec(),
        identity_cert: id.cert().to_vec(),
        identity_sig: id.sign_challenge(&binding, &nonce, &DEVICE, host).to_vec(),
    }))
}

/// The Challenge an honest server sends on binding `[0xB1; 32]`.
fn challenge() -> Envelope {
    challenge_from(&keys::identity(1, HOST, &keys::RELEASE), [0xB1; 32], HOST)
}

fn block(k: u8) -> Vec<u8> {
    block_of(BOOT, k)
}

fn block_of(boot: u32, k: u8) -> Vec<u8> {
    let mut b = Block::new(boot, 0, 0);
    b.push_sample(1, None, 0, Value::Blob(vec![k; 60]));
    let mut encoded = Vec::new();
    b.encode(&mut encoded).unwrap();
    encoded
}

/// Append a record of one sample, sealed at `at` in `boot`.
fn put(log: &mut DurableLog<MemStorage>, class: Class, boot: u32, at: u64) {
    log.append(class, boot, at, 1, &block_of(boot, at as u8))
        .unwrap();
}

fn log_with(p0: u8, p1: u8) -> DurableLog<MemStorage> {
    let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
    for k in 0..p0 {
        log.append(Class::P0, BOOT, 0, 1, &block(k)).unwrap();
    }
    for k in 0..p1 {
        log.append(Class::P1, BOOT, 0, 1, &block(k)).unwrap();
    }
    log
}

/// A Welcome as an honest server sends it: each mark above zero carries the chain of the
/// record that ends there.
fn welcome(
    log: &DurableLog<MemStorage>,
    epoch: [u8; 16],
    state: i32,
    committed: [u64; 3],
    backed_up: [u64; 3],
) -> Envelope {
    let marks = Class::ALL
        .map(|c| Mark {
            class: c as u32,
            committed_next: committed[c.index()],
            backed_up_next: backed_up[c.index()],
            chain: log
                .read_all(c)
                .unwrap()
                .iter()
                .find(|f| f.header.end_seq() == committed[c.index()])
                .map(|f| f.header.chain_after().to_vec())
                .unwrap_or_default(),
        })
        .to_vec();
    Envelope::of(Body::Welcome(
        Welcome {
            protocol_version: PROTOCOL_VERSION,
            state,
            server_time_ms: 0,
            epoch: epoch.to_vec(),
            marks,
            check: Vec::new(),
            ..Default::default()
        }
        .with_check(),
    ))
}

fn credit(class: Class, bytes: u64) -> Envelope {
    Envelope::of(Body::Credit(Credit {
        class: class as u32,
        bytes,
    }))
}

/// Run the handshake to `Active` with the given Welcome.
fn connect(s: &mut Session<KeySigner>, log: &mut DurableLog<MemStorage>, welcome: Envelope) {
    s.on_connected(log, [0xB1; 32], 0).unwrap();
    s.on_message(challenge(), log).unwrap();
    assert!(s.on_message(welcome, log).unwrap().is_empty());
    assert_eq!(s.phase(), Phase::Active);
}

const ACTIVE: i32 = DeviceState::Active as i32;

fn fresh(s: &mut Session<KeySigner>, log: &mut DurableLog<MemStorage>) {
    let welcome = welcome(log, EPOCH, ACTIVE, [0; 3], [0; 3]);
    connect(s, log, welcome);
}

fn ack(committed_next: u64, backed_up_next: u64) -> Envelope {
    Envelope::of(Body::Ack(
        Ack {
            class: 0,
            committed_next,
            backed_up_next,
            check: Vec::new(),
        }
        .with_check(),
    ))
}

fn frames(out: Vec<Envelope>) -> Vec<Frame> {
    out.into_iter()
        .map(|e| match e.body {
            Some(Body::Frame(f)) => f,
            other => panic!("expected a frame, got {other:?}"),
        })
        .collect()
}

fn sent(s: &mut Session<KeySigner>, log: &mut DurableLog<MemStorage>) -> Vec<(u32, u64)> {
    sent_by(s, log, LATER)
}

/// `(class, first_seq)` of each frame a poll at `now_ms` sends.
fn sent_by(
    s: &mut Session<KeySigner>,
    log: &mut DurableLog<MemStorage>,
    now_ms: u64,
) -> Vec<(u32, u64)> {
    frames(s.poll(log, now_ms).unwrap())
        .iter()
        .map(|b| (b.class, b.first_seq))
        .collect()
}

#[test]
fn hello_describes_the_device_and_what_it_holds() {
    let mut s = session();
    let mut log = log_with(3, 1);
    log.ack(Class::P0, 1, 1).unwrap();

    let Some(Body::Hello(hello)) = s.on_connected(&log, [0xB1; 32], 0).unwrap().body else {
        panic!("expected Hello");
    };
    assert_eq!(hello.device_id, DEVICE);
    assert!(hello.epoch.is_empty());
    assert_eq!(hello.protocol_versions, [PROTOCOL_VERSION]);
    assert_eq!(hello.hardware_id, keys::HARDWARE_ID);
    let compressions: &[u32] = if cfg!(feature = "zstd") {
        &[0, 1]
    } else {
        &[0]
    };
    let capabilities = hello.capabilities.unwrap();
    assert_eq!(capabilities.compressions, compressions);
    assert_eq!(capabilities.block_versions, [2]);
    assert_eq!((hello.firmware_version, hello.table_version), (1, 3));
    let p0 = &hello.cursors[0];
    assert_eq!((p0.class, p0.first_retained_seq, p0.next_seq), (0, 1, 3));
    assert_eq!(hello.cursors[2].next_seq, 0);
    assert_eq!(s.phase(), Phase::AwaitChallenge);
}

#[test]
fn the_challenge_is_answered_with_a_signature_over_nonce_device_host_and_binding() {
    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    let out = s.on_message(challenge(), &mut log).unwrap();

    let [
        Envelope {
            body: Some(Body::Auth(auth)),
        },
    ] = out.as_slice()
    else {
        panic!("expected one Auth");
    };
    let public_key = KeySigner::from_seed([5; 32]).public_key();
    assert!(verify(
        &public_key,
        &auth_message(&[7; 32], &DEVICE, HOST, &[0xB1; 32]),
        &auth.signature
    ));
    assert_eq!(s.phase(), Phase::AwaitWelcome);
}

#[test]
fn nothing_is_sent_without_credit() {
    let mut s = session();
    let mut log = log_with(2, 0);
    fresh(&mut s, &mut log);
    assert!(s.poll(&mut log, LATER).unwrap().is_empty());
}

#[test]
fn credit_limits_what_is_sent() {
    let mut s = session();
    let mut log = log_with(5, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 2 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1)]);
    assert!(s.poll(&mut log, LATER).unwrap().is_empty());
    s.on_message(credit(Class::P0, CHARGE), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 2)]);
}

#[test]
fn a_frame_larger_than_the_credit_still_goes() {
    // Otherwise it would never be sent, and would hold back every class below it for good.
    let mut s = session();
    let mut log = log_with(2, 1);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 30), &mut log).unwrap();
    s.on_message(credit(Class::P1, 30), &mut log).unwrap();
    assert_eq!(
        sent(&mut s, &mut log),
        [(0, 0)],
        "one frame, and the credit is used up"
    );
    assert!(s.poll(&mut log, LATER).unwrap().is_empty());

    // The frame cost its whole charge, so the balance is below zero, and the server hands back
    // the whole charge when it commits.
    s.on_message(credit(Class::P0, CHARGE), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 1), (1, 0)]);
}

#[test]
fn the_balance_is_the_credit_received_less_the_charges_and_can_go_below_zero() {
    // The server counts the same way, so a device that sends only on a positive balance is
    // never closed for want of credit, whatever is still on its way to it.
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, CHARGE + CHARGE / 2), &mut log)
        .unwrap();
    assert_eq!(
        sent(&mut s, &mut log),
        [(0, 0), (0, 1)],
        "one and a half charges, then a half, then half a charge below zero"
    );
    s.on_message(credit(Class::P0, CHARGE / 2 - 1), &mut log)
        .unwrap();
    assert!(s.poll(&mut log, LATER).unwrap().is_empty(), "-1");
    s.on_message(credit(Class::P0, 1), &mut log).unwrap();
    assert!(
        s.poll(&mut log, LATER).unwrap().is_empty(),
        "0 is no credit"
    );
    s.on_message(credit(Class::P0, 1), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 2)], "1 lets one frame go");
}

#[test]
fn a_frame_carries_the_blocks_as_stored_and_opens_under_the_device_key() {
    let mut s = grouping();
    let mut log = log_with(2, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    let sent = frames(s.poll(&mut log, LATER).unwrap()).remove(0);
    let opened = frame::open(&sent.frame, &KeySigner::from_seed([5; 32]).public_key()).unwrap();
    let stored: Vec<SealedBlock> = (0..2)
        .map(|k| SealedBlock {
            first_seq: k.into(),
            count: 1,
            encoded: block(k),
        })
        .collect();
    assert_eq!(opened.blocks, stored);
    let h = opened.header;
    assert_eq!((h.device_id, h.epoch), (DEVICE, EPOCH));
    assert_eq!((h.class as u32, h.first_seq, h.end_seq), (0, 0, 2));
    assert_eq!(h.boot_ids, [BOOT]);
    // What the message says of it.
    assert_eq!((sent.class, sent.first_seq, sent.end_seq), (0, 0, 2));
    assert_eq!(sent.chain_after, h.chain_after);
}

#[test]
fn a_frame_costs_its_signed_length_and_no_less_than_the_minimum() {
    let mut s = grouping();
    let mut log = log_with(1, 0);
    let mut big = Block::new(BOOT, 0, 0);
    big.push_sample(1, None, 0, Value::Blob(vec![1; 9_000]));
    let mut encoded = Vec::new();
    big.encode(&mut encoded).unwrap();
    log.append(Class::P1, BOOT, 0, 1, &encoded).unwrap();
    fresh(&mut s, &mut log);
    for class in [Class::P0, Class::P1] {
        s.on_message(credit(class, 1), &mut log).unwrap();
    }
    let sent = frames(s.poll(&mut log, LATER).unwrap());
    let cost = [CHARGE, sent[1].frame.len() as u64];
    assert!((sent[0].frame.len() as u64) < CHARGE && cost[1] > 9_000);

    for (class, cost) in [Class::P0, Class::P1].into_iter().zip(cost) {
        put(&mut log, class, BOOT, 0);
        // Each balance is 1 less the cost: this takes it to 0.
        s.on_message(credit(class, cost - 1), &mut log).unwrap();
        assert!(s.poll(&mut log, LATER).unwrap().is_empty());
        s.on_message(credit(class, 1), &mut log).unwrap();
        assert_eq!(sent_by(&mut s, &mut log, LATER), [(class as u32, 1)]);
        let done = if class == Class::P0 { 2 } else { continue };
        s.on_message(ack(done, 0), &mut log).unwrap();
    }
}

#[test]
fn a_lower_class_waits_for_the_acks_of_a_higher_one() {
    let mut s = session();
    let mut log = log_with(2, 2);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P1, 10 * CHARGE), &mut log)
        .unwrap();
    s.on_message(credit(Class::P0, 1), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0)]);
    assert!(
        s.poll(&mut log, LATER).unwrap().is_empty(),
        "the Ack brings P0 more credit, so P1 waits"
    );
    s.on_message(ack(1, 0), &mut log).unwrap();
    s.on_message(credit(Class::P0, CHARGE), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 1), (1, 0), (1, 1)]);
}

#[test]
fn a_class_that_is_given_no_credit_does_not_hold_back_the_others() {
    let mut s = session();
    let mut log = log_with(2, 2);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P1, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(1, 0), (1, 1)]);

    // The same once what it had sent is acknowledged and no more credit came.
    let mut s = session();
    let mut log = log_with(2, 2);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1), &mut log).unwrap();
    s.on_message(credit(Class::P1, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0)]);
    s.on_message(ack(1, 0), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(1, 0), (1, 1)]);
}

#[test]
fn both_classes_with_credit_go_highest_first() {
    let mut s = session();
    let mut log = log_with(2, 2);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P1, 10 * CHARGE), &mut log)
        .unwrap();
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1), (1, 0), (1, 1)]);
}

#[test]
fn a_live_class_sends_once_a_minute() {
    let mut s = grouping();
    let mut log = log_with(0, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1 << 30), &mut log).unwrap();
    let mut went = Vec::new();
    // A record every five seconds for ten minutes, polled every second.
    for t in 1..=600u64 {
        if t % 5 == 0 {
            put(&mut log, Class::P0, BOOT, t * 1_000);
        }
        for f in frames(s.poll(&mut log, t * 1_000).unwrap()) {
            went.push((t, f.end_seq - f.first_seq));
        }
    }
    // The first at once, as nothing had gone yet. Then each when its oldest record is a minute
    // old, with the twelve or thirteen sealed by then.
    assert_eq!(went[0], (5, 1));
    assert_eq!(went[1], (70, 13));
    assert!(
        went[1..].windows(2).all(|w| w[1].0 - w[0].0 == 65),
        "{went:?}"
    );
    assert!(went[1..].iter().all(|(_, n)| *n == 13));
}

#[test]
fn a_backlog_and_its_tail_go_in_the_first_polls() {
    let three = SessionConfig {
        limits: Limits {
            max_records: 3,
            ..Limits::default()
        },
        ..cfg()
    };
    let mut s = Session::new(three, KeySigner::from_seed([5; 32]), keys::store(1, &[]));
    let mut log = log_with(10, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1 << 30), &mut log).unwrap();
    assert_eq!(
        sent_by(&mut s, &mut log, 0),
        [(0, 0), (0, 3), (0, 6), (0, 9)]
    );
    // What is sealed after that waits for company.
    put(&mut log, Class::P0, BOOT, 1_000);
    assert!(sent_by(&mut s, &mut log, 60_999).is_empty());
    assert_eq!(sent_by(&mut s, &mut log, 61_000), [(0, 10)]);
}

#[test]
fn a_backlog_short_of_credit_is_still_a_backlog_when_the_credit_comes() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1), &mut log).unwrap();
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 0)]);
    put(&mut log, Class::P0, BOOT, 0);
    s.on_message(credit(Class::P0, 1 << 30), &mut log).unwrap();
    // One record to a frame: each is full as soon as another follows it, and the last waits.
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 1), (0, 2)]);
}

#[test]
fn a_record_of_an_earlier_boot_goes_at_once() {
    let mut s = session();
    let mut log = log_with(1, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1 << 30), &mut log).unwrap();
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 0)]);
    put(&mut log, Class::P0, BOOT, 0);
    assert!(sent_by(&mut s, &mut log, 0).is_empty());
    // An outage declared again is written under the boot it ended in. Alone it goes too.
    let mut log = log_with(1, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1 << 30), &mut log).unwrap();
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 0)]);
    put(&mut log, Class::P0, BOOT - 1, 0);
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 1)]);
}

#[test]
fn after_send_now_what_is_unsent_goes_and_what_comes_later_waits() {
    let mut s = grouping();
    let mut log = log_with(1, 1);
    fresh(&mut s, &mut log);
    for class in [Class::P0, Class::P1] {
        s.on_message(credit(class, 1 << 30), &mut log).unwrap();
    }
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 0), (1, 0)]);
    put(&mut log, Class::P0, BOOT, 0);
    put(&mut log, Class::P1, BOOT, 0);
    assert!(sent_by(&mut s, &mut log, 0).is_empty());
    s.send_now();
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 1), (1, 1)]);
    put(&mut log, Class::P0, BOOT, 0);
    assert!(sent_by(&mut s, &mut log, 0).is_empty());
}

#[test]
fn send_now_lasts_until_a_class_short_of_credit_has_sent() {
    let mut s = grouping();
    let mut log = log_with(1, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1), &mut log).unwrap();
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 0)]);
    s.on_message(ack(1, 0), &mut log).unwrap();
    put(&mut log, Class::P0, BOOT, 0);
    s.send_now();
    assert!(sent_by(&mut s, &mut log, 0).is_empty(), "no credit");
    s.on_message(credit(Class::P0, CHARGE), &mut log).unwrap();
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 1)]);
}

/// A class held at a record that `seal` refused (engine spec 4.3) has nothing to send for now. That
/// is no error, it costs the other classes nothing, and `send_now` still counts once it ends.
#[test]
fn a_held_class_goes_on_when_its_loss_is_declared() {
    let mut s = grouping();
    let mut log = log_with(1, 1);
    fresh(&mut s, &mut log);
    for class in Class::ALL {
        s.on_message(credit(class, 1 << 30), &mut log).unwrap();
    }
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 0), (1, 0)]);
    // Bytes that are no block, under a right checksum and hash.
    log.append(Class::P0, BOOT, 0, 1, &[0xFF; 60]).unwrap();
    put(&mut log, Class::P0, BOOT, 0);
    put(&mut log, Class::P1, BOOT, 0);
    s.send_now();
    assert_eq!(sent_by(&mut s, &mut log, 0), [(1, 1)]);
    let noted = log.undeclared();
    assert_eq!(noted.len(), 1);
    assert_eq!((noted[0].class, noted[0].first_seq), (Class::P0, 1));
    assert!(sent_by(&mut s, &mut log, LATER).is_empty());
    s.on_message(ack(1, 1), &mut log).unwrap();
    assert_eq!(log.first_retained_seq(Class::P0), Ok(1));

    log.release(noted[0]);
    assert_eq!(sent_by(&mut s, &mut log, 0), [(0, 2)]);
    put(&mut log, Class::P0, BOOT, 0);
    assert!(sent_by(&mut s, &mut log, 0).is_empty(), "send_now is over");
}

#[test]
fn a_poll_sends_a_bounded_number_of_frames() {
    let mut s = session();
    let mut log = log_with(20, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1 << 30), &mut log).unwrap();
    assert_eq!(s.poll(&mut log, LATER).unwrap().len(), 8);
    assert_eq!(s.poll(&mut log, LATER).unwrap().len(), 8);
    assert_eq!(s.poll(&mut log, LATER).unwrap().len(), 4);
}

#[test]
fn an_ack_trims_only_what_is_backed_up() {
    let mut s = session();
    let mut log = log_with(4, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log).len(), 4);
    s.on_message(ack(4, 0), &mut log).unwrap();
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 4);
    s.on_message(ack(4, 3), &mut log).unwrap();
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 1);
}

#[test]
fn an_ack_for_more_than_was_sent_is_refused() {
    // A server, or whoever sits in its place, must not be able to make a device discard
    // records it has not uploaded.
    let mut s = session();
    let mut log = log_with(5, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, CHARGE + CHARGE / 2), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log).len(), 2);

    for lie in [ack(u64::MAX, u64::MAX), ack(3, 3), ack(1, 2)] {
        assert_eq!(s.on_message(lie, &mut log), Err(SessionError::BadAck));
    }
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 5);
    assert_eq!(log.backed_up_next(Class::P0), 0);

    s.on_message(ack(2, 2), &mut log).unwrap();
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 3);
}

#[test]
fn reconnecting_resends_what_was_sent_but_not_committed() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log).len(), 3);

    s.on_disconnected();
    assert_eq!(s.phase(), Phase::Disconnected);
    let again = welcome(&log, EPOCH, ACTIVE, [1, 0, 0], [0; 3]);
    connect(&mut s, &mut log, again);
    assert!(
        s.poll(&mut log, LATER).unwrap().is_empty(),
        "credit does not carry across connections"
    );
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 1), (0, 2)]);
}

#[test]
fn a_new_epoch_resends_everything_still_held() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    sent(&mut s, &mut log);
    s.on_message(ack(3, 1), &mut log).unwrap();

    s.on_disconnected();
    let new_epoch = welcome(&log, [0xe2; 16], ACTIVE, [0; 3], [0; 3]);
    connect(&mut s, &mut log, new_epoch);
    assert_eq!(log.epoch(), Some([0xe2; 16]));
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 1), (0, 2)]);
}

#[test]
fn a_rewind_sends_from_the_requested_sequence_again() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 100 * CHARGE), &mut log)
        .unwrap();
    sent(&mut s, &mut log);
    s.on_message(rewind(1), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 1), (0, 2)]);
}

fn rewind(from_seq: u64) -> Envelope {
    Envelope::of(Body::Rewind(
        Rewind {
            class: 0,
            from_seq,
            check: Vec::new(),
        }
        .with_check(),
    ))
}

#[test]
fn a_rewind_above_the_cursor_is_refused() {
    // It would move the cursor past records that were never sent. The next frame would then
    // raise what an Ack may claim above them, and the Ack would trim them unsent.
    let mut s = session();
    let mut log = log_with(5, 0);
    fresh(&mut s, &mut log);
    for from_seq in [1, 3, 5, u64::MAX] {
        assert_eq!(
            s.on_message(rewind(from_seq), &mut log),
            Err(SessionError::BadRewind),
            "nothing sent yet, rewind to {from_seq}"
        );
    }

    s.on_message(credit(Class::P0, 2 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1)]);
    for from_seq in [3, 5, u64::MAX] {
        assert_eq!(
            s.on_message(rewind(from_seq), &mut log),
            Err(SessionError::BadRewind)
        );
    }
    // The cursor has not moved, and nothing was lost.
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 2), (0, 3), (0, 4)]);
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 5);
}

#[test]
fn a_rewind_to_the_cursor_or_below_is_honoured() {
    let mut s = session();
    let mut log = log_with(4, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 2 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1)]);

    // To where the cursor stands: nothing changes.
    s.on_message(rewind(2), &mut log).unwrap();
    s.on_message(credit(Class::P0, CHARGE), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 2)]);

    // Back, and then the way forward is closed again above where it was put.
    s.on_message(rewind(1), &mut log).unwrap();
    assert_eq!(
        s.on_message(rewind(2), &mut log),
        Err(SessionError::BadRewind)
    );
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 1), (0, 2), (0, 3)]);
}

#[test]
fn a_rewind_after_a_reconnect_is_bounded_by_the_servers_mark() {
    let mut s = session();
    let mut log = log_with(4, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log).len(), 4);

    // The cursor of the new session starts at the mark, whatever an earlier one sent.
    s.on_disconnected();
    let again = welcome(&log, EPOCH, ACTIVE, [2, 0, 0], [0; 3]);
    connect(&mut s, &mut log, again);
    assert_eq!(
        s.on_message(rewind(3), &mut log),
        Err(SessionError::BadRewind)
    );
    s.on_message(rewind(2), &mut log).unwrap();
    s.on_message(rewind(0), &mut log).unwrap();
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1), (0, 2), (0, 3)]);
}

/// `(first_seq, cursor_seq)` of each frame a poll sends.
fn cursors(
    s: &mut Session<KeySigner>,
    log: &mut DurableLog<MemStorage>,
) -> Vec<(u64, Option<u64>)> {
    frames(s.poll(log, LATER).unwrap())
        .iter()
        .map(|b| (b.first_seq, b.cursor_seq))
        .collect()
}

#[test]
fn a_frame_states_where_the_cursor_stood_before_it() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    // Several frames before any Ack: each follows the one before it.
    assert_eq!(
        cursors(&mut s, &mut log),
        [(0, Some(0)), (1, Some(1)), (2, Some(2))]
    );

    // A new session starts from the server's mark.
    s.on_disconnected();
    let again = welcome(&log, EPOCH, ACTIVE, [1, 0, 0], [0; 3]);
    connect(&mut s, &mut log, again);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(cursors(&mut s, &mut log), [(1, Some(1)), (2, Some(2))]);

    // A Rewind puts it back to where the server asked from.
    s.on_message(rewind(1), &mut log).unwrap();
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(cursors(&mut s, &mut log), [(1, Some(1)), (2, Some(2))]);

    // A new epoch starts from nothing.
    s.on_disconnected();
    let new_epoch = welcome(&log, [0xe2; 16], ACTIVE, [0; 3], [0; 3]);
    connect(&mut s, &mut log, new_epoch);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(
        cursors(&mut s, &mut log),
        [(0, Some(0)), (1, Some(1)), (2, Some(2))]
    );
}

#[test]
fn a_frame_carries_a_check_over_its_fields() {
    let mut s = session();
    let mut log = log_with(2, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    for frame in frames(s.poll(&mut log, LATER).unwrap()) {
        assert!(frame.is_intact());
    }
}

#[test]
fn a_frame_after_dropped_sequences_states_the_cursor_below_its_first_sequence() {
    // The device says it stepped over the sequences itself. The server would otherwise have
    // to guess whether they were skipped or are still on their way.
    let mut s = session();
    let mut log = log_with(2, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, CHARGE + CHARGE / 2), &mut log)
        .unwrap();
    assert_eq!(cursors(&mut s, &mut log), [(0, Some(0)), (1, Some(1))]);

    log.skip(Class::P0, 5).unwrap();
    log.append(Class::P0, BOOT, 0, 1, &block(9)).unwrap();
    log.append(Class::P0, BOOT, 0, 1, &block(10)).unwrap();
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(cursors(&mut s, &mut log), [(7, Some(2)), (8, Some(8))]);
}

#[test]
fn a_frame_after_evicted_records_states_the_cursor_below_its_first_sequence() {
    let mut s = session();
    let mut log = log_with(5, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, CHARGE), &mut log).unwrap();
    assert_eq!(cursors(&mut s, &mut log), [(0, Some(0))]);

    // Records 1 and 2 are evicted before they were sent.
    let third = log.front_records(Class::P0, u64::MAX).unwrap()[2];
    assert_eq!(third.header.end_seq(), 3);
    log.evict_through(Class::P0, third.next_offset).unwrap();
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(cursors(&mut s, &mut log), [(3, Some(1)), (4, Some(4))]);
}

#[test]
fn a_frame_after_a_rotted_record_states_the_cursor_below_its_first_sequence() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    // The block of the second record rots.
    let second = log.front_records(Class::P0, u64::MAX).unwrap()[1];
    log.storage_mut()
        .corrupt(Class::P0, second.offset + HEADER_LEN as u64);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(cursors(&mut s, &mut log), [(0, Some(0))]);
    let lost = log.undeclared();
    assert_eq!(lost.len(), 1);
    log.release(lost[0]);
    assert_eq!(cursors(&mut s, &mut log), [(2, Some(1))]);
}

#[test]
fn credit_decides_what_is_sent_and_the_reported_state_does_not() {
    // The server withholds credit from a device it will not take data from. A state this
    // build has never heard of therefore needs no handling here.
    let mut s = session();
    let mut log = log_with(2, 0);
    let unclaimed = welcome(&log, EPOCH, DeviceState::Unclaimed as i32, [0; 3], [0; 3]);
    connect(&mut s, &mut log, unclaimed);
    assert_eq!(s.state(), DeviceState::Unclaimed);
    assert!(s.poll(&mut log, LATER).unwrap().is_empty());

    s.on_disconnected();
    let from_the_future = welcome(&log, EPOCH, 9, [0; 3], [0; 3]);
    connect(&mut s, &mut log, from_the_future);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log).len(), 2);
}

#[test]
fn messages_this_build_does_not_know_are_skipped_once_active() {
    let mut s = session();
    let mut log = log_with(1, 0);
    fresh(&mut s, &mut log);
    let unknown_class = [
        Envelope::of(Body::Credit(Credit { class: 7, bytes: 1 })),
        Envelope::of(Body::Rewind(
            Rewind {
                class: 7,
                from_seq: 0,
                check: Vec::new(),
            }
            .with_check(),
        )),
        Envelope::of(Body::Ack(
            Ack {
                class: 7,
                committed_next: 5,
                backed_up_next: 5,
                check: Vec::new(),
            }
            .with_check(),
        )),
        // What a message kind added later decodes to.
        Envelope::default(),
        // One only a device sends, and one that comes instead of a Welcome.
        Envelope::of(Body::Frame(Frame::default())),
        Envelope::of(Body::UpdateRequired(UpdateRequired::default())),
    ];
    let n = unknown_class.len() as u64;
    for msg in unknown_class {
        assert_eq!(s.on_message(msg, &mut log), Ok(Vec::new()));
    }
    assert_eq!(s.skipped(), n);
    assert_eq!(s.phase(), Phase::Active);
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 1);
}

#[test]
fn messages_out_of_place_are_errors() {
    let mut s = session();
    let mut log = log_with(0, 0);
    assert_eq!(
        s.on_message(credit(Class::P0, 1), &mut log),
        Err(SessionError::Unexpected)
    );

    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    let no_nonce = Envelope::of(Body::Challenge(Challenge::default()));
    assert_eq!(
        s.on_message(no_nonce, &mut log),
        Err(SessionError::BadChallenge)
    );
    let long_nonce = Envelope::of(Body::Challenge(Challenge {
        nonce: vec![7; 33],
        ..Challenge::default()
    }));
    assert_eq!(
        s.on_message(long_nonce, &mut log),
        Err(SessionError::BadChallenge)
    );
    s.on_message(challenge(), &mut log).unwrap();

    let short_epoch = Envelope::of(Body::Welcome(
        Welcome {
            protocol_version: PROTOCOL_VERSION,
            epoch: vec![1; 4],
            ..Welcome::default()
        }
        .with_check(),
    ));
    assert_eq!(
        s.on_message(short_epoch, &mut log),
        Err(SessionError::BadWelcome)
    );
    let version_not_offered = Envelope::of(Body::Welcome(
        Welcome {
            protocol_version: PROTOCOL_VERSION + 1,
            epoch: EPOCH.to_vec(),
            ..Welcome::default()
        }
        .with_check(),
    ));
    assert_eq!(
        s.on_message(version_not_offered, &mut log),
        Err(SessionError::BadWelcome)
    );
    assert_eq!(
        s.on_message(Envelope::default(), &mut log),
        Err(SessionError::Unexpected)
    );
}

/// A Welcome for the epoch already held, whose P0 mark carries `chain`.
fn welcome_with_chain(committed_next: u64, backed_up_next: u64, chain: &[u8]) -> Envelope {
    let mark = Mark {
        class: 0,
        committed_next,
        backed_up_next,
        chain: chain.to_vec(),
    };
    Envelope::of(Body::Welcome(
        Welcome {
            protocol_version: PROTOCOL_VERSION,
            state: ACTIVE,
            server_time_ms: 0,
            epoch: EPOCH.to_vec(),
            marks: vec![mark],
            check: Vec::new(),
            ..Default::default()
        }
        .with_check(),
    ))
}

#[test]
fn a_frame_carries_the_chain_after_its_last_block() {
    let mut s = session();
    let mut log = log_with(2, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    let sent = frames(s.poll(&mut log, LATER).unwrap());
    let records = log.read_all(Class::P0).unwrap();
    assert_eq!(sent[1].chain_after, records[1].header.chain_after());
}

#[test]
fn a_welcome_that_agrees_with_the_log_is_accepted() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_disconnected();
    let chain = log.read_all(Class::P0).unwrap()[1].header.chain_after();
    connect(&mut s, &mut log, welcome_with_chain(2, 0, &chain));
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 2)]);
}

#[test]
fn a_welcome_that_contradicts_the_log_is_answered_with_a_resync() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_disconnected();

    // Same epoch and a mark at the end of our log, but for content we never sent: the
    // sign of another device with our identity. Skipping to the mark would lose our data.
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    s.on_message(challenge(), &mut log).unwrap();
    let out = s
        .on_message(welcome_with_chain(3, 0, &[0xaa; 32]), &mut log)
        .unwrap();
    assert_eq!(out, [Envelope::of(Body::Resync(Resync {}))]);
    assert_eq!(s.phase(), Phase::AwaitWelcome);
    assert!(
        s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
            .unwrap()
            .is_empty()
    );
    // The server's Offer follows the Welcome it answered with the Resync.
    let offer = Envelope::of(Body::Offer(Offer::default()));
    assert_eq!(s.on_message(offer, &mut log), Ok(vec![]));

    let fresh_epoch = welcome(&log, [0xe9; 16], ACTIVE, [0; 3], [0; 3]);
    assert!(s.on_message(fresh_epoch, &mut log).unwrap().is_empty());
    assert_eq!((s.phase(), log.epoch()), (Phase::Active, Some([0xe9; 16])));
    assert!(
        s.poll(&mut log, LATER).unwrap().is_empty(),
        "credit from before the resync must not count"
    );
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1), (0, 2)]);
}

/// The Welcome of a reconnecting session, sent to a device that already holds `EPOCH`.
fn reconnect(
    s: &mut Session<KeySigner>,
    log: &mut DurableLog<MemStorage>,
    welcome: Envelope,
) -> Result<Vec<Envelope>, SessionError> {
    s.on_disconnected();
    s.on_connected(log, [0xB1; 32], 0).unwrap();
    s.on_message(challenge(), log).unwrap();
    s.on_message(welcome, log)
}

#[test]
fn a_mark_that_cannot_be_checked_is_refused() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);

    // Without a chain there is nothing to compare, and the marks would be trimmed against.
    for chain in [&[][..], &[0xaa; 4][..], &[0xaa; 16][..]] {
        let unchecked = welcome_with_chain(3, 3, chain);
        assert_eq!(
            reconnect(&mut s, &mut log, unchecked),
            Err(SessionError::BadWelcome)
        );
    }
    let chain = log.read_all(Class::P0).unwrap()[2].header.chain_after();
    let more_backed_up_than_committed = welcome_with_chain(3, 4, &chain);
    assert_eq!(
        reconnect(&mut s, &mut log, more_backed_up_than_committed),
        Err(SessionError::BadWelcome)
    );
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 3);
}

#[test]
fn a_mark_in_a_hole_of_the_log_is_answered_with_a_resync() {
    // This device holds three records it never sent, then dropped a block. Another device
    // with the same identity uploaded as far as sequence 8. No record of ours ends there, so
    // the mark cannot be compared; accepting it would discard the three records.
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    log.skip(Class::P0, 5).unwrap();

    let out = reconnect(&mut s, &mut log, welcome_with_chain(8, 8, &[0x99; 32])).unwrap();
    assert_eq!(out, [Envelope::of(Body::Resync(Resync {}))]);
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 3);
}

/// The same message with its check taken away, as a server that predates it would send it.
fn without_check(mut msg: Envelope) -> Envelope {
    match msg.body.as_mut() {
        Some(Body::Ack(a)) => a.check.clear(),
        Some(Body::Rewind(r)) => r.check.clear(),
        Some(Body::Welcome(w)) => w.check.clear(),
        other => panic!("no check on {other:?}"),
    }
    msg
}

/// The same message with `change` made to it on the way, after its check was taken.
fn damaged<F: FnOnce(&mut Body)>(mut msg: Envelope, change: F) -> Envelope {
    change(msg.body.as_mut().unwrap());
    msg
}

#[test]
fn an_ack_is_acted_on_only_with_its_check() {
    // One bit flipped on the way raised the backup mark inside the bounds the
    // device checks, and the device trimmed a record no backup held.
    let mut s = session();
    let mut log = log_with(4, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log).len(), 4);
    s.on_message(ack(4, 1), &mut log).unwrap();
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 3);

    let flipped = damaged(ack(4, 1), |b| {
        if let Body::Ack(a) = b {
            a.backed_up_next = 3;
        }
    });
    let wrong = damaged(ack(4, 3), |b| {
        if let Body::Ack(a) = b {
            a.check[0] ^= 1;
        }
    });
    for bad in [without_check(ack(4, 3)), flipped, wrong] {
        assert_eq!(s.on_message(bad, &mut log), Err(SessionError::BadCheck));
        assert_eq!(log.read_all(Class::P0).unwrap().len(), 3, "nothing trimmed");
        assert_eq!(log.backed_up_next(Class::P0), 1);
    }

    s.on_message(ack(4, 3), &mut log).unwrap();
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 1);
}

#[test]
fn an_ack_for_a_class_this_build_does_not_know_is_still_checked() {
    let mut s = session();
    let mut log = log_with(1, 0);
    fresh(&mut s, &mut log);
    let unknown = Envelope::of(Body::Ack(Ack {
        class: 7,
        committed_next: 5,
        backed_up_next: 5,
        check: Vec::new(),
    }));
    assert_eq!(s.on_message(unknown, &mut log), Err(SessionError::BadCheck));
}

#[test]
fn a_rewind_is_acted_on_only_with_its_check() {
    let mut s = session();
    let mut log = log_with(4, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 2 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1)]);

    let flipped = damaged(rewind(1), |b| {
        if let Body::Rewind(r) = b {
            r.from_seq = 0;
        }
    });
    let wrong = damaged(rewind(0), |b| {
        if let Body::Rewind(r) = b {
            r.check[7] ^= 0x80;
        }
    });
    for bad in [without_check(rewind(0)), flipped, wrong] {
        assert_eq!(s.on_message(bad, &mut log), Err(SessionError::BadCheck));
    }
    // The cursor has not moved.
    s.on_message(credit(Class::P0, CHARGE), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 2)]);

    s.on_message(rewind(0), &mut log).unwrap();
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1), (0, 2), (0, 3)]);
}

#[test]
fn a_welcome_is_believed_only_with_its_check() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
        .unwrap();
    assert_eq!(sent(&mut s, &mut log).len(), 3);
    let chain = log.read_all(Class::P0).unwrap()[2].header.chain_after();

    // A mark's backup raised by a flip, the epoch changed, the check missing or wrong.
    let backed_up = damaged(welcome_with_chain(3, 1, &chain), |b| {
        if let Body::Welcome(w) = b {
            w.marks[0].backed_up_next = 3;
        }
    });
    let epoch = damaged(welcome_with_chain(3, 1, &chain), |b| {
        if let Body::Welcome(w) = b {
            w.epoch[0] ^= 1;
        }
    });
    let wrong = damaged(welcome_with_chain(3, 3, &chain), |b| {
        if let Body::Welcome(w) = b {
            w.check[3] ^= 4;
        }
    });
    for bad in [
        without_check(welcome_with_chain(3, 3, &chain)),
        backed_up,
        epoch,
        wrong,
    ] {
        assert_eq!(
            reconnect(&mut s, &mut log, bad),
            Err(SessionError::BadCheck)
        );
        assert_eq!(s.phase(), Phase::AwaitWelcome);
        assert_eq!(log.epoch(), Some(EPOCH), "the epoch is kept");
        assert_eq!(log.read_all(Class::P0).unwrap().len(), 3, "nothing trimmed");
        assert_eq!(log.backed_up_next(Class::P0), 0);
    }

    let out = reconnect(&mut s, &mut log, welcome_with_chain(3, 1, &chain)).unwrap();
    assert!(out.is_empty());
    assert_eq!(s.phase(), Phase::Active);
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 2);
}

#[test]
fn a_first_welcome_is_believed_only_with_its_check() {
    // A first Welcome trims nothing, but it names the epoch the device adopts for good.
    let mut s = session();
    let mut log = log_with(2, 0);
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    s.on_message(challenge(), &mut log).unwrap();
    let bad = without_check(welcome(&log, EPOCH, ACTIVE, [0; 3], [0; 3]));
    assert_eq!(s.on_message(bad, &mut log), Err(SessionError::BadCheck));
    assert_eq!(log.epoch(), None);
    assert_eq!(s.phase(), Phase::AwaitWelcome);
}

#[test]
fn the_auth_signs_the_channel_binding() {
    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    let out = s.on_message(challenge(), &mut log).unwrap();
    let Some(Body::Auth(auth)) = &out[0].body else {
        panic!("expected an Auth")
    };
    let key = KeySigner::from_seed([5; 32]).public_key();
    assert!(verify(
        &key,
        &auth_message(&[7; 32], &DEVICE, HOST, &[0xB1; 32]),
        &auth.signature
    ));
    assert!(!verify(
        &key,
        &auth_message(&[7; 32], &DEVICE, HOST, &[0xB2; 32]),
        &auth.signature
    ));
}

fn refused(challenge: Envelope) {
    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    assert_eq!(
        s.on_message(challenge, &mut log),
        Err(SessionError::BadIdentity)
    );
    assert_eq!(s.phase(), Phase::AwaitChallenge);
}

#[test]
fn an_honest_challenge_is_answered() {
    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    let out = s
        .on_message(
            challenge_from(&keys::identity(1, HOST, &keys::RELEASE), [0xB1; 32], HOST),
            &mut log,
        )
        .unwrap();
    assert!(matches!(out[0].body, Some(Body::Auth(_))));
}

#[test]
fn a_relayed_challenge_is_refused() {
    refused(challenge_from(
        &keys::identity(1, HOST, &keys::RELEASE),
        [0xB2; 32],
        HOST,
    ));
}

#[test]
fn a_rogue_certificate_is_refused() {
    refused(challenge_from(
        &keys::identity(1, HOST, &keys::ROGUE),
        [0xB1; 32],
        HOST,
    ));
}

#[test]
fn a_revoked_certificate_is_refused() {
    let mut s = Session::new(cfg(), KeySigner::from_seed([5; 32]), keys::store(2, &[]));
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    let c = challenge_from(&keys::identity(1, HOST, &keys::RELEASE), [0xB1; 32], HOST);
    assert_eq!(s.on_message(c, &mut log), Err(SessionError::BadIdentity));

    let mut s = Session::new(cfg(), KeySigner::from_seed([5; 32]), keys::store(1, &[3]));
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    let c = challenge_from(&keys::identity(3, HOST, &keys::RELEASE), [0xB1; 32], HOST);
    assert_eq!(s.on_message(c, &mut log), Err(SessionError::BadIdentity));
}

#[test]
fn a_certificate_for_another_host_is_refused() {
    refused(challenge_from(
        &keys::identity(1, "other.test", &keys::RELEASE),
        [0xB1; 32],
        "other.test",
    ));
}

#[test]
fn a_certificate_for_other_hardware_is_refused() {
    let id = |hardware| keys::identity_for(1, HOST, &[hardware], &keys::RELEASE);
    refused(challenge_from(&id("sl-other"), [0xB1; 32], HOST));

    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    let c = challenge_from(&id(keys::HARDWARE_ID), [0xB1; 32], HOST);
    assert!(s.on_message(c, &mut log).is_ok());
}

#[test]
fn a_challenge_without_a_proof_is_refused() {
    refused(Envelope::of(Body::Challenge(Challenge {
        nonce: vec![7; 32],
        ..Challenge::default()
    })));
}

#[test]
fn the_hello_names_the_trust_store_version() {
    let mut s = session();
    let log = log_with(0, 0);
    let Some(Body::Hello(h)) = s.on_connected(&log, [0xB1; 32], 0).unwrap().body else {
        panic!("expected Hello");
    };
    assert_eq!(h.trust_version, 1);
    let mut newer = keys::store(1, &[]);
    newer.version = 7;
    s.set_trust(newer);
    let Some(Body::Hello(h)) = s.on_connected(&log, [0xB1; 32], 0).unwrap().body else {
        panic!("expected Hello");
    };
    assert_eq!(h.trust_version, 7);
}

#[test]
fn a_trust_version_past_32_bits_is_stated_as_the_largest() {
    let mut s = session();
    let mut newer = keys::store(1, &[]);
    newer.version = u64::from(u32::MAX) + 1;
    s.set_trust(newer);
    let hello = s.on_connected(&log_with(0, 0), [0xB1; 32], 0).unwrap();
    let Some(Body::Hello(h)) = hello.body else {
        panic!("expected Hello");
    };
    assert_eq!(h.trust_version, u32::MAX);
}

#[test]
fn a_trust_store_set_later_is_the_one_checked() {
    let mut s = session();
    let mut log = log_with(0, 0);
    s.set_trust(keys::store(2, &[]));
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    assert_eq!(
        s.on_message(challenge(), &mut log),
        Err(SessionError::BadIdentity)
    );
}

/// A fresh-epoch Welcome stamped with the server's clock `server_time_ms`.
fn welcome_at(server_time_ms: u64) -> Envelope {
    Envelope::of(Body::Welcome(
        Welcome {
            protocol_version: PROTOCOL_VERSION,
            state: ACTIVE,
            server_time_ms,
            epoch: EPOCH.to_vec(),
            marks: Vec::new(),
            check: Vec::new(),
            ..Default::default()
        }
        .with_check(),
    ))
}

#[test]
fn quality_is_the_log2_of_the_round_trip() {
    use sl_core::session::anchor_quality;
    assert_eq!(anchor_quality(0), 0);
    assert_eq!(anchor_quality(1), 1);
    assert_eq!(anchor_quality(3), 2);
    assert_eq!(anchor_quality(1023), 10);
    assert_eq!(anchor_quality(1024), 11);
    assert_eq!(anchor_quality(u64::MAX), 64);
}

#[test]
fn an_authenticated_welcome_gives_a_server_anchor() {
    use sl_core::session::anchor_quality;
    use sl_proto::record::AnchorSource;
    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 10_000).unwrap();
    s.on_message(challenge(), &mut log).unwrap();
    s.on_message(welcome_at(1_767_225_600_000), &mut log)
        .unwrap();
    let a = s.take_anchor(10_300).expect("an anchor");
    assert_eq!(a.mono_ms, 10_300);
    assert_eq!(a.utc_ms, 1_767_225_600_000);
    assert_eq!(a.source, AnchorSource::Server);
    assert_eq!(a.quality, anchor_quality(300));
    assert_eq!((a.valid, a.leap), (true, Leap::None));
    assert_eq!(s.take_anchor(10_400), None, "taken once");
}

#[test]
fn a_zero_server_time_gives_no_anchor() {
    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 10_000).unwrap();
    s.on_message(challenge(), &mut log).unwrap();
    s.on_message(welcome_at(0), &mut log).unwrap();
    assert_eq!(s.take_anchor(10_300), None);
}

#[test]
fn a_welcome_that_fails_its_check_gives_no_anchor() {
    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 10_000).unwrap();
    s.on_message(challenge(), &mut log).unwrap();
    let mut bad = welcome_at(1_767_225_600_000);
    if let Some(Body::Welcome(w)) = &mut bad.body {
        w.server_time_ms += 1; // the check no longer matches
    }
    assert_eq!(s.on_message(bad, &mut log), Err(SessionError::BadCheck));
    assert_eq!(s.take_anchor(10_300), None);
}

/// `msg`, a Welcome, stamped with the server's clock `t` and checked again.
fn stamped(mut msg: Envelope, t: u64) -> Envelope {
    let Some(Body::Welcome(w)) = msg.body else {
        panic!("not a Welcome")
    };
    msg.body = Some(Body::Welcome(
        Welcome {
            server_time_ms: t,
            ..w
        }
        .with_check(),
    ));
    msg
}

#[test]
fn a_welcome_answered_with_a_resync_gives_no_anchor() {
    let mut s = session();
    let mut log = log_with(3, 0);
    fresh(&mut s, &mut log);
    s.on_disconnected();
    s.on_connected(&log, [0xB1; 32], 10_000).unwrap();
    s.on_message(challenge(), &mut log).unwrap();
    let diverged = stamped(welcome_with_chain(3, 0, &[0xaa; 32]), 1_767_225_600_000);
    let out = s.on_message(diverged, &mut log).unwrap();
    assert_eq!(out, [Envelope::of(Body::Resync(Resync {}))]);
    assert_eq!(s.take_anchor(10_300), None);
}

#[test]
fn a_disconnect_before_the_anchor_is_taken_drops_it() {
    let mut s = session();
    let mut log = log_with(0, 0);
    s.on_connected(&log, [0xB1; 32], 10_000).unwrap();
    s.on_message(challenge(), &mut log).unwrap();
    s.on_message(welcome_at(1_767_225_600_000), &mut log)
        .unwrap();
    s.on_disconnected();
    assert_eq!(s.take_anchor(10_300), None);
}

#[test]
fn the_hello_names_what_runs() {
    let mut s = session();
    let log = log_with(0, 0);
    s.set_running(ArtifactKind::Tables, 7);
    s.set_running(ArtifactKind::Configuration, 8);
    s.set_running(ArtifactKind::Firmware, 9);
    s.set_running(ArtifactKind::Trust, 99);
    let Some(Body::Hello(hello)) = s.on_connected(&log, [0xB1; 32], 0).unwrap().body else {
        panic!("expected Hello");
    };
    assert_eq!(
        (
            hello.table_version,
            hello.config_version,
            hello.firmware_version
        ),
        (7, 8, 9)
    );
    assert_eq!(hello.trust_version, 1);
}

#[test]
fn the_session_lets_control_messages_pass() {
    let mut s = session();
    let mut log = log_with(0, 0);
    let offer = || Envelope::of(Body::Offer(Offer::default()));
    let chunk = || {
        Envelope::of(Body::Chunk(Chunk {
            kind: 1,
            version: 1,
            offset: 0,
            bytes: vec![],
        }))
    };
    assert_eq!(
        s.on_message(offer(), &mut log),
        Err(SessionError::Unexpected)
    );
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    assert_eq!(
        s.on_message(chunk(), &mut log),
        Err(SessionError::Unexpected)
    );
    s.on_message(challenge(), &mut log).unwrap();
    assert_eq!(s.phase(), Phase::AwaitWelcome);
    assert_eq!(s.on_message(offer(), &mut log), Ok(vec![]));
    assert_eq!(
        s.on_message(chunk(), &mut log),
        Err(SessionError::Unexpected)
    );
    fresh(&mut s, &mut log);
    assert_eq!(s.on_message(offer(), &mut log), Ok(vec![]));
    assert_eq!(s.on_message(chunk(), &mut log), Ok(vec![]));
}

/// A session whose server has proved who it is and has not answered the Auth yet.
fn awaiting_welcome(log: &mut DurableLog<MemStorage>) -> Session<KeySigner> {
    let mut s = session();
    s.on_connected(log, [0xB1; 32], 0).unwrap();
    s.on_message(challenge(), log).unwrap();
    assert_eq!(s.phase(), Phase::AwaitWelcome);
    s
}

fn update_required(protocol_versions: &[u32]) -> Envelope {
    Envelope::of(Body::UpdateRequired(UpdateRequired {
        protocol_versions: protocol_versions.to_vec(),
    }))
}

#[test]
fn a_state_from_a_later_server_is_treated_as_hold() {
    let mut log = log_with(0, 0);
    let mut s = awaiting_welcome(&mut log);
    let later = welcome(&log, EPOCH, 9, [0; 3], [0; 3]);
    s.on_message(later, &mut log).unwrap();
    assert_eq!(s.state(), DeviceState::Hold);
}

#[test]
fn an_update_only_session_uploads_nothing() {
    let mut log = log_with(2, 1);
    let mut s = awaiting_welcome(&mut log);
    let out = s.on_message(update_required(&[7, 8]), &mut log);
    assert_eq!(out, Ok(vec![]));
    assert_eq!(s.phase(), Phase::UpdateOnly);
    assert_eq!(s.server_versions(), [7, 8]);
    assert_eq!(s.take_anchor(1), None);
    // Not even with credit, which a server never gives here, nor when asked to.
    s.on_message(credit(Class::P0, 1 << 20), &mut log).unwrap();
    s.send_now();
    assert_eq!(s.poll(&mut log, LATER), Ok(vec![]));
    assert_eq!(log.epoch(), None);

    // The next server may be able to: what was held goes to it.
    s.on_disconnected();
    assert!(s.server_versions().is_empty());
    fresh(&mut s, &mut log);
    s.on_message(credit(Class::P0, 1 << 20), &mut log).unwrap();
    s.on_message(credit(Class::P1, 1 << 20), &mut log).unwrap();
    assert_eq!(sent(&mut s, &mut log), [(0, 0), (0, 1), (1, 0)]);
}

#[test]
fn what_does_not_belong_in_an_update_only_session_is_skipped() {
    let mut log = log_with(2, 0);
    let mut s = awaiting_welcome(&mut log);
    s.on_message(update_required(&[7]), &mut log).unwrap();
    let strange = [
        Envelope::default(),
        challenge(),
        welcome(&log, EPOCH, ACTIVE, [0; 3], [0; 3]),
        credit(Class::P0, 9),
        // Neither bounded nor intact: not looked at.
        ack(50, 60),
        Envelope::of(Body::Rewind(Rewind::default())),
        Envelope::of(Body::Frame(Frame::default())),
        Envelope::of(Body::Resync(Resync {})),
        update_required(&[9]),
    ];
    let n = strange.len() as u64;
    for msg in strange {
        assert_eq!(s.on_message(msg, &mut log), Ok(vec![]));
        assert_eq!(s.phase(), Phase::UpdateOnly);
    }
    assert_eq!(s.skipped(), n);
    assert_eq!(s.server_versions(), [7]);
    assert_eq!(log.epoch(), None);
    assert_eq!(log.read_all(Class::P0).unwrap().len(), 2);
    // These two do belong, and are the control lane's.
    s.on_message(Envelope::of(Body::Offer(Offer::default())), &mut log)
        .unwrap();
    s.on_message(Envelope::of(Body::Chunk(Chunk::default())), &mut log)
        .unwrap();
    assert_eq!(s.skipped(), n);
}

#[test]
fn an_update_is_only_required_of_a_device_that_has_proved_itself() {
    let mut log = log_with(1, 0);
    let mut s = session();
    let unexpected = Err(SessionError::Unexpected);
    assert_eq!(s.on_message(update_required(&[7]), &mut log), unexpected);
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    assert_eq!(s.on_message(update_required(&[7]), &mut log), unexpected);
    assert_eq!(s.phase(), Phase::AwaitChallenge);
    assert!(s.server_versions().is_empty());
    assert_eq!(s.on_message(Envelope::default(), &mut log), unexpected);
    assert_eq!(s.skipped(), 0);
}

#[test]
fn an_active_session_knows_what_its_server_speaks() {
    let mut log = log_with(0, 0);
    let mut s = awaiting_welcome(&mut log);
    let welcome = Welcome {
        protocol_version: PROTOCOL_VERSION,
        epoch: EPOCH.to_vec(),
        protocol_versions: vec![PROTOCOL_VERSION, 5],
        ..Default::default()
    };
    s.on_message(Envelope::of(Body::Welcome(welcome.with_check())), &mut log)
        .unwrap();
    assert_eq!(s.server_versions(), [PROTOCOL_VERSION, 5]);
}

/// Storage in which one read fails: of those made while `armed`, the one `left` counts down to.
struct OneBadRead {
    mem: MemStorage,
    armed: Rc<Cell<bool>>,
    left: Cell<u32>,
}

impl Storage for OneBadRead {
    fn capacity(&self) -> u64 {
        self.mem.capacity()
    }
    fn start(&self, class: Class) -> u64 {
        self.mem.start(class)
    }
    fn end(&self, class: Class) -> u64 {
        self.mem.end(class)
    }
    fn append(&mut self, class: Class, data: &[u8]) -> Result<(), StorageError> {
        self.mem.append(class, data)
    }
    fn read(&self, class: Class, offset: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        if self.armed.get() && self.left.get() > 0 {
            self.left.set(self.left.get() - 1);
            if self.left.get() == 0 {
                return Err(StorageError::Io);
            }
        }
        self.mem.read(class, offset, buf)
    }
    fn trim_front(&mut self, class: Class, new_start: u64) -> Result<(), StorageError> {
        self.mem.trim_front(class, new_start)
    }
    fn truncate(&mut self, class: Class, new_end: u64) -> Result<(), StorageError> {
        self.mem.truncate(class, new_end)
    }
    fn read_meta(&self, slot: usize) -> Result<Option<Vec<u8>>, StorageError> {
        self.mem.read_meta(slot)
    }
    fn write_meta(&mut self, slot: usize, data: &[u8]) -> Result<(), StorageError> {
        self.mem.write_meta(slot, data)
    }
}

/// A backlog goes to a server that acknowledges every frame and gives its charge back, while the
/// `fail_at`th read of the polls fails, and only that one. A frame built before the fault has
/// spent its credit, so it must go: P0 here runs out of credit in its first poll, and would
/// otherwise wait for an Ack that cannot come. Returns whether there was such a read.
fn deliver_with_one_bad_read(fail_at: u32, rotted: bool) -> bool {
    const RECORDS: [u64; 3] = [12, 3, 0];
    let armed = Rc::new(Cell::new(false));
    let storage = OneBadRead {
        mem: MemStorage::new(1 << 20),
        armed: armed.clone(),
        left: Cell::new(fail_at),
    };
    let (mut log, _) = DurableLog::open(storage).unwrap();
    for class in Class::ALL {
        for k in 0..RECORDS[class.index()] {
            log.append(class, BOOT, 0, 1, &block(k as u8)).unwrap();
        }
    }
    if rotted {
        // In the block of P0's sixth record.
        let at = log.storage().start(Class::P0)
            + log.storage().end(Class::P0) / RECORDS[0] * 5
            + HEADER_LEN as u64
            + 10;
        log.storage_mut().mem.corrupt(Class::P0, at);
    }
    let mut s = Session::new(
        SessionConfig {
            limits: Limits {
                max_records: 2,
                ..Limits::default()
            },
            ..cfg()
        },
        KeySigner::from_seed([5; 32]),
        keys::store(1, &[]),
    );
    s.on_connected(&log, [0xB1; 32], 0).unwrap();
    s.on_message(challenge(), &mut log).unwrap();
    let (blank, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
    s.on_message(welcome(&blank, EPOCH, ACTIVE, [0; 3], [0; 3]), &mut log)
        .unwrap();
    for class in Class::ALL {
        s.on_message(credit(class, 2 * CHARGE), &mut log).unwrap();
    }

    let mut faults = 0;
    let mut arrived = [const { Vec::new() }; 3];
    let mut mark = [0; 3];
    let mut declared = 0;
    for _ in 0..40 {
        // The recorder's tick between two polls declares what the last one found.
        for lost in log.undeclared() {
            log.release(lost);
            declared += 1;
        }
        armed.set(true);
        let polled = s.poll(&mut log, LATER);
        armed.set(false);
        let sent = match polled {
            Ok(sent) => frames(sent),
            Err(e) => {
                assert_eq!(e, StorageError::Io);
                faults += 1;
                continue;
            }
        };
        for frame in sent {
            let i = frame.class as usize;
            assert_eq!(frame.cursor_seq, Some(mark[i]), "read {fail_at}");
            mark[i] = frame.end_seq;
            arrived[i].extend(frame.first_seq..frame.end_seq);
            let ack = Ack {
                class: frame.class,
                committed_next: frame.end_seq,
                backed_up_next: 0,
                check: Vec::new(),
            };
            s.on_message(Envelope::of(Body::Ack(ack.with_check())), &mut log)
                .unwrap();
            s.on_message(credit(Class::ALL[i], CHARGE), &mut log)
                .unwrap();
        }
    }
    for class in Class::ALL {
        let whole: Vec<u64> = (0..RECORDS[class.index()])
            .filter(|seq| !(rotted && class == Class::P0 && *seq == 5))
            .collect();
        assert_eq!(arrived[class.index()], whole, "read {fail_at}, {class:?}");
    }
    assert_eq!(declared, usize::from(rotted), "read {fail_at}");
    let met = log.storage().left.get() == 0;
    assert_eq!(faults, u32::from(met), "read {fail_at}: reported once");
    met
}

#[test]
fn one_failed_read_in_a_poll_costs_no_frame_and_is_reported() {
    for rotted in [false, true] {
        let reads = (1..)
            .take_while(|n| deliver_with_one_bad_read(*n, rotted))
            .count();
        assert!(reads > 100, "{reads} reads");
    }
}

#[test]
fn a_fault_met_after_a_frame_was_built_outlives_the_connection() {
    let armed = Rc::new(Cell::new(false));
    let storage = |left| OneBadRead {
        mem: MemStorage::new(1 << 20),
        armed: armed.clone(),
        left: Cell::new(left),
    };
    let mut held_back = 0;
    for fail_at in 1..60 {
        let (mut log, _) = DurableLog::open(storage(fail_at)).unwrap();
        for k in 0..3 {
            log.append(Class::P0, BOOT, 0, 1, &block(k)).unwrap();
        }
        let mut s = session();
        s.on_connected(&log, [0xB1; 32], 0).unwrap();
        s.on_message(challenge(), &mut log).unwrap();
        let (blank, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
        s.on_message(welcome(&blank, EPOCH, ACTIVE, [0; 3], [0; 3]), &mut log)
            .unwrap();
        s.on_message(credit(Class::P0, 10 * CHARGE), &mut log)
            .unwrap();
        armed.set(true);
        let first = s.poll(&mut log, LATER);
        armed.set(false);
        if log.storage().left.get() == 0 && first.is_ok() {
            held_back += 1;
            assert!(!first.unwrap().is_empty());
            s.on_disconnected();
            assert_eq!(s.poll(&mut log, LATER), Err(StorageError::Io));
            assert_eq!(s.poll(&mut log, LATER), Ok(Vec::new()));
        }
    }
    assert!(held_back > 0);
}
