//! Findings of the adversary hunter. ADV-001 to ADV-005 are fixed, and their tests now guard
//! against them coming back; see `findings/ADV-00*.md`.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use sl_core::log::DurableLog;
use sl_core::mem_storage::MemStorage;
use sl_core::session::{Session, SessionConfig, SessionError};
use sl_proto::auth::{KeySigner, Signer, auth_message};
use sl_proto::block::{Block, MAX_BLOCK_BYTES, block_hash};
use sl_proto::compress::{Compression, compress};
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::varint::put_u64;
use sl_proto::wire::{
    Ack, Auth, Batch, Body, Credit, DeviceState, Envelope, Hello, Rewind, Welcome,
};
use sl_server_core::test_identity;
use sl_sim::refserver::{Alert, RefServer, SessionId};

/// Counts live heap bytes, so a test can measure the high point of one call. Other tests in
/// this binary can only raise a reading, never lower it.
struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
        PEAK.fetch_max(now, Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Held by every test in this binary while it allocates, so that no other test raises the
/// high point `peak_during` reads. A scenario run allocates a 64 MiB store, and ADV-005's
/// test, no longer ignored, made the reading of ADV-002's test fail now and then.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Run a scenario as `sl_hunt::check` does, with no other test allocating meanwhile.
fn check(s: &sl_hunt::op::Scenario) {
    let _serial = serial();
    sl_hunt::check(s);
}

fn peak_during<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let _serial = serial();
    let base = CURRENT.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let out = f();
    (out, PEAK.load(Ordering::Relaxed) - base)
}

const ID: [u8; 16] = [4; 16];
const SEED: [u8; 32] = [9; 32];

fn sample_block(n: u64) -> Vec<u8> {
    let mut b = Block::new(3, 1);
    for i in 0..n {
        b.push_sample(1, i * 1000, Value::F64(i as f64 * 0.5));
        b.push_sample(2, i * 1000, Value::I64(i as i64));
    }
    let mut out = Vec::new();
    b.encode(&mut out);
    out
}

/// P0 holds four frames: [0,2) [2,6) [6,12) [12,20).
fn filled_log() -> DurableLog<MemStorage> {
    let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
    for n in 1..5 {
        let raw = sample_block(n);
        log.append(Class::P0, 0, block_hash(&raw), (2 * n) as u32, &raw)
            .unwrap();
    }
    log
}

fn send(s: &mut Session<KeySigner>, log: &mut DurableLog<MemStorage>, body: Body) -> Vec<Envelope> {
    s.on_message(Envelope::of(body), log)
        .expect("the device accepts the message")
}

/// A session made Active by a server that issues a fresh epoch, so nothing has been sent.
fn active_session(log: &mut DurableLog<MemStorage>) -> Session<KeySigner> {
    let mut s = Session::new(
        SessionConfig {
            device_id: ID,
            hostname: "h".into(),
            hardware_id: test_identity::HARDWARE_ID.into(),
            firmware_version: 1,
            config_version: 1,
            table_version: 1,
            max_batches_per_poll: 64,
        },
        KeySigner::from_seed(SEED),
        test_identity::trust(),
    );
    s.on_connected(log, sl_sim::TEST_BINDING, 0).unwrap();
    send(
        &mut s,
        log,
        Body::Challenge(test_identity::challenge(
            "h",
            &sl_sim::TEST_BINDING,
            [1; 32],
            &ID,
        )),
    );
    send(
        &mut s,
        log,
        Body::Welcome(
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
        ),
    );
    s
}

fn held(log: &DurableLog<MemStorage>, class: Class) -> Vec<(u64, u64)> {
    log.read_all(class)
        .unwrap()
        .iter()
        .map(|f| (f.header.first_seq, f.end_seq()))
        .collect()
}

/// Sequence ranges of every Batch in `out`.
fn sent(out: &[Envelope]) -> Vec<(u64, u64)> {
    out.iter()
        .filter_map(|e| match &e.body {
            Some(Body::Batch(b)) => Some((b.first_seq, b.first_seq + u64::from(b.count))),
            _ => None,
        })
        .collect()
}

/// The rule: a server can make a device discard only what it has actually been sent. A Rewind
/// forward moved the upload cursor past frames that were never sent; the next batch raised
/// `sent_next` above them, and an Ack up to that batch trimmed them. The device now refuses such a
/// Rewind, which closes the connection. This test goes on as a server would that kept talking to a
/// shell that did not close: the cursor has not moved, so nothing leaves the log that was not sent
/// first.
#[test]
fn adv_001_rewind_forward_then_ack_trims_frames_never_sent() {
    let _serial = serial();
    let mut log = filled_log();
    let mut s = active_session(&mut log);
    let all = vec![(0, 2), (2, 6), (6, 12), (12, 20)];
    assert_eq!(held(&log, Class::P0), all);

    // The hostile server tries to skip the cursor to the last frame, or past the end.
    for from_seq in [12, 20, u64::MAX] {
        // A hostile server takes the check over whatever it chooses to claim.
        let rewind = Body::Rewind(
            Rewind {
                class: 0,
                from_seq,
                check: Vec::new(),
            }
            .with_check(),
        );
        assert_eq!(
            s.on_message(Envelope::of(rewind), &mut log),
            Err(SessionError::BadRewind),
            "a Rewind to {from_seq} with nothing sent"
        );
    }
    // An Ack for frames the Rewind would have stepped over is refused as before.
    let ack = Body::Ack(
        Ack {
            class: 0,
            committed_next: 20,
            backed_up_next: 20,
            check: Vec::new(),
        }
        .with_check(),
    );
    assert!(s.on_message(Envelope::of(ack.clone()), &mut log).is_err());
    assert_eq!(
        held(&log, Class::P0),
        all,
        "nothing was sent, so nothing may go"
    );

    // It grants credit all the same. The upload starts from the first frame, not the last.
    send(
        &mut s,
        &mut log,
        Body::Credit(Credit {
            class: 0,
            bytes: 1 << 20,
        }),
    );
    let out = s.poll(&mut log).unwrap();
    assert_eq!(sent(&out), all, "every frame went out, in order");

    // Now the same Ack names only what was sent.
    let accepted = s.on_message(Envelope::of(ack), &mut log).is_ok();
    let was_sent = sent(&out);
    let still_held = held(&log, Class::P0);
    let lost: Vec<_> = all
        .iter()
        .filter(|r| !still_held.contains(r) && !was_sent.contains(r))
        .collect();
    assert!(
        lost.is_empty(),
        "Ack accepted: {accepted}; frames trimmed although never sent: {lost:?}"
    );
}

/// A server with one registered device whose session is Active, as a real handshake leaves it.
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

/// A valid block just under `MAX_BLOCK_BYTES`: one Bool column of `n` samples, two bytes each.
fn widest_block() -> (Vec<u8>, u32) {
    let n = (MAX_BLOCK_BYTES - 32) / 2;
    let mut raw = vec![1u8];
    for _ in 0..5 {
        put_u64(&mut raw, 0); // boot, table, defines, anchors, gaps
    }
    put_u64(&mut raw, 1); // one column
    put_u64(&mut raw, 1); // local id
    raw.push(4); // Bool
    put_u64(&mut raw, n as u64);
    raw.extend(std::iter::repeat_n(0u8, 2 * n)); // time deltas, then values
    assert!(raw.len() <= MAX_BLOCK_BYTES);
    (raw, n as u32)
}

/// Decoding hostile bytes may allocate at most 4 x MAX_BLOCK_BYTES, and a batch's record count is
/// held to its limit before anything is decompressed. A batch that claims one record but carries a
/// zstd-packed block of half a million passed the claim check, was decompressed, and was decoded
/// into per-sample structures ~40x the input's size. The block is now decoded only as far as the
/// claim.
#[test]
fn adv_002_a_lying_record_count_lets_a_small_batch_allocate_40x_max_block() {
    let (raw, n) = widest_block();
    let block = compress(Compression::Zstd, &raw).unwrap();
    let wire_len = block.len();
    let (mut server, sid) = active_server();
    let mut batch = Batch {
        class: 0,
        first_seq: 0,
        count: 1, // the claim the limit checks; the block holds `n`
        format_version: 1,
        compression: Compression::Zstd as u32,
        hash: block_hash(&raw).to_vec(),
        block,
        chain: vec![0; 16],
        cursor_seq: Some(0),
        check: Vec::new(),
    };
    batch.check = batch.header_check().to_vec();
    let (reply, peak) = peak_during(|| server.on_message(sid, Envelope::of(Body::Batch(batch))));
    assert!(!reply.close);
    assert!(
        server
            .alerts
            .contains(&Alert::Quarantined(ID, Class::P0, 0)),
        "the count mismatch is caught"
    );
    let limit = 4 * MAX_BLOCK_BYTES;
    assert!(
        peak <= limit,
        "a {wire_len}-byte batch claiming 1 record (holding {n}) made the server allocate \
         {peak} bytes, limit {limit}"
    );
}

/// Byzantine: two batches swapped in flight. The later one was taken as a gap left by eviction
/// (`first_seq > committed_next`), so the earlier one then looked like a resend
/// (`end <= committed_next`) and was acknowledged without being stored. After a backup the
/// device trimmed it: lost, with no gap and no alert. The later batch now states a cursor
/// that is not the server's mark, and the session is closed instead.
#[test]
fn adv_003_reordered_batches_ack_the_earlier_one_unstored() {
    #[allow(unused_imports)]
    use sl_hunt::op::{Dir::*, Op::*, Profile, Scenario};
    let s = Scenario {
        profile: Profile::Byzantine,
        devices: 2,
        capacity: 67108864,
        zstd: true,
        ops: vec![
            Connect { dev: 1 },
            Pump { dev: 1 },
            Record { dev: 1, seconds: 6 },
            Deliver {
                dev: 1,
                dir: Up,
                n: 1,
            },
            Reorder { dev: 1, dir: Up },
            Pump { dev: 1 },
            Backup,
            Pump { dev: 1 },
        ],
    };
    check(&s);
}

/// ADV-003 variant: the same swap, then a fresh epoch (a flipped bit in the next Hello's epoch)
/// makes the device upload everything again, and the skipped block lands after its successor.
#[test]
fn adv_003_variant_out_of_order_after_fresh_epoch() {
    #[allow(unused_imports)]
    use sl_hunt::op::{Dir::*, Op::*, Profile, Scenario};
    let s = Scenario {
        profile: Profile::Byzantine,
        devices: 3,
        capacity: 67108864,
        zstd: true,
        ops: vec![
            Connect { dev: 2 },
            Record {
                dev: 2,
                seconds: 23,
            },
            Pump { dev: 2 },
            Record {
                dev: 2,
                seconds: 27,
            },
            Deliver {
                dev: 2,
                dir: Up,
                n: 1,
            },
            Record {
                dev: 2,
                seconds: 25,
            },
            Reorder { dev: 2, dir: Up },
            Pump { dev: 2 },
            Connect { dev: 2 },
            BitFlip {
                dev: 2,
                dir: Up,
                at: 3853,
            },
            Pump { dev: 2 },
        ],
    };
    check(&s);
}

/// Byzantine: a bit flipped in a batch's block in flight. The server found the hash did not
/// match, quarantined the damaged bytes and still advanced the mark, so the device trimmed
/// its own intact copy at the next backup. The server now closes the session without an Ack.
#[test]
fn adv_004_a_batch_damaged_in_flight_is_acked_and_the_intact_copy_trimmed() {
    #[allow(unused_imports)]
    use sl_hunt::op::{Dir::*, Op::*, Profile, Scenario};
    let s = Scenario {
        profile: Profile::Byzantine,
        devices: 3,
        capacity: 67108864,
        zstd: true,
        ops: vec![
            Connect { dev: 2 },
            Pump { dev: 2 },
            Record { dev: 2, seconds: 6 },
            Deliver {
                dev: 2,
                dir: Up,
                n: 1,
            },
            BitFlip {
                dev: 2,
                dir: Up,
                at: 292,
            },
            Pump { dev: 2 },
            Backup,
            Deliver {
                dev: 2,
                dir: Down,
                n: 1,
            },
        ],
    };
    check(&s);
}

/// ADV-004 variant: the damaged batch is the last one, and the loss shows at the heal.
#[test]
fn adv_004_variant_lost_at_heal() {
    #[allow(unused_imports)]
    use sl_hunt::op::{Dir::*, Op::*, Profile, Scenario};
    let s = Scenario {
        profile: Profile::Byzantine,
        devices: 3,
        capacity: 67108864,
        zstd: true,
        ops: vec![
            Connect { dev: 2 },
            Record {
                dev: 2,
                seconds: 10,
            },
            Pump { dev: 2 },
            Record { dev: 2, seconds: 3 },
            Deliver {
                dev: 2,
                dir: Up,
                n: 1,
            },
            BitFlip {
                dev: 2,
                dir: Up,
                at: 2742,
            },
            Deliver {
                dev: 2,
                dir: Up,
                n: 1,
            },
        ],
    };
    check(&s);
}

/// Byzantine: one bit flipped in an Ack on its way to the device raised `backed_up_next` from
/// 33 to 35, still within what was committed and sent. The device trimmed a frame no backup
/// held, and a restore then lost the server's copy. An Ack now carries a check over its
/// fields, and the device acts on none that fails it.
///
/// The Ack grew from 6 bytes to 16 with the check, so this `at` now lands on byte 5 of the
/// check, not on `backed_up_next`. In a 16-byte message `BitFlip` flips bit `i % 8` of byte
/// `i`, so the one bit of byte 5 (`backed_up_next`, 33) it can reach lowers the mark to 1 and
/// cannot raise it. The flip as found is pinned instead by
/// `crates/sl-core/tests/session.rs::an_ack_is_acted_on_only_with_its_check`, and every bit of
/// every Ack by `explore_adversary_r2.rs::adv_005_one_bit_flipped_anywhere_in_a_server_message_loses_nothing`.
#[test]
fn adv_005_an_ack_damaged_in_flight_trims_a_frame_not_backed_up() {
    #[allow(unused_imports)]
    use sl_hunt::op::{Dir::*, Op::*, Profile, Scenario};
    let s = Scenario {
        profile: Profile::Byzantine,
        devices: 1,
        capacity: 67108864,
        zstd: true,
        ops: vec![
            Connect { dev: 0 },
            Record {
                dev: 0,
                seconds: 11,
            },
            Record {
                dev: 0,
                seconds: 11,
            },
            Record {
                dev: 0,
                seconds: 11,
            },
            Pump { dev: 0 },
            Backup,
            Pump { dev: 0 },
            Record { dev: 0, seconds: 1 },
            Deliver {
                dev: 0,
                dir: Up,
                n: 1,
            },
            BitFlip {
                dev: 0,
                dir: Down,
                at: 3569,
            },
            Pump { dev: 0 },
            Restore,
        ],
    };
    check(&s);
}
