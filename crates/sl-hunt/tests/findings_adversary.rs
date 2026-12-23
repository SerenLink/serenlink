//! Findings of the adversary hunter. ADV-001 to ADV-005 are fixed, and their tests now guard
//! against them coming back; see `findings/ADV-00*.md`.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use sl_core::framer::Limits;
use sl_core::log::DurableLog;
use sl_core::mem_storage::MemStorage;
use sl_core::session::{Session, SessionConfig, SessionError};
use sl_proto::auth::{KeySigner, Signer, auth_message};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::{MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_BYTES, MAX_FRAME_RECORDS};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::signed::{Kind, open_one, seal_one};
use sl_proto::value::Value;
use sl_proto::wire::{
    Ack, Auth, Body, Credit, DeviceState, Envelope, Frame, Hello, PROTOCOL_VERSION, Rewind, Welcome,
};
use sl_server_core::check::QuarantineReason;
use sl_server_core::test_identity::{self, SealAs, frame_of};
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
    let mut b = Block::new(3, 1, 0);
    for i in 0..n {
        b.push_sample(1, None, i * 1000, Value::F64(i as f64 * 0.5));
        b.push_sample(2, None, i * 1000, Value::I64(i as i64));
    }
    let mut out = Vec::new();
    b.encode(&mut out).unwrap();
    out
}

/// P0 holds four records: [0,2) [2,6) [6,12) [12,20).
fn filled_log() -> DurableLog<MemStorage> {
    let (mut log, _) = DurableLog::open(MemStorage::new(1 << 20)).unwrap();
    for n in 1..5 {
        let raw = sample_block(n);
        log.append(Class::P0, 3, 0, (2 * n) as u32, &raw).unwrap();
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
            boot_id: 3,
            limits: Limits::default(),
            compression: Compression::None,
            max_frames_per_poll: 64,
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
                protocol_version: PROTOCOL_VERSION,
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

/// Sequence ranges of every Frame in `out`.
fn sent(out: &[Envelope]) -> Vec<(u64, u64)> {
    out.iter()
        .filter_map(|e| match &e.body {
            Some(Body::Frame(f)) => Some((f.first_seq, f.end_seq)),
            _ => None,
        })
        .collect()
}

/// The rule: a server can make a device discard only what it has actually been sent. A Rewind
/// forward moved the upload cursor past records that were never sent; the next frame raised
/// `sent_next` above them, and an Ack up to that frame trimmed them. The device now refuses such a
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

    // The hostile server tries to skip the cursor to the last record, or past the end.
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
    // An Ack for records the Rewind would have stepped over is refused as before.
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

    // It grants credit all the same. The upload starts from the first record, not the last.
    send(
        &mut s,
        &mut log,
        Body::Credit(Credit {
            class: 0,
            bytes: 1 << 20,
        }),
    );
    let out = s.poll(&mut log, 0).unwrap();
    assert_eq!(sent(&out), [(0, 20)], "every record went out, in one frame");

    // Now the same Ack names only what was sent.
    let accepted = s.on_message(Envelope::of(ack), &mut log).is_ok();
    let was_sent = sent(&out);
    let still_held = held(&log, Class::P0);
    let lost: Vec<_> = all
        .iter()
        .filter(|r| {
            let within = |s: &(u64, u64)| s.0 <= r.0 && r.1 <= s.1;
            !still_held.contains(r) && !was_sent.iter().any(within)
        })
        .collect();
    assert!(
        lost.is_empty(),
        "Ack accepted: {accepted}; records trimmed although never sent: {lost:?}"
    );
}

/// A server with one registered device whose session is Active, as a real handshake leaves it.
fn active_server() -> (RefServer, SessionId, [u8; 16]) {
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
        protocol_versions: vec![PROTOCOL_VERSION],
        hardware_id: test_identity::HARDWARE_ID.into(),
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
    let Some(Body::Welcome(w)) = &reply.out[0].body else {
        panic!("no welcome")
    };
    let epoch = w.epoch.as_slice().try_into().unwrap();
    (server, sid, epoch)
}

/// Decoding hostile bytes may allocate at most four times what the blocks of a frame may take,
/// beyond what the records they claim to hold need. A batch that claimed one record but carried a
/// packed block of half a million passed the claim check, was decompressed, and was decoded into
/// per-sample structures ~40x the input's size. A block is now decoded only as far as the claim
/// of the frame it is in, and a run of equal values makes a block of tens of thousands of records
/// some tens of bytes long, so nothing but the claim bounds it.
#[test]
fn adv_002_a_lying_record_count_lets_a_small_frame_allocate_40x_its_blocks() {
    let mut wide = Block::new(3, 1, 0);
    for _ in 0..MAX_FRAME_RECORDS {
        wide.push_sample(1, Some(0), 0, Value::F64(1.0));
    }
    let (mut server, sid, epoch) = active_server();
    let signer = KeySigner::from_seed(SEED);
    let seal_as = SealAs {
        device: ID,
        epoch,
        class: Class::P0,
        first_seq: 0,
        chain_before: [0; 32],
    };
    let honest = frame_of(&signer, &seal_as, &[wide]);
    let mut payload = open_one(
        &honest.frame,
        Kind::Frame,
        MAX_FRAME_BYTES,
        &signer.public_key(),
    )
    .unwrap();
    // The one block's count, 65,536 as a varint, is made 16,384: as long, and a lie.
    let count = [0x80, 0x80, 0x04];
    let at = payload.windows(3).rposition(|w| w == count).unwrap();
    payload[at + 2] = 0x01;
    let lying = Frame {
        frame: seal_one(Kind::Frame, payload, &signer),
        check: Vec::new(),
        ..honest
    }
    .with_check();
    let wire_len = lying.frame.len();
    assert!(wire_len < 1024, "a frame of {wire_len} bytes");

    let (reply, peak) = peak_during(|| server.on_message(sid, Envelope::of(Body::Frame(lying))));
    assert!(!reply.close);
    let refused = QuarantineReason::Refused(Refusal::Malformed);
    assert!(
        server
            .alerts
            .contains(&Alert::Quarantined(ID, Class::P0, 0, refused)),
        "the count mismatch is caught: {:?}",
        server.alerts
    );
    // What a sample decodes to is under 128 bytes; the block as a whole would take far more.
    let limit = 4 * MAX_FRAME_BLOCKS_BYTES + 128 * 16_384;
    assert!(
        peak <= limit,
        "a {wire_len}-byte frame claiming 16384 records (holding {MAX_FRAME_RECORDS}) made the \
         server allocate {peak} bytes, limit {limit}"
    );
}

/// A device back from `boots` boots offline, connected, with everything it holds on the link and
/// none of it delivered. A frame covers at most 16 boots, so the first two are both P0's.
fn boots_on_the_link(boots: usize) -> Vec<sl_hunt::op::Op> {
    use sl_hunt::op::{Dir::*, Op::*};
    let (up, down) = (
        |n| Deliver { dev: 0, dir: Up, n },
        |n| Deliver {
            dev: 0,
            dir: Down,
            n,
        },
    );
    let mut ops = Vec::new();
    for _ in 0..boots {
        ops.extend([
            Record { dev: 0, seconds: 2 },
            Flush { dev: 0 },
            Reboot { dev: 0 },
        ]);
    }
    // Hello, Challenge, Auth; then the Welcome with the credit, and one poll.
    ops.extend([
        Connect { dev: 0 },
        up(1),
        down(1),
        up(1),
        down(u32::MAX),
        up(0),
    ]);
    ops
}

fn byzantine(ops: Vec<sl_hunt::op::Op>) -> sl_hunt::op::Scenario {
    sl_hunt::op::Scenario {
        profile: sl_hunt::op::Profile::Byzantine,
        devices: 1,
        capacity: 67108864,
        zstd: true,
        ops,
    }
}

/// Byzantine: two frames swapped in flight. The later one was taken as a gap left by eviction
/// (`first_seq > committed_next`), so the earlier one then looked like a resend
/// (`end <= committed_next`) and was acknowledged without being stored. After a backup the
/// device trimmed it: lost, with no gap and no alert. The later frame now states a cursor
/// that is not the server's mark, and the session is closed instead.
#[test]
fn adv_003_reordered_frames_ack_the_earlier_one_unstored() {
    use sl_hunt::op::{Dir::*, Op::*};
    let mut ops = boots_on_the_link(20);
    ops.extend([
        Reorder { dev: 0, dir: Up },
        Pump { dev: 0 },
        Backup,
        Pump { dev: 0 },
    ]);
    check(&byzantine(ops));
}

/// ADV-003 variant: the same swap, then a fresh epoch (a flipped bit in the next Hello's epoch)
/// makes the device upload everything again, and the skipped records land after their successors.
#[test]
fn adv_003_variant_out_of_order_after_fresh_epoch() {
    use sl_hunt::op::{Dir::*, Op::*};
    let mut ops = boots_on_the_link(20);
    ops.extend([
        Reorder { dev: 0, dir: Up },
        Pump { dev: 0 },
        Connect { dev: 0 },
        // Byte 30 of the Hello is in its epoch.
        BitFlip {
            dev: 0,
            dir: Up,
            at: 30,
        },
        Pump { dev: 0 },
    ]);
    check(&byzantine(ops));
}

/// Byzantine: a bit flipped in the records of a batch in flight. The server found the hash did not
/// match, quarantined the damaged bytes and still advanced the mark, so the device trimmed
/// its own intact copy at the next backup. The server now closes the session without an Ack.
#[test]
fn adv_004_a_frame_damaged_in_flight_is_acked_and_the_intact_copy_trimmed() {
    use sl_hunt::op::{Dir::*, Op::*};
    check(&byzantine(vec![
        Connect { dev: 0 },
        Pump { dev: 0 },
        Record {
            dev: 0,
            seconds: 61,
        },
        Deliver {
            dev: 0,
            dir: Up,
            n: 0,
        },
        BitFlip {
            dev: 0,
            dir: Up,
            at: 292,
        },
        Pump { dev: 0 },
        Backup,
        Deliver {
            dev: 0,
            dir: Down,
            n: 1,
        },
    ]));
}

/// ADV-004 variant: the damaged frame is the last one, and the loss shows at the heal.
#[test]
fn adv_004_variant_lost_at_heal() {
    use sl_hunt::op::{Dir::*, Op::*};
    check(&byzantine(vec![
        Connect { dev: 0 },
        Record {
            dev: 0,
            seconds: 10,
        },
        Pump { dev: 0 },
        Record {
            dev: 0,
            seconds: 70,
        },
        Deliver {
            dev: 0,
            dir: Up,
            n: 0,
        },
        BitFlip {
            dev: 0,
            dir: Up,
            at: 500,
        },
        Deliver {
            dev: 0,
            dir: Up,
            n: 1,
        },
    ]));
}

/// Byzantine: one bit flipped in an Ack on its way to the device raised `backed_up_next` from
/// 33 to 35, still within what was committed and sent. The device trimmed records no backup
/// held, and a restore then lost the server's copy. An Ack now carries a check over its
/// fields, and the device acts on none that fails it. Here the flip raises the mark by 32.
///
/// Every bit of every Ack is flipped by `explore_adversary_r2.rs`'s
/// `adv_005_one_bit_flipped_anywhere_in_a_server_message_loses_nothing`.
#[test]
fn adv_005_an_ack_damaged_in_flight_trims_records_not_backed_up() {
    use sl_hunt::op::{Dir::*, Op::*};
    check(&byzantine(vec![
        Connect { dev: 0 },
        Record {
            dev: 0,
            seconds: 33,
        },
        Pump { dev: 0 },
        Backup,
        Pump { dev: 0 },
        Record {
            dev: 0,
            seconds: 70,
        },
        Deliver {
            dev: 0,
            dir: Up,
            n: 1,
        },
        BitFlip {
            dev: 0,
            dir: Down,
            at: 5,
        },
        Pump { dev: 0 },
        Restore,
    ]));
}
