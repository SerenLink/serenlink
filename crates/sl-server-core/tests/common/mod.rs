//! A device's side of a session against the core, written out by hand.
#![allow(dead_code)]
use sl_proto::auth::{KeySigner, Signer, auth_message};
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::ChainHash;
use sl_proto::value::Value;
use sl_proto::wire::{
    Auth, Body, Cursor, DeviceState, Envelope, Frame, Hello, PROTOCOL_VERSION, Welcome,
};
use sl_server_core::entropy::{CounterEntropy, Entropy as _};
use sl_server_core::machine::{Config, Core, Output};
use sl_server_core::store::{ArtifactSet, CommitRequest, CommitResult, DeviceRecord, Outcome};
use sl_server_core::test_identity::{self, SealAs};
use sl_server_core::types::{Alert, Epoch, Lsn, SessionId};

pub const DEVICE: [u8; 16] = [0xd1; 16];
pub const HOST: &str = "ingest.sim";
/// Chain value before a device's first frame.
pub const START: ChainHash = [0; 32];
/// Room for a few small frames, each charged `MIN_FRAME_CHARGE`.
pub const GRANT: [u64; 3] = [10_000; 3];

pub fn signer() -> KeySigner {
    KeySigner::from_seed([5; 32])
}

pub fn record(state: DeviceState) -> DeviceRecord {
    DeviceRecord {
        public_key: signer().public_key(),
        hardware_id: test_identity::HARDWARE_ID.into(),
        certificate: test_identity::device_cert(&DEVICE, &signer().public_key()),
        state,
        epoch: None,
        retired: false,
        classes: Default::default(),
        quarantined_bytes: [0; 3],
        epochs_issued_ms: Vec::new(),
        artifacts: ArtifactSet::new(),
    }
}

pub fn with_config(config: Config) -> Core {
    Core::new(config, Box::new(CounterEntropy::default()))
}

pub fn reference() -> Core {
    with_config(Config::reference(HOST, GRANT))
}

pub fn hello(epoch: &[u8], next_seq: [u64; 3]) -> Envelope {
    let cursors = Class::ALL
        .map(|c| Cursor {
            class: c as u32,
            first_retained_seq: 0,
            next_seq: next_seq[c.index()],
        })
        .to_vec();
    Envelope::of(Body::Hello(Hello {
        protocol_versions: vec![PROTOCOL_VERSION],
        hardware_id: test_identity::HARDWARE_ID.into(),
        device_id: DEVICE.to_vec(),
        epoch: epoch.to_vec(),
        cursors,
        ..Hello::default()
    }))
}

/// Hello, the Load answered with `rec` if one is asked for, then Auth over the Challenge.
/// Returns what the Auth produced.
pub fn handshake(
    core: &mut Core,
    sid: SessionId,
    rec: &DeviceRecord,
    epoch: &[u8],
    next_seq: [u64; 3],
) -> Vec<Output> {
    core.on_connect(sid, [0xB1; 32]);
    core.on_message(sid, hello(epoch, next_seq));
    let mut out = core.take_outputs();
    if out.iter().any(|o| matches!(o, Output::Load { .. })) {
        core.on_loaded(DEVICE, Ok(Some(rec.clone())));
        out = core.take_outputs();
    }
    let nonce = challenge_in(&out, sid).expect("a Challenge");
    auth(core, sid, &nonce);
    core.take_outputs()
}

/// The Auth over a Challenge's `nonce`.
pub fn auth(core: &mut Core, sid: SessionId, nonce: &[u8]) {
    let signature = signer()
        .sign(&auth_message(nonce, &DEVICE, HOST, &[0xB1; 32]))
        .to_vec();
    core.on_message(sid, Envelope::of(Body::Auth(Auth { signature })));
}

/// A handshake to an active session: a fresh epoch, if one is asked for, commits at `lsn`.
pub fn connect(
    core: &mut Core,
    sid: SessionId,
    rec: &DeviceRecord,
    epoch: &[u8],
    next_seq: [u64; 3],
    lsn: u64,
) -> Welcome {
    let out = handshake(core, sid, rec, epoch, next_seq);
    let out = if welcome_in(&out, sid).is_some() {
        out
    } else {
        commit_all(core, &out, lsn)
    };
    welcome_in(&out, sid).expect("a Welcome")
}

pub fn sent(out: &[Output], sid: SessionId) -> Vec<Body> {
    out.iter()
        .filter_map(|o| match o {
            Output::Send(s, e) if *s == sid => e.body.clone(),
            _ => None,
        })
        .collect()
}

pub fn challenge_in(out: &[Output], sid: SessionId) -> Option<Vec<u8>> {
    sent(out, sid).into_iter().find_map(|b| match b {
        Body::Challenge(c) => Some(c.nonce),
        _ => None,
    })
}

pub fn welcome_in(out: &[Output], sid: SessionId) -> Option<Welcome> {
    sent(out, sid).into_iter().find_map(|b| match b {
        Body::Welcome(w) => Some(w),
        _ => None,
    })
}

/// `(class, committed_next, backed_up_next)` of every Ack sent to `sid`, each checked.
pub fn acks(out: &[Output], sid: SessionId) -> Vec<(u32, u64, u64)> {
    sent(out, sid)
        .into_iter()
        .filter_map(|b| match b {
            Body::Ack(a) => {
                assert!(a.is_intact(), "{a:?}");
                Some((a.class, a.committed_next, a.backed_up_next))
            }
            _ => None,
        })
        .collect()
}

pub fn credits(out: &[Output], sid: SessionId) -> Vec<(u32, u64)> {
    sent(out, sid)
        .into_iter()
        .filter_map(|b| match b {
            Body::Credit(c) => Some((c.class, c.bytes)),
            _ => None,
        })
        .collect()
}

pub fn commits(out: &[Output]) -> Vec<CommitRequest> {
    out.iter()
        .filter_map(|o| match o {
            Output::Commit(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

pub fn alerts(out: &[Output]) -> Vec<Alert> {
    out.iter()
        .filter_map(|o| match o {
            Output::Alert(a) => Some(a.clone()),
            _ => None,
        })
        .collect()
}

pub fn closed(out: &[Output], sid: SessionId) -> bool {
    out.contains(&Output::Close(sid))
}

pub fn evicted(out: &[Output], sid: SessionId) -> bool {
    out.contains(&Output::Evict(sid))
}

pub fn answer(core: &mut Core, request: &CommitRequest, outcome: Outcome) -> Vec<Output> {
    core.on_committed(CommitResult {
        id: request.id,
        outcome,
    });
    core.take_outputs()
}

pub fn committed(lsn: u64) -> Outcome {
    Outcome::Committed { lsn: Lsn(lsn) }
}

/// Answer every commit in `out` as committed at `lsn`; return what that produced.
pub fn commit_all(core: &mut Core, out: &[Output], lsn: u64) -> Vec<Output> {
    for request in commits(out) {
        core.on_committed(CommitResult {
            id: request.id,
            outcome: committed(lsn),
        });
    }
    core.take_outputs()
}

/// The epoch the core gives the first device that connects: the nonce is its entropy's first
/// draw, and this the second.
pub fn first_epoch() -> Epoch {
    let mut entropy = CounterEntropy::default();
    let (mut nonce, mut epoch) = ([0; 32], [0; 16]);
    entropy.fill(&mut nonce);
    entropy.fill(&mut epoch);
    epoch
}

fn block_of(first_seq: u64, value: Value) -> Block {
    let mut block = Block::new(1, 1, 0);
    block.push_sample(1, None, first_seq, value);
    block
}

/// A frame of one sample of `DEVICE` under `epoch`, chained from `prev`.
pub fn frame_in(epoch: Epoch, prev: ChainHash, class: Class, first_seq: u64, tag: i64) -> Frame {
    sealed(epoch, prev, class, first_seq, Value::I64(tag))
}

/// The same of another `device` with the same key.
pub fn frame_of_device(
    device: [u8; 16],
    epoch: Epoch,
    prev: ChainHash,
    class: Class,
    first_seq: u64,
    tag: i64,
) -> Frame {
    let seal_as = SealAs {
        device,
        epoch,
        class,
        first_seq,
        chain_before: prev,
    };
    let block = block_of(first_seq, Value::I64(tag));
    test_identity::frame_of(&signer(), &seal_as, &[block])
}

fn sealed(epoch: Epoch, prev: ChainHash, class: Class, first_seq: u64, value: Value) -> Frame {
    let seal_as = SealAs {
        device: DEVICE,
        epoch,
        class,
        first_seq,
        chain_before: prev,
    };
    test_identity::frame_of(&signer(), &seal_as, &[block_of(first_seq, value)])
}

/// A frame of one sample whose value is `tag`, under `first_epoch`, chained from `prev`.
pub fn frame(prev: ChainHash, class: Class, first_seq: u64, tag: i64) -> Frame {
    frame_in(first_epoch(), prev, class, first_seq, tag)
}

/// A frame of one blob sample of `bytes` bytes, under `first_epoch`.
pub fn sized(prev: ChainHash, class: Class, first_seq: u64, bytes: usize) -> Frame {
    let blob = Value::Blob(vec![7; bytes]);
    sealed(first_epoch(), prev, class, first_seq, blob)
}

/// `len` bytes that are not a frame, sent as one record: its outer fields are in order.
pub fn junk(class: Class, first_seq: u64, len: usize) -> Frame {
    Frame {
        class: class as u32,
        first_seq,
        end_seq: first_seq + 1,
        cursor_seq: Some(first_seq),
        chain_after: vec![first_seq as u8 + 1; 32],
        frame: vec![0xff; len],
        check: Vec::new(),
    }
    .with_check()
}

pub fn chain_of(f: &Frame) -> ChainHash {
    f.chain_after.as_slice().try_into().unwrap()
}

pub fn send(core: &mut Core, sid: SessionId, f: Frame) -> Vec<Output> {
    core.on_message(sid, Envelope::of(Body::Frame(f)));
    core.take_outputs()
}

/// The chain the Welcome `w` states for `class`, or `START` before the class's first frame.
pub fn welcome_chain(w: &Welcome, class: Class) -> ChainHash {
    w.marks
        .iter()
        .find(|m| m.class == class as u32)
        .and_then(|m| ChainHash::try_from(m.chain.as_slice()).ok())
        .unwrap_or(START)
}

fn frame_for(w: &Welcome, class: Class, first_seq: u64) -> Frame {
    let epoch = w.epoch.as_slice().try_into().unwrap();
    frame_in(
        epoch,
        welcome_chain(w, class),
        class,
        first_seq,
        first_seq as i64,
    )
}

/// Send, on `sid`, a one-sample frame at `first_seq` under the epoch and from the chain `w` states.
pub fn send_frame(
    core: &mut Core,
    sid: SessionId,
    w: &Welcome,
    class: Class,
    first_seq: u64,
) -> Vec<Output> {
    send(core, sid, frame_for(w, class, first_seq))
}

/// As `send_frame`, with one byte of the chain flipped after its check was taken: damaged on
/// the way.
pub fn send_damaged_frame(
    core: &mut Core,
    sid: SessionId,
    w: &Welcome,
    class: Class,
    first_seq: u64,
) -> Vec<Output> {
    let mut f = frame_for(w, class, first_seq);
    f.chain_after[0] ^= 1;
    send(core, sid, f)
}
