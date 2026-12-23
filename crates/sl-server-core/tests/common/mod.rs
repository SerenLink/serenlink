//! A device's side of a session against the core, written out by hand.
#![allow(dead_code)]
use sl_proto::auth::{KeySigner, Signer, auth_message};
use sl_proto::block::{Block, block_hash, chain_hash};
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::wire::{Auth, Batch, Body, Cursor, DeviceState, Envelope, Hello, Welcome};
use sl_server_core::entropy::CounterEntropy;
use sl_server_core::machine::{Config, Core, Output};
use sl_server_core::store::{ArtifactSet, CommitRequest, CommitResult, DeviceRecord, Outcome};
use sl_server_core::test_identity;
use sl_server_core::types::{Alert, Lsn, SessionId};

pub const DEVICE: [u8; 16] = [0xd1; 16];
pub const HOST: &str = "ingest.sim";
/// Chain value before a device's first frame.
pub const START: [u8; 16] = [0; 16];
pub const GRANT: [u64; 3] = [1_000; 3];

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
        protocol_versions: vec![1],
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
    let signature = signer()
        .sign(&auth_message(&nonce, &DEVICE, HOST, &[0xB1; 32]))
        .to_vec();
    core.on_message(sid, Envelope::of(Body::Auth(Auth { signature })));
    core.take_outputs()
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

fn sealed(prev: [u8; 16], class: Class, first_seq: u64, block: Block) -> Batch {
    let mut encoded = Vec::new();
    block.encode(&mut encoded);
    let hash = block_hash(&encoded);
    let count = block.record_count();
    let mut b = Batch {
        class: class as u32,
        first_seq,
        count,
        format_version: 1,
        compression: 0,
        hash: hash.to_vec(),
        block: encoded,
        chain: chain_hash(&prev, first_seq, count, &hash).to_vec(),
        cursor_seq: Some(first_seq),
        check: Vec::new(),
    };
    b.check = b.header_check().to_vec();
    b
}

/// A sealed batch of one sample whose value is `tag`, chained from `prev`.
pub fn batch(prev: [u8; 16], class: Class, first_seq: u64, tag: i64) -> Batch {
    let mut block = Block::new(1, 1);
    block.push_sample(1, first_seq, Value::I64(tag));
    sealed(prev, class, first_seq, block)
}

/// A sealed batch of one blob sample of `bytes` bytes.
pub fn sized(prev: [u8; 16], class: Class, first_seq: u64, bytes: usize) -> Batch {
    let mut block = Block::new(1, 1);
    block.push_sample(1, first_seq, Value::Blob(vec![7; bytes]));
    sealed(prev, class, first_seq, block)
}

/// A sealed batch of 40 bytes that are not a block, with their true hash.
pub fn junk(prev: [u8; 16], class: Class, first_seq: u64, len: usize) -> Batch {
    let block = vec![0xff; len];
    let hash = block_hash(&block);
    let mut b = Batch {
        class: class as u32,
        first_seq,
        count: 1,
        format_version: 1,
        compression: 0,
        hash: hash.to_vec(),
        block,
        chain: chain_hash(&prev, first_seq, 1, &hash).to_vec(),
        cursor_seq: Some(first_seq),
        check: Vec::new(),
    };
    b.check = b.header_check().to_vec();
    b
}

/// The batch with its check taken again over the header as it now stands.
pub fn resealed(mut b: Batch) -> Batch {
    b.check = b.header_check().to_vec();
    b
}

pub fn chain_of(b: &Batch) -> [u8; 16] {
    b.chain.as_slice().try_into().unwrap()
}

pub fn send(core: &mut Core, sid: SessionId, b: Batch) -> Vec<Output> {
    core.on_message(sid, Envelope::of(Body::Batch(b)));
    core.take_outputs()
}

/// The chain the Welcome `w` states for `class`, or `START` before the class's first frame.
pub fn welcome_chain(w: &Welcome, class: Class) -> [u8; 16] {
    w.marks
        .iter()
        .find(|m| m.class == class as u32)
        .and_then(|m| <[u8; 16]>::try_from(m.chain.as_slice()).ok())
        .unwrap_or(START)
}

/// Send, on `sid`, a one-sample batch at `first_seq` chained from what `w` states.
pub fn send_batch(
    core: &mut Core,
    sid: SessionId,
    w: &Welcome,
    class: Class,
    first_seq: u64,
) -> Vec<Output> {
    send(
        core,
        sid,
        batch(welcome_chain(w, class), class, first_seq, first_seq as i64),
    )
}

/// As `send_batch`, with one byte of the hash flipped after sealing: damaged on the way.
pub fn send_damaged_batch(
    core: &mut Core,
    sid: SessionId,
    w: &Welcome,
    class: Class,
    first_seq: u64,
) -> Vec<Output> {
    let mut b = batch(welcome_chain(w, class), class, first_seq, first_seq as i64);
    b.hash[0] ^= 1;
    send(core, sid, b)
}
