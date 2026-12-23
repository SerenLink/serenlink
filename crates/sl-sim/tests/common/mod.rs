//! A device's side of a session against either server, written out by hand.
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
use sl_server_core::test_identity::{self, SealAs, frame_of, registration};
use sl_sim::refserver::{Reply, SessionId};
use sl_sim::server::{NewServer, ProtocolServer};

pub const DEVICE: [u8; 16] = [0xd1; 16];
pub const HOST: &str = "ingest.sim";
/// Chain value before a device's first frame.
pub const START: ChainHash = [0; 32];

pub fn signer() -> KeySigner {
    KeySigner::from_seed([5; 32])
}

/// A server granting `grant` bytes per class, with `DEVICE` registered.
pub fn server_with<S: NewServer>(state: DeviceState, grant: u64) -> S {
    let mut server = S::with_grant(HOST, [grant; 3]);
    server.register(DEVICE, registration(&DEVICE, signer().public_key(), state));
    server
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

/// Run the handshake; returns the session and everything the server sent after Auth.
pub fn handshake<S: ProtocolServer>(
    server: &mut S,
    epoch: &[u8],
    next_seq: [u64; 3],
) -> (SessionId, Vec<Envelope>) {
    let sid = server.connect(sl_sim::TEST_BINDING);
    let reply = server.on_message(sid, hello(epoch, next_seq));
    let Some(Body::Challenge(challenge)) = reply.out[0].body.clone() else {
        panic!("expected Challenge");
    };
    let signature = signer()
        .sign(&auth_message(
            &challenge.nonce,
            &DEVICE,
            HOST,
            &sl_sim::TEST_BINDING,
        ))
        .to_vec();
    let reply = server.on_message(sid, Envelope::of(Body::Auth(Auth { signature })));
    assert!(!reply.close);
    (sid, reply.out)
}

pub fn welcome_of(out: &[Envelope]) -> Welcome {
    match out[0].body.clone() {
        Some(Body::Welcome(w)) => w,
        other => panic!("expected Welcome, got {other:?}"),
    }
}

/// `(class, bytes)` of every Credit in `out`.
pub fn credits(out: &[Envelope]) -> Vec<(u32, u64)> {
    out.iter()
        .filter_map(|e| match &e.body {
            Some(Body::Credit(c)) => Some((c.class, c.bytes)),
            _ => None,
        })
        .collect()
}

pub fn credited_classes(out: &[Envelope]) -> Vec<u32> {
    credits(out).into_iter().map(|(class, _)| class).collect()
}

/// The epoch both servers give the first device that connects: the nonce is their first draw,
/// and this the second.
pub fn first_epoch() -> [u8; 16] {
    let mut entropy = CounterEntropy::default();
    let (mut nonce, mut epoch) = ([0; 32], [0; 16]);
    entropy.fill(&mut nonce);
    entropy.fill(&mut epoch);
    epoch
}

/// `blocks` as one frame of `DEVICE` under `epoch`, chained from `prev`, its cursor at its start.
pub fn seal(
    epoch: [u8; 16],
    prev: ChainHash,
    class: Class,
    first_seq: u64,
    blocks: &[Block],
) -> Frame {
    let seal_as = SealAs {
        device: DEVICE,
        epoch,
        class,
        first_seq,
        chain_before: prev,
    };
    frame_of(&signer(), &seal_as, blocks)
}

/// A block of one sample.
pub fn block_of(value: Value, mono_ms: u64) -> Block {
    let mut block = Block::new(1, 1, 0);
    block.push_sample(1, None, mono_ms, value);
    block
}

/// `len` bytes that are not a frame, sent as the one record at `first_seq`. Its outer fields are
/// in order and its check matches, so it is what the device meant to send.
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

pub fn send<S: ProtocolServer>(server: &mut S, sid: SessionId, f: Frame) -> Reply {
    server.on_message(sid, Envelope::of(Body::Frame(f)))
}

pub fn ack_of(reply: &Reply) -> (u64, u64) {
    match &reply.out[0].body {
        Some(Body::Ack(a)) => (a.committed_next, a.backed_up_next),
        other => panic!("expected Ack, got {other:?}"),
    }
}
