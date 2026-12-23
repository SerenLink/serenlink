//! The server half of the protocol, run on the reference server and on the gateway.
use sl_proto::auth::{KeySigner, Signer, auth_message};
use sl_proto::block::{Block, block_hash, chain_hash};
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::wire::{Auth, Batch, Body, Cursor, DeviceState, Envelope, Hello, Resync, Welcome};
use sl_server_core::test_identity::registration;
use sl_sim::refserver::{Alert, MAX_RECORDS, QUARANTINE_QUOTA, Reply, SessionId};
use sl_sim::server::{Fault, NewServer, ProtocolServer};

const DEVICE: [u8; 16] = [0xd1; 16];
const HOST: &str = "ingest.sim";

fn signer() -> KeySigner {
    KeySigner::from_seed([5; 32])
}

fn server<S: NewServer>(state: DeviceState) -> S {
    let mut server = S::with_grant(HOST, [1_000; 3]);
    server.register(DEVICE, registration(&DEVICE, signer().public_key(), state));
    server
}

fn hello(epoch: &[u8], next_seq: [u64; 3]) -> Envelope {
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

/// Run the handshake; returns the session and everything the server sent after Auth.
fn handshake<S: ProtocolServer>(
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

fn welcome_of(out: &[Envelope]) -> Welcome {
    match out[0].body.clone() {
        Some(Body::Welcome(w)) => w,
        other => panic!("expected Welcome, got {other:?}"),
    }
}

fn credited_classes(out: &[Envelope]) -> Vec<u32> {
    out.iter()
        .filter_map(|e| match &e.body {
            Some(Body::Credit(c)) => Some(c.class),
            _ => None,
        })
        .collect()
}

/// Chain value before a device's first frame.
const START: [u8; 16] = [0; 16];

/// A batch holding one block with a single sample whose value is `tag`, chained from `prev`.
fn batch(prev: [u8; 16], class: Class, first_seq: u64, tag: i64) -> Batch {
    let mut block = Block::new(1, 1);
    block.push_sample(1, first_seq, Value::I64(tag));
    let mut encoded = Vec::new();
    block.encode(&mut encoded);
    let hash = block_hash(&encoded);
    Batch {
        class: class as u32,
        first_seq,
        count: 1,
        format_version: 1,
        compression: 0,
        hash: hash.to_vec(),
        block: encoded,
        chain: chain_hash(&prev, first_seq, 1, &hash).to_vec(),
        cursor_seq: Some(first_seq),
        check: Vec::new(),
    }
}

/// The same batch, from a device whose cursor stood at `cursor_seq` before it: lower than
/// the batch's first sequence when the device stepped over records it no longer holds.
fn after(cursor_seq: u64, mut batch: Batch) -> Batch {
    batch.cursor_seq = Some(cursor_seq);
    batch
}

fn chain_of(batch: &Batch) -> [u8; 16] {
    batch.chain.as_slice().try_into().unwrap()
}

/// Send `n` chained one-record batches starting at sequence 0; returns the last one.
fn send_series<S: ProtocolServer>(server: &mut S, sid: SessionId, class: Class, n: u64) -> Batch {
    let mut prev = START;
    let mut last = None;
    for seq in 0..n {
        let b = batch(prev, class, seq, seq as i64 + 10);
        prev = chain_of(&b);
        assert!(!send(server, sid, b.clone()).close);
        last = Some(b);
    }
    last.expect("n is at least 1")
}

/// Send a batch as a device does: with the check taken over the header as it stands.
fn send<S: ProtocolServer>(server: &mut S, sid: SessionId, mut batch: Batch) -> Reply {
    batch.check = batch.header_check().to_vec();
    send_as_is(server, sid, batch)
}

/// Send a batch whose check, if it has one, was taken earlier.
fn send_as_is<S: ProtocolServer>(server: &mut S, sid: SessionId, batch: Batch) -> Reply {
    server.on_message(sid, Envelope::of(Body::Batch(batch)))
}

fn ack_of(reply: &Reply) -> (u64, u64) {
    match &reply.out[0].body {
        Some(Body::Ack(a)) => (a.committed_next, a.backed_up_next),
        other => panic!("expected Ack, got {other:?}"),
    }
}

/// Every Welcome and Ack carries the check over its fields, taken as it was sent, so the
/// device can tell one damaged on the way from one that was not.
fn every_welcome_and_ack_carries_its_check<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    assert!(welcome_of(&out).is_intact());
    let last = send_series(&mut server, sid, Class::P0, 2);
    let reply = send(&mut server, sid, batch(chain_of(&last), Class::P0, 2, 9));
    let mut acks: Vec<Envelope> = reply.out;
    acks.extend(server.advance_backup().into_iter().map(|(_, e)| e));
    let mut seen = 0;
    for e in &acks {
        if let Some(Body::Ack(a)) = &e.body {
            assert!(a.is_intact(), "{a:?}");
            seen += 1;
        }
    }
    assert_eq!(
        seen, 4,
        "one Ack for the batch and one per class at the backup"
    );

    // A reconnect within the epoch, whose marks are above zero and carry a chain.
    let (_, out) = handshake(&mut server, &epoch, [3, 0, 0]);
    let welcome = welcome_of(&out);
    assert_eq!(welcome.marks[0].backed_up_next, 3);
    assert!(welcome.is_intact());
}

fn a_first_connection_gets_an_epoch_marks_and_credit<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (_, out) = handshake(&mut server, &[], [0; 3]);
    let welcome = welcome_of(&out);
    assert_eq!(welcome.state(), DeviceState::Active);
    assert_eq!(welcome.epoch.len(), 16);
    assert_eq!(welcome.marks.len(), 3);
    assert_eq!(credited_classes(&out), [0, 1, 2]);
    assert!(server.alerts().is_empty());
}

fn a_bad_signature_closes_the_session<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let sid = server.connect(sl_sim::TEST_BINDING);
    server.on_message(sid, hello(&[], [0; 3]));
    let reply = server.on_message(
        sid,
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        })),
    );
    assert!(reply.close && reply.out.is_empty());
    assert_eq!(server.alerts(), [Alert::BadSignature(DEVICE)]);
}

fn an_unknown_device_is_challenged_and_refused_like_a_bad_signature<S: NewServer>() {
    // Ids cannot be probed. An unknown id gets a Challenge, and its Auth is refused
    // with the same visible answer as a known device's bad signature.
    let mut unknown = S::with_grant(HOST, [1_000; 3]);
    let sid = unknown.connect(sl_sim::TEST_BINDING);
    let reply = unknown.on_message(sid, hello(&[], [0; 3]));
    assert!(!reply.close);
    assert!(matches!(
        reply.out.as_slice(),
        [Envelope {
            body: Some(Body::Challenge(_))
        }]
    ));
    let reply = unknown.on_message(
        sid,
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        })),
    );
    assert!(reply.close && reply.out.is_empty());
    assert!(
        unknown.alerts().is_empty(),
        "nothing to alert about: no such device"
    );

    let mut known = server::<S>(DeviceState::Active);
    let sid = known.connect(sl_sim::TEST_BINDING);
    known.on_message(sid, hello(&[], [0; 3]));
    let bad = known.on_message(
        sid,
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        })),
    );
    assert_eq!(
        (bad.close, bad.out.is_empty()),
        (reply.close, reply.out.is_empty())
    );
}

fn hold_grants_credit_only_for_the_first_class<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Hold);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    assert_eq!(credited_classes(&out), [0]);
    assert_eq!(
        ack_of(&send(&mut server, sid, batch(START, Class::P0, 0, 1))),
        (1, 0)
    );

    // A batch the device had no credit for is not dropped in silence: the device has
    // already moved past it, and would never send it again. The session ends, and the
    // device starts over from the marks of its next Welcome.
    assert!(send(&mut server, sid, batch(START, Class::P1, 0, 1)).close);
    assert!(server.stored(&DEVICE, Class::P1).is_empty());
    assert_eq!(server.committed_next(&DEVICE, Class::P1), 0);
}

fn changing_a_devices_state_ends_its_session<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    server.set_state(&DEVICE, DeviceState::Hold);
    assert!(send(&mut server, sid, batch(START, Class::P1, 0, 1)).close);
    assert!(server.stored(&DEVICE, Class::P1).is_empty());

    let (_, out) = handshake(&mut server, &[], [0; 3]);
    assert_eq!(welcome_of(&out).state(), DeviceState::Hold);
    assert_eq!(credited_classes(&out), [0]);
}

fn an_unclaimed_device_gets_no_credit_and_nothing_is_stored<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Unclaimed);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    assert!(credited_classes(&out).is_empty());
    send(&mut server, sid, batch(START, Class::P0, 0, 1));
    assert!(server.stored(&DEVICE, Class::P0).is_empty());
}

fn batches_are_stored_acknowledged_and_credited<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let first = batch(START, Class::P1, 0, 10);
    let reply = send(&mut server, sid, first.clone());
    assert_eq!(ack_of(&reply), (1, 0));
    assert!(matches!(&reply.out[1].body, Some(Body::Credit(c)) if c.class == 1 && c.bytes > 0));
    send(&mut server, sid, batch(chain_of(&first), Class::P1, 1, 11));
    assert_eq!(server.stored(&DEVICE, Class::P1).len(), 2);
    assert_eq!(server.committed_next(&DEVICE, Class::P1), 2);
}

fn a_resend_is_acknowledged_and_not_stored_twice<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let first = batch(START, Class::P0, 0, 10);
    send(&mut server, sid, first.clone());
    send(&mut server, sid, batch(chain_of(&first), Class::P0, 1, 11));
    let reply = send(&mut server, sid, first);
    assert_eq!(ack_of(&reply), (2, 0));
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 2);
    assert!(server.alerts().is_empty());
}

fn the_same_sequence_with_different_content_is_a_conflict<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let first_epoch = welcome_of(&out).epoch;
    send(&mut server, sid, batch(START, Class::P0, 0, 10));
    let reply = send(&mut server, sid, batch(START, Class::P0, 0, 99));
    assert!(reply.close);
    assert_eq!(server.alerts(), [Alert::HashConflict(DEVICE, Class::P0, 0)]);

    let (sid, out) = handshake(&mut server, &first_epoch, [1, 0, 0]);
    let welcome = welcome_of(&out);
    assert_ne!(welcome.epoch, first_epoch);
    assert_eq!(welcome.marks[0].committed_next, 0);
    send(&mut server, sid, batch(START, Class::P0, 0, 99));
    assert_eq!(
        server.stored(&DEVICE, Class::P0).len(),
        2,
        "both versions are kept"
    );
}

fn a_cursor_below_the_mark_gets_a_fresh_epoch<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    send_series(&mut server, sid, Class::P0, 5);
    let (_, out) = handshake(&mut server, &epoch, [3, 0, 0]);
    assert_ne!(welcome_of(&out).epoch, epoch);
    assert_eq!(server.alerts(), [Alert::CursorBelowMark(DEVICE)]);
}

fn an_epoch_the_server_does_not_hold_is_replaced<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (_, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let (_, out) = handshake(&mut server, &[9; 16], [0; 3]);
    let replaced = welcome_of(&out).epoch;
    assert!(replaced != epoch && replaced != [9; 16]);
    assert_eq!(server.alerts(), [Alert::StaleEpoch(DEVICE)]);
}

fn a_block_that_fails_its_hash_ends_the_session_and_is_not_kept<S: NewServer>() {
    // The device hashed the block when it sealed it, so bytes that do not match were damaged
    // on the way and the device still holds a good copy. Acknowledging the batch would let
    // the device trim that copy.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let first = batch(START, Class::P1, 0, 1);
    send(&mut server, sid, first.clone());
    let good = batch(chain_of(&first), Class::P1, 1, 2);
    let mut bad = good.clone();
    let last = bad.block.len() - 1;
    bad.block[last] ^= 1;

    let reply = send(&mut server, sid, bad);
    assert!(reply.close && reply.out.is_empty(), "no Ack");
    assert_eq!(server.quarantined(&DEVICE, Class::P1), 0);
    assert_eq!(server.stored(&DEVICE, Class::P1).len(), 1);
    assert_eq!(server.committed_next(&DEVICE, Class::P1), 1);
    assert_eq!(server.alerts(), [Alert::Damaged(DEVICE, Class::P1, 1)]);
    assert!(
        send(&mut server, sid, good.clone()).close,
        "the session is over"
    );

    // The next Welcome still points at the batch, and the intact copy is taken.
    let (sid, out) = handshake(&mut server, &epoch, [0, 2, 0]);
    let welcome = welcome_of(&out);
    assert_eq!(welcome.epoch, epoch);
    assert_eq!(
        (welcome.marks[1].committed_next, &welcome.marks[1].chain),
        (1, &first.chain)
    );
    assert_eq!(ack_of(&send(&mut server, sid, good)), (2, 0));
    assert_eq!(server.stored(&DEVICE, Class::P1).len(), 2);
}

fn a_block_that_does_not_decompress_ends_the_session_and_is_not_kept<S: NewServer>() {
    let mut block = Block::new(1, 1);
    block.push_sample(1, 0, Value::I64(5));
    let mut encoded = Vec::new();
    block.encode(&mut encoded);
    let hash = block_hash(&encoded);
    let packed =
        sl_proto::compress::compress(sl_proto::compress::Compression::Zstd, &encoded).unwrap();
    let zstd = |block: Vec<u8>, compression: u32| Batch {
        class: 0,
        first_seq: 0,
        count: 1,
        format_version: 1,
        compression,
        hash: hash.to_vec(),
        block,
        chain: chain_hash(&START, 0, 1, &hash).to_vec(),
        cursor_seq: Some(0),
        check: Vec::new(),
    };
    let mut torn = packed.clone();
    torn.truncate(packed.len() - 2);
    // Damaged zstd, zstd marked as stored plain, and a compression that cannot be undone
    // and so cannot be checked against the hash.
    for bad in [
        zstd(torn, 1),
        zstd(packed.clone(), 0),
        zstd(packed.clone(), 7),
    ] {
        let mut server = server::<S>(DeviceState::Active);
        let (sid, _) = handshake(&mut server, &[], [0; 3]);
        let first_seq = bad.first_seq;
        let reply = send(&mut server, sid, bad);
        assert!(reply.close && reply.out.is_empty());
        assert_eq!(server.quarantined(&DEVICE, Class::P0), 0);
        assert_eq!(server.committed_next(&DEVICE, Class::P0), 0);
        assert_eq!(
            server.alerts(),
            [Alert::Damaged(DEVICE, Class::P0, first_seq)]
        );
    }
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    assert_eq!(ack_of(&send(&mut server, sid, zstd(packed, 1))), (1, 0));
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 1);
}

/// A batch whose block is not a block at all, with the hash of exactly those bytes.
fn unreadable(prev: [u8; 16], class: Class, first_seq: u64) -> Batch {
    let block = vec![0xff; 40];
    let hash = block_hash(&block);
    Batch {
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
    }
}

fn a_block_that_matches_its_hash_and_cannot_be_read_is_quarantined_and_the_mark_moves_on<
    S: NewServer,
>() {
    // These are the bytes the device sealed. Sending them again would change nothing, so
    // refusing them would stop the class for good.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let bad = unreadable(START, Class::P1, 0);
    let after_bad = chain_of(&bad);
    assert_eq!(ack_of(&send(&mut server, sid, bad)), (1, 0));
    assert_eq!(server.quarantined(&DEVICE, Class::P1), 1);
    assert_eq!(server.alerts(), [Alert::Quarantined(DEVICE, Class::P1, 0)]);

    send(&mut server, sid, batch(after_bad, Class::P1, 1, 2));
    assert_eq!(server.stored(&DEVICE, Class::P1).len(), 1);
    assert_eq!(server.committed_next(&DEVICE, Class::P1), 2);
}

fn a_gap_in_sequences_the_device_declares_is_accepted<S: NewServer>() {
    // The device's cursor stood at the server's mark, and it stepped over forty sequences
    // it no longer holds.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let jump = after(0, batch(START, Class::P2, 40, 1));
    assert_eq!(ack_of(&send(&mut server, sid, jump)), (41, 0));
    assert_eq!(server.stored(&DEVICE, Class::P2).len(), 1);
    assert!(server.alerts().is_empty());
}

fn a_batch_that_does_not_continue_from_the_mark_ends_the_session<S: NewServer>() {
    // Three batches sent one after the other, before any Ack. The third arrives second.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let a = batch(START, Class::P0, 0, 10);
    let b = batch(chain_of(&a), Class::P0, 1, 11);
    let c = batch(chain_of(&b), Class::P0, 2, 12);
    assert_eq!(ack_of(&send(&mut server, sid, a.clone())), (1, 0));

    // It says the device's cursor stood at 2. The mark is 1, so something is missing. Taken
    // as a jump, it would turn the second batch into a resend: acknowledged and not stored.
    let reply = send(&mut server, sid, c.clone());
    assert!(reply.close && reply.out.is_empty(), "no Ack");
    assert_eq!(server.committed_next(&DEVICE, Class::P0), 1);
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 1);
    assert_eq!(server.alerts(), [Alert::OutOfOrder(DEVICE, Class::P0, 2)]);
    assert!(
        send(&mut server, sid, b.clone()).close,
        "the session is over"
    );

    // The device starts again from the mark, and everything arrives.
    let (sid, out) = handshake(&mut server, &epoch, [3, 0, 0]);
    assert_eq!(welcome_of(&out).marks[0].committed_next, 1);
    assert_eq!(ack_of(&send(&mut server, sid, b)), (2, 0));
    assert_eq!(ack_of(&send(&mut server, sid, c)), (3, 0));
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 3);
}

fn a_jump_is_taken_only_from_a_cursor_at_the_mark<S: NewServer>() {
    for cursor_seq in [0, 1, 3, 9, 10, u64::MAX] {
        let mut server = server::<S>(DeviceState::Active);
        let (sid, _) = handshake(&mut server, &[], [0; 3]);
        send_series(&mut server, sid, Class::P0, 2);
        let reply = send(
            &mut server,
            sid,
            after(cursor_seq, batch([0x55; 16], Class::P0, 9, 7)),
        );
        assert!(reply.close, "cursor {cursor_seq}, mark 2");
        assert_eq!(server.committed_next(&DEVICE, Class::P0), 2);
        assert_eq!(server.alerts(), [Alert::OutOfOrder(DEVICE, Class::P0, 9)]);
    }
}

fn a_direct_continuation_must_state_the_mark_too<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let last = send_series(&mut server, sid, Class::P0, 2);
    let next = batch(chain_of(&last), Class::P0, 2, 7);
    assert!(send(&mut server, sid, after(1, next)).close);
    assert_eq!(server.committed_next(&DEVICE, Class::P0), 2);
    assert_eq!(server.alerts(), [Alert::OutOfOrder(DEVICE, Class::P0, 2)]);
}

fn a_header_changed_on_the_way_ends_the_session_and_nothing_is_believed<S: NewServer>() {
    // Each of these, believed, moves the mark past records the server does not hold: a
    // higher first sequence reads as a jump the device made, a longer count as more records,
    // another format as a block to set aside, another class as that class's records.
    let damage: [fn(&mut Batch); 8] = [
        |b| b.first_seq = 10,
        |b| b.count = 5,
        |b| b.format_version = 5,
        |b| b.compression = 1,
        |b| b.class = 1,
        |b| b.cursor_seq = Some(0),
        |b| b.hash[3] ^= 4,
        |b| b.chain[3] ^= 4,
    ];
    for change in damage {
        let mut server = server::<S>(DeviceState::Active);
        let (sid, out) = handshake(&mut server, &[], [0; 3]);
        let epoch = welcome_of(&out).epoch;
        let last = send_series(&mut server, sid, Class::P0, 2);
        let mut next = batch(chain_of(&last), Class::P0, 2, 7);
        next.check = next.header_check().to_vec();
        let intact = next.clone();
        change(&mut next);

        let reply = send_as_is(&mut server, sid, next.clone());
        assert!(reply.close && reply.out.is_empty(), "no Ack");
        for class in Class::ALL {
            let before = if class == Class::P0 { 2 } else { 0 };
            assert_eq!(server.committed_next(&DEVICE, class), before);
            assert_eq!(server.quarantined(&DEVICE, class), 0);
        }
        let class = Class::from_u32(next.class).unwrap();
        assert_eq!(
            server.alerts(),
            [Alert::Damaged(DEVICE, class, next.first_seq)]
        );

        // Nothing was changed, so the batch as the device sent it is still welcome.
        let (sid, _) = handshake(&mut server, &epoch, [3, 0, 0]);
        assert_eq!(ack_of(&send_as_is(&mut server, sid, intact)), (3, 0));
    }
}

fn a_batch_without_a_check_is_malformed<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let reply = send_as_is(&mut server, sid, batch(START, Class::P0, 0, 1));
    assert!(reply.close && reply.out.is_empty());
    assert_eq!(server.committed_next(&DEVICE, Class::P0), 0);
    assert!(server.alerts().is_empty());
}

fn a_batch_that_does_not_state_its_cursor_is_malformed<S: NewServer>() {
    // No device was ever made that leaves it out, so there is nothing older to allow for.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let mut silent = batch(START, Class::P0, 0, 1);
    silent.cursor_seq = None;
    let reply = send(&mut server, sid, silent);
    assert!(reply.close && reply.out.is_empty());
    assert_eq!(server.committed_next(&DEVICE, Class::P0), 0);
    assert!(server.stored(&DEVICE, Class::P0).is_empty());
    assert!(server.alerts().is_empty());
}

fn a_batch_of_no_records_is_malformed<S: NewServer>() {
    // It ends where the last commit ended, so it would otherwise read as a resend of it.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let first = batch(START, Class::P0, 0, 10);
    send(&mut server, sid, first.clone());
    let mut empty = batch(chain_of(&first), Class::P0, 1, 11);
    empty.count = 0;
    let reply = send(&mut server, sid, empty);
    assert!(reply.close && reply.out.is_empty());
    assert_eq!(server.committed_next(&DEVICE, Class::P0), 1);
    assert!(server.alerts().is_empty());
}

fn a_resend_is_acknowledged_whatever_cursor_it_states<S: NewServer>() {
    // What a resend states is where the cursor stood when it was first sent, or where a
    // Rewind put it. The server holds the batch already and has nothing to place.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let first = batch(START, Class::P0, 0, 10);
    let second = batch(chain_of(&first), Class::P0, 1, 11);
    send(&mut server, sid, first.clone());
    send(&mut server, sid, second.clone());
    for resend in [first, second.clone(), after(0, second)] {
        assert_eq!(ack_of(&send(&mut server, sid, resend)), (2, 0));
    }
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 2);
    assert!(server.alerts().is_empty());
}

fn a_quarantined_batch_moves_the_mark_the_next_one_continues_from<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let bad = unreadable(START, Class::P0, 0);
    let next = batch(chain_of(&bad), Class::P0, 1, 2);
    let jump = after(2, batch([0x55; 16], Class::P0, 6, 3));
    assert_eq!(ack_of(&send(&mut server, sid, bad)), (1, 0));
    assert_eq!(ack_of(&send(&mut server, sid, next)), (2, 0));
    assert_eq!(ack_of(&send(&mut server, sid, jump)), (7, 0));
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 2);
}

fn a_fresh_epoch_starts_every_cursor_from_nothing<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    send_series(&mut server, sid, Class::P0, 3);
    // An epoch the server does not hold: everything is uploaded again, from a cursor at 0.
    // The device's oldest frame starts at 2, and it says so.
    let (sid, _) = handshake(&mut server, &[9; 16], [3, 0, 0]);
    let stale = batch([0x55; 16], Class::P0, 3, 13);
    assert!(
        send(&mut server, sid, stale).close,
        "a cursor from the old epoch"
    );
    let (sid, _) = handshake(&mut server, &[9; 16], [3, 0, 0]);
    let oldest = after(0, batch([0x55; 16], Class::P0, 2, 12));
    assert_eq!(ack_of(&send(&mut server, sid, oldest)), (3, 0));
}

fn backup_advances_the_second_mark_and_tells_active_sessions<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    send(&mut server, sid, batch(START, Class::P0, 0, 1));
    let acks = server.advance_backup();
    assert_eq!(acks.len(), 3);
    assert!(acks.iter().all(|(s, _)| *s == sid));
    assert!(
        matches!(&acks[0].1.body, Some(Body::Ack(a)) if (a.committed_next, a.backed_up_next) == (1, 1))
    );
}

fn a_restore_forgets_what_was_not_backed_up<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let first = batch(START, Class::P0, 0, 1);
    let second = batch(chain_of(&first), Class::P0, 1, 2);
    send(&mut server, sid, first.clone());
    server.advance_backup();
    send(&mut server, sid, second.clone());

    server.restore_from_backup();
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 1);
    assert!(
        send(&mut server, sid, batch(chain_of(&second), Class::P0, 2, 3)).close,
        "sessions do not survive a restore"
    );

    let (sid, out) = handshake(&mut server, &epoch, [2, 0, 0]);
    let welcome = welcome_of(&out);
    assert_eq!(welcome.epoch, epoch);
    assert_eq!(
        (
            welcome.marks[0].committed_next,
            welcome.marks[0].backed_up_next
        ),
        (1, 1)
    );
    assert_eq!(
        welcome.marks[0].chain, first.chain,
        "the chain is restored with the mark"
    );
    send(&mut server, sid, second);
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 2);
}

fn a_new_session_evicts_the_old_one<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (old, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    handshake(&mut server, &epoch, [0; 3]);
    assert!(send(&mut server, old, batch(START, Class::P0, 0, 1)).close);
}

fn the_welcome_carries_the_chain_of_the_last_commit<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    assert!(welcome_of(&out).marks.iter().all(|m| m.chain.is_empty()));
    let last = send_series(&mut server, sid, Class::P0, 3);

    let (_, out) = handshake(&mut server, &epoch, [3, 0, 0]);
    let welcome = welcome_of(&out);
    assert_eq!(
        (welcome.marks[0].committed_next, &welcome.marks[0].chain),
        (3, &last.chain)
    );
    assert!(welcome.marks[1].chain.is_empty());
}

fn a_continuation_that_does_not_chain_from_the_last_commit_is_a_conflict<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    send_series(&mut server, sid, Class::P0, 2);

    // Sequence 2 is next, but this batch was built on some other history.
    let reply = send(&mut server, sid, batch([0x55; 16], Class::P0, 2, 7));
    assert!(reply.close);
    assert_eq!(server.alerts(), [Alert::HashConflict(DEVICE, Class::P0, 2)]);
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 2);
}

fn after_a_gap_the_chain_is_taken_from_the_device<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    send_series(&mut server, sid, Class::P0, 2);

    // Sequences 2..9 were evicted on the device, so the server cannot check this link.
    let resumed = after(2, batch([0x55; 16], Class::P0, 9, 7));
    assert_eq!(ack_of(&send(&mut server, sid, resumed.clone())), (10, 0));
    let next = batch(chain_of(&resumed), Class::P0, 10, 8);
    assert_eq!(ack_of(&send(&mut server, sid, next)), (11, 0));
    assert!(server.alerts().is_empty());
}

fn a_resync_starts_a_fresh_epoch_in_the_same_session<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    send_series(&mut server, sid, Class::P0, 3);

    // A Resync answers a Welcome, so it comes first in a session.
    let (sid, _) = handshake(&mut server, &epoch, [3, 0, 0]);
    let reply = server.on_message(sid, Envelope::of(Body::Resync(Resync {})));
    assert!(!reply.close);
    let welcome = welcome_of(&reply.out);
    assert_ne!(welcome.epoch, epoch);
    assert_eq!(welcome.marks[0].committed_next, 0);
    assert!(welcome.marks[0].chain.is_empty());
    assert_eq!(credited_classes(&reply.out), [0, 1, 2]);
    assert_eq!(server.alerts(), [Alert::Diverged(DEVICE)]);

    // The same session carries on under the new epoch, and nothing stored is lost.
    send(&mut server, sid, batch([0x55; 16], Class::P0, 0, 99));
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 4);
}

fn a_resync_is_an_answer_to_the_welcome_and_nothing_else<S: NewServer>() {
    // Each one costs the server a new epoch and a full upload, so a device gets one, and
    // only where the protocol has it.
    let resync = || Envelope::of(Body::Resync(Resync {}));
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    assert!(!server.on_message(sid, resync()).close);
    assert!(server.on_message(sid, resync()).close, "a second one");

    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    send_series(&mut server, sid, Class::P0, 1);
    assert!(server.on_message(sid, resync()).close, "after a batch");
}

/// An undecodable batch of `len` bytes that continues the chain from `prev`. The hash is
/// the true one, as from a device that sealed a block this server cannot read.
fn junk(prev: [u8; 16], first_seq: u64, len: usize) -> Batch {
    let block = vec![0xff; len];
    let hash = block_hash(&block);
    Batch {
        class: Class::P2 as u32,
        first_seq,
        count: 1,
        format_version: 1,
        compression: 0,
        hash: hash.to_vec(),
        block,
        chain: chain_hash(&prev, first_seq, 1, &hash).to_vec(),
        cursor_seq: Some(first_seq),
        check: Vec::new(),
    }
}

fn a_block_over_the_size_limit_ends_the_session<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    assert!(send(&mut server, sid, junk(START, 0, (1 << 20) + 1)).close);
    assert_eq!(server.quarantined(&DEVICE, Class::P2), 0);
    assert_eq!(server.committed_next(&DEVICE, Class::P2), 0);
}

fn quarantine_keeps_a_bounded_amount_and_the_mark_still_moves<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let mut prev = START;
    for seq in 0..10 {
        let b = junk(prev, seq, 1 << 20);
        prev = chain_of(&b);
        assert!(!send(&mut server, sid, b).close);
    }
    assert_eq!(
        server.quarantined(&DEVICE, Class::P2),
        QUARANTINE_QUOTA >> 20
    );
    assert_eq!(server.committed_next(&DEVICE, Class::P2), 10);
    assert_eq!(server.alerts().len(), 10);
}

fn a_batch_claiming_too_many_records_is_set_aside_undecoded<S: NewServer>() {
    // The count is checked before anything is decompressed: a few hundred bytes of zstd
    // can otherwise unfold into millions of records.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let mut b = batch(START, Class::P1, 0, 1);
    b.count = MAX_RECORDS + 1;
    b.chain = chain_hash(&START, 0, b.count, &b.hash.clone().try_into().unwrap()).to_vec();
    let reply = send(&mut server, sid, b);
    assert_eq!(ack_of(&reply), (u64::from(MAX_RECORDS) + 1, 0));
    assert_eq!(server.quarantined(&DEVICE, Class::P1), 1);
    assert!(server.stored(&DEVICE, Class::P1).is_empty());
}

/// A batch whose block holds `held` one-sample columns and whose count says `claimed`.
fn miscounted(held: u32, claimed: u32) -> Batch {
    let mut block = Block::new(1, 1);
    for i in 0..held {
        block.push_sample(i, 0, Value::Bool(true));
    }
    let mut encoded = Vec::new();
    block.encode(&mut encoded);
    let hash = block_hash(&encoded);
    Batch {
        class: Class::P1 as u32,
        first_seq: 0,
        count: claimed,
        format_version: 1,
        compression: 0,
        hash: hash.to_vec(),
        block: encoded,
        chain: chain_hash(&START, 0, claimed, &hash).to_vec(),
        cursor_seq: Some(0),
        check: Vec::new(),
    }
}

fn a_block_that_does_not_hold_the_records_its_batch_claims_is_set_aside<S: NewServer>() {
    // The claim is what the record limit was checked against, so it is also as far as the
    // block is decoded. More records than claimed, or fewer, and the block is not stored.
    for (held, claimed) in [(3, 1), (3, 2), (2, 3), (MAX_RECORDS + 1, MAX_RECORDS)] {
        let mut server = server::<S>(DeviceState::Active);
        let (sid, _) = handshake(&mut server, &[], [0; 3]);
        let reply = send(&mut server, sid, miscounted(held, claimed));
        assert_eq!(
            ack_of(&reply),
            (u64::from(claimed), 0),
            "{held} held, {claimed} claimed"
        );
        assert!(server.stored(&DEVICE, Class::P1).is_empty());
        assert_eq!(server.quarantined(&DEVICE, Class::P1), 1);
        assert_eq!(server.alerts(), [Alert::Quarantined(DEVICE, Class::P1, 0)]);
    }
    // The same block with a true count is stored.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    assert_eq!(ack_of(&send(&mut server, sid, miscounted(3, 3))), (3, 0));
    assert_eq!(server.stored(&DEVICE, Class::P1).len(), 1);
    assert!(server.alerts().is_empty());
}

fn a_frame_format_the_server_does_not_read_is_set_aside<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let mut b = batch(START, Class::P1, 0, 1);
    b.format_version = 2;
    assert_eq!(ack_of(&send(&mut server, sid, b)), (1, 0));
    assert_eq!(server.quarantined(&DEVICE, Class::P1), 1);
    assert_eq!(
        server.alerts(),
        [Alert::UnknownFormat(DEVICE, Class::P1, 0)]
    );
}

fn an_unknown_format_is_set_aside_without_its_hash_checked<S: NewServer>() {
    // A later format may hash its block differently, so a mismatch here proves nothing.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let mut b = batch(START, Class::P1, 0, 1);
    b.format_version = 2;
    b.block[0] ^= 0xff;
    assert_eq!(ack_of(&send(&mut server, sid, b)), (1, 0));
    assert_eq!(server.quarantined(&DEVICE, Class::P1), 1);
    assert_eq!(
        server.alerts(),
        [Alert::UnknownFormat(DEVICE, Class::P1, 0)]
    );
}

fn malformed_batches_end_the_session_without_touching_the_marks<S: NewServer>() {
    let cases: [fn(&mut Batch); 4] = [
        |b| b.first_seq = u64::MAX,
        |b| b.hash = vec![1; 4],
        |b| b.chain = Vec::new(),
        |b| b.class = 9,
    ];
    for damage in cases {
        let mut server = server::<S>(DeviceState::Active);
        let (sid, _) = handshake(&mut server, &[], [0; 3]);
        let mut b = batch(START, Class::P0, 0, 1);
        damage(&mut b);
        assert!(send(&mut server, sid, b).close);
        assert_eq!(server.committed_next(&DEVICE, Class::P0), 0);
        assert!(server.stored(&DEVICE, Class::P0).is_empty());
    }
}

fn a_hello_is_bounded_before_the_device_has_proved_anything<S: NewServer>() {
    let damaged = |damage: fn(&mut Hello)| {
        let mut env = hello(&[], [0; 3]);
        if let Some(Body::Hello(h)) = env.body.as_mut() {
            damage(h);
        }
        env
    };
    let cases: [fn(&mut Hello); 3] = [
        |h| h.cursors = vec![Cursor::default(); 4],
        |h| h.protocol_versions = vec![1; 9],
        |h| h.protocol_versions = vec![2],
    ];
    for damage in cases {
        let mut server = server::<S>(DeviceState::Active);
        let sid = server.connect(sl_sim::TEST_BINDING);
        assert!(server.on_message(sid, damaged(damage)).close);
    }
}

fn a_batch_larger_than_the_allowance_does_not_enlarge_it<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active); // grants 1 000 bytes per class
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let mut block = Block::new(1, 1);
    block.push_sample(1, 0, Value::Blob(vec![7; 3_000]));
    let mut encoded = Vec::new();
    block.encode(&mut encoded);
    let hash = block_hash(&encoded);
    let len = encoded.len() as u64;
    assert!(len > 1_000);
    let big = Batch {
        class: 0,
        first_seq: 0,
        count: 1,
        format_version: 1,
        compression: 0,
        hash: hash.to_vec(),
        block: encoded,
        chain: chain_hash(&START, 0, 1, &hash).to_vec(),
        cursor_seq: Some(0),
        check: Vec::new(),
    };
    let reply = send(&mut server, sid, big.clone());
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 1);
    // The frame cost its whole length, overdrawing the allowance, and all of it comes back:
    // the balance is 1 000 - len + len, the grant again, on both sides.
    assert!(matches!(&reply.out[1].body, Some(Body::Credit(c)) if c.bytes == len));
    // So the next batch is within the allowance.
    let next = batch(chain_of(&big), Class::P0, 1, 1);
    assert!(!send(&mut server, sid, next.clone()).close);
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 2);

    // Where commits can be held, nothing is handed back meanwhile and the balance shows
    // itself: the grant exactly, not one byte more. The reference server commits at once, so
    // it never holds a balance below the grant to test.
    if server.inject(Fault::CommitDelay { ops: u32::MAX }) {
        let almost = blob_batch(chain_of(&next), 2, 999);
        assert!(
            !send(&mut server, sid, almost.clone()).close,
            "1 000 - 999 = 1 left"
        );
        let over = batch(chain_of(&almost), Class::P0, 3, 3);
        assert!(
            !send(&mut server, sid, over.clone()).close,
            "1 byte lets one frame go"
        );
        let none = batch(chain_of(&over), Class::P0, 4, 4);
        assert!(
            send(&mut server, sid, none).close,
            "the balance is below zero"
        );
    }
}

/// A one-record P0 batch whose block is exactly `len` bytes.
fn blob_batch(prev: [u8; 16], first_seq: u64, len: usize) -> Batch {
    for n in (0..len).rev() {
        let mut block = Block::new(1, 1);
        block.push_sample(1, first_seq, Value::Blob(vec![7; n]));
        let mut encoded = Vec::new();
        block.encode(&mut encoded);
        if encoded.len() == len {
            let hash = block_hash(&encoded);
            return Batch {
                class: 0,
                first_seq,
                count: 1,
                format_version: 1,
                compression: 0,
                hash: hash.to_vec(),
                block: encoded,
                chain: chain_hash(&prev, first_seq, 1, &hash).to_vec(),
                cursor_seq: Some(first_seq),
                check: Vec::new(),
            };
        }
    }
    panic!("no blob makes a block of {len} bytes");
}

sl_sim::every_server! {
    every_welcome_and_ack_carries_its_check,
    a_first_connection_gets_an_epoch_marks_and_credit,
    a_bad_signature_closes_the_session,
    an_unknown_device_is_challenged_and_refused_like_a_bad_signature,
    hold_grants_credit_only_for_the_first_class,
    changing_a_devices_state_ends_its_session,
    an_unclaimed_device_gets_no_credit_and_nothing_is_stored,
    batches_are_stored_acknowledged_and_credited,
    a_resend_is_acknowledged_and_not_stored_twice,
    the_same_sequence_with_different_content_is_a_conflict,
    a_cursor_below_the_mark_gets_a_fresh_epoch,
    an_epoch_the_server_does_not_hold_is_replaced,
    a_block_that_fails_its_hash_ends_the_session_and_is_not_kept,
    a_block_that_does_not_decompress_ends_the_session_and_is_not_kept,
    a_block_that_matches_its_hash_and_cannot_be_read_is_quarantined_and_the_mark_moves_on,
    a_gap_in_sequences_the_device_declares_is_accepted,
    a_batch_that_does_not_continue_from_the_mark_ends_the_session,
    a_jump_is_taken_only_from_a_cursor_at_the_mark,
    a_direct_continuation_must_state_the_mark_too,
    a_header_changed_on_the_way_ends_the_session_and_nothing_is_believed,
    a_batch_without_a_check_is_malformed,
    a_batch_that_does_not_state_its_cursor_is_malformed,
    a_batch_of_no_records_is_malformed,
    a_resend_is_acknowledged_whatever_cursor_it_states,
    a_quarantined_batch_moves_the_mark_the_next_one_continues_from,
    a_fresh_epoch_starts_every_cursor_from_nothing,
    backup_advances_the_second_mark_and_tells_active_sessions,
    a_restore_forgets_what_was_not_backed_up,
    a_new_session_evicts_the_old_one,
    the_welcome_carries_the_chain_of_the_last_commit,
    a_continuation_that_does_not_chain_from_the_last_commit_is_a_conflict,
    after_a_gap_the_chain_is_taken_from_the_device,
    a_resync_starts_a_fresh_epoch_in_the_same_session,
    a_resync_is_an_answer_to_the_welcome_and_nothing_else,
    a_block_over_the_size_limit_ends_the_session,
    quarantine_keeps_a_bounded_amount_and_the_mark_still_moves,
    a_batch_claiming_too_many_records_is_set_aside_undecoded,
    a_block_that_does_not_hold_the_records_its_batch_claims_is_set_aside,
    a_frame_format_the_server_does_not_read_is_set_aside,
    an_unknown_format_is_set_aside_without_its_hash_checked,
    malformed_batches_end_the_session_without_touching_the_marks,
    a_hello_is_bounded_before_the_device_has_proved_anything,
    a_batch_larger_than_the_allowance_does_not_enlarge_it,
}
