//! The server half of the protocol, run on the reference server and on the gateway. What becomes of
//! a frame is in `accept.rs`.
mod common;

use common::{
    DEVICE, HOST, START, ack_of, block_of, chain_of, credited_classes, credits, first_epoch,
    handshake, hello, junk, seal, send, server_with, welcome_of,
};
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::frame::ChainHash;
use sl_proto::value::Value;
use sl_proto::wire::{Auth, Body, Cursor, DeviceState, Envelope, Frame, Hello, Resync};
use sl_sim::refserver::{Alert, SessionId};
use sl_sim::server::{Fault, NewServer, ProtocolServer};

/// Room for two small frames, each charged 4096 bytes, and part of a third.
const GRANT: u64 = 10_000;

fn server<S: NewServer>(state: DeviceState) -> S {
    server_with(state, GRANT)
}

/// A frame of one sample whose value is `tag`, under `first_epoch`, chained from `prev`.
fn frame(prev: ChainHash, class: Class, first_seq: u64, tag: i64) -> Frame {
    frame_in(&first_epoch(), prev, class, first_seq, tag)
}

/// The same, under the `epoch` of a Welcome.
fn frame_in(epoch: &[u8], prev: ChainHash, class: Class, first_seq: u64, tag: i64) -> Frame {
    let epoch = epoch.try_into().unwrap();
    let block = block_of(Value::I64(tag), first_seq);
    seal(epoch, prev, class, first_seq, &[block])
}

/// The same frame, from a device whose cursor stood at `cursor_seq` before it: lower than
/// the frame's first sequence when the device stepped over records it no longer holds.
fn after(cursor_seq: u64, mut frame: Frame) -> Frame {
    frame.cursor_seq = Some(cursor_seq);
    frame.with_check()
}

/// Send `n` chained one-record frames starting at sequence 0; returns the last one.
fn send_series<S: ProtocolServer>(server: &mut S, sid: SessionId, class: Class, n: u64) -> Frame {
    let mut prev = START;
    let mut last = None;
    for seq in 0..n {
        let b = frame(prev, class, seq, seq as i64 + 10);
        prev = chain_of(&b);
        assert!(!send(server, sid, b.clone()).close);
        last = Some(b);
    }
    last.expect("n is at least 1")
}

/// Every Welcome and Ack carries the check over its fields, taken as it was sent, so the
/// device can tell one damaged on the way from one that was not.
fn every_welcome_and_ack_carries_its_check<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    assert!(welcome_of(&out).is_intact());
    let last = send_series(&mut server, sid, Class::P0, 2);
    let reply = send(&mut server, sid, frame(chain_of(&last), Class::P0, 2, 9));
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
        "one Ack for the frame and one per class at the backup"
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
    let mut unknown = S::with_grant(HOST, [GRANT; 3]);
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
        ack_of(&send(&mut server, sid, frame(START, Class::P0, 0, 1))),
        (1, 0)
    );

    // A frame the device had no credit for is not dropped in silence: the device has
    // already moved past it, and would never send it again. The session ends, and the
    // device starts over from the marks of its next Welcome.
    assert!(send(&mut server, sid, frame(START, Class::P1, 0, 1)).close);
    assert!(server.stored(&DEVICE, Class::P1).is_empty());
    assert_eq!(server.committed_next(&DEVICE, Class::P1), 0);
}

fn changing_a_devices_state_ends_its_session<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    server.set_state(&DEVICE, DeviceState::Hold);
    assert!(send(&mut server, sid, frame(START, Class::P1, 0, 1)).close);
    assert!(server.stored(&DEVICE, Class::P1).is_empty());

    let (_, out) = handshake(&mut server, &[], [0; 3]);
    assert_eq!(welcome_of(&out).state(), DeviceState::Hold);
    assert_eq!(credited_classes(&out), [0]);
}

fn an_unclaimed_device_gets_no_credit_and_nothing_is_stored<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Unclaimed);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    assert!(credited_classes(&out).is_empty());
    send(&mut server, sid, frame(START, Class::P0, 0, 1));
    assert!(server.stored(&DEVICE, Class::P0).is_empty());
}

fn the_same_sequence_with_different_content_is_a_conflict<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let first_epoch = welcome_of(&out).epoch;
    send(&mut server, sid, frame(START, Class::P0, 0, 10));
    let reply = send(&mut server, sid, frame(START, Class::P0, 0, 99));
    assert!(reply.close);
    assert_eq!(server.alerts(), [Alert::HashConflict(DEVICE, Class::P0, 0)]);

    let (sid, out) = handshake(&mut server, &first_epoch, [1, 0, 0]);
    let welcome = welcome_of(&out);
    assert_ne!(welcome.epoch, first_epoch);
    assert_eq!(welcome.marks[0].committed_next, 0);
    let again = frame_in(&welcome.epoch, START, Class::P0, 0, 99);
    assert!(!send(&mut server, sid, again).close);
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

fn a_frame_that_does_not_continue_from_the_mark_ends_the_session<S: NewServer>() {
    // Three frames sent one after the other, before any Ack. The third arrives second.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, out) = handshake(&mut server, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let a = frame(START, Class::P0, 0, 10);
    let b = frame(chain_of(&a), Class::P0, 1, 11);
    let c = frame(chain_of(&b), Class::P0, 2, 12);
    assert_eq!(ack_of(&send(&mut server, sid, a.clone())), (1, 0));

    // It says the device's cursor stood at 2. The mark is 1, so something is missing. Taken
    // as a jump, it would turn the second frame into a resend: acknowledged and not stored.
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
            after(cursor_seq, frame([0x55; 32], Class::P0, 9, 7)),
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
    let next = frame(chain_of(&last), Class::P0, 2, 7);
    assert!(send(&mut server, sid, after(1, next)).close);
    assert_eq!(server.committed_next(&DEVICE, Class::P0), 2);
    assert_eq!(server.alerts(), [Alert::OutOfOrder(DEVICE, Class::P0, 2)]);
}

fn a_frame_changed_on_the_way_ends_the_session_and_nothing_is_believed<S: NewServer>() {
    // Each of these, believed, moves the mark past records the server does not hold: a
    // higher first sequence reads as a jump the device made, a higher end as more records,
    // another class as that class's records, changed bytes as a frame to set aside.
    let damage: [fn(&mut Frame); 6] = [
        |f| f.first_seq = 10,
        |f| f.end_seq = 5,
        |f| f.class = 1,
        |f| f.cursor_seq = Some(0),
        |f| f.chain_after[3] ^= 4,
        |f| f.frame[90] ^= 4,
    ];
    for change in damage {
        let mut server = server::<S>(DeviceState::Active);
        let (sid, out) = handshake(&mut server, &[], [0; 3]);
        let epoch = welcome_of(&out).epoch;
        let last = send_series(&mut server, sid, Class::P0, 1);
        let intact = frame(chain_of(&last), Class::P0, 1, 7);
        let mut next = intact.clone();
        change(&mut next);
        // A first sequence past the end is malformed; keep the range in order.
        next.end_seq = next.end_seq.max(next.first_seq + 1);

        let reply = send(&mut server, sid, next.clone());
        assert!(reply.close && reply.out.is_empty(), "no Ack");
        for class in Class::ALL {
            let before = u64::from(class == Class::P0);
            assert_eq!(server.committed_next(&DEVICE, class), before);
            assert_eq!(server.quarantined(&DEVICE, class), 0);
        }
        let class = Class::from_u32(next.class).unwrap();
        assert_eq!(
            server.alerts(),
            [Alert::Damaged(DEVICE, class, next.first_seq)]
        );

        // Nothing was changed, so the frame as the device sent it is still welcome.
        let (sid, _) = handshake(&mut server, &epoch, [2, 0, 0]);
        assert_eq!(ack_of(&send(&mut server, sid, intact)), (2, 0));
    }
}

fn a_frame_of_no_records_is_malformed<S: NewServer>() {
    // It ends where the last commit ended, so it would otherwise read as a resend of it.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let first = frame(START, Class::P0, 0, 10);
    send(&mut server, sid, first.clone());
    let mut empty = frame(chain_of(&first), Class::P0, 1, 11);
    empty.end_seq = 1;
    let reply = send(&mut server, sid, empty.with_check());
    assert!(reply.close && reply.out.is_empty());
    assert_eq!(server.committed_next(&DEVICE, Class::P0), 1);
    assert!(server.alerts().is_empty());
}

fn a_resend_is_acknowledged_whatever_cursor_it_states<S: NewServer>() {
    // What a resend states is where the cursor stood when it was first sent, or where a
    // Rewind put it. The server holds the frame already and has nothing to place.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let first = frame(START, Class::P0, 0, 10);
    let second = frame(chain_of(&first), Class::P0, 1, 11);
    send(&mut server, sid, first.clone());
    send(&mut server, sid, second.clone());
    for resend in [first, second.clone(), after(0, second)] {
        assert_eq!(ack_of(&send(&mut server, sid, resend)), (2, 0));
    }
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 2);
    assert!(server.alerts().is_empty());
}

fn a_quarantined_frame_moves_the_mark_the_next_one_continues_from<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let bad = junk(Class::P0, 0, 40);
    let next = frame(chain_of(&bad), Class::P0, 1, 2);
    let jump = after(2, frame([0x55; 32], Class::P0, 6, 3));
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
    // The device's oldest record is 2, and it says so.
    let (sid, out) = handshake(&mut server, &[9; 16], [3, 0, 0]);
    let stale = frame_in(&welcome_of(&out).epoch, [0x55; 32], Class::P0, 3, 13);
    assert!(
        send(&mut server, sid, stale).close,
        "a cursor from the old epoch"
    );
    let (sid, out) = handshake(&mut server, &[9; 16], [3, 0, 0]);
    let epoch = welcome_of(&out).epoch;
    let oldest = after(0, frame_in(&epoch, [0x55; 32], Class::P0, 2, 12));
    assert_eq!(ack_of(&send(&mut server, sid, oldest)), (3, 0));
    assert_eq!(server.quarantined(&DEVICE, Class::P0), 0);
}

fn backup_advances_the_second_mark_and_tells_active_sessions<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    send(&mut server, sid, frame(START, Class::P0, 0, 1));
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
    let first = frame(START, Class::P0, 0, 1);
    let second = frame(chain_of(&first), Class::P0, 1, 2);
    send(&mut server, sid, first.clone());
    server.advance_backup();
    send(&mut server, sid, second.clone());

    server.restore_from_backup();
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 1);
    assert!(
        send(&mut server, sid, frame(chain_of(&second), Class::P0, 2, 3)).close,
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
        welcome.marks[0].chain, first.chain_after,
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
    assert!(send(&mut server, old, frame(START, Class::P0, 0, 1)).close);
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
        (3, &last.chain_after)
    );
    assert!(welcome.marks[1].chain.is_empty());
}

fn after_a_gap_the_chain_is_taken_from_the_device<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    send_series(&mut server, sid, Class::P0, 2);

    // Sequences 2..9 were evicted on the device, so the server cannot check this link.
    let resumed = after(2, frame([0x55; 32], Class::P0, 9, 7));
    assert_eq!(ack_of(&send(&mut server, sid, resumed.clone())), (10, 0));
    let next = frame(chain_of(&resumed), Class::P0, 10, 8);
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
    let first = frame_in(&welcome.epoch, [0x55; 32], Class::P0, 0, 99);
    send(&mut server, sid, first);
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
    assert!(server.on_message(sid, resync()).close, "after a frame");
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

/// A P0 frame of one block of blobs of these lengths, chained from `prev`.
fn blobs(prev: ChainHash, first_seq: u64, lens: &[usize]) -> Frame {
    let mut block = Block::new(1, 1, 0);
    for (t, len) in lens.iter().enumerate() {
        block.push_sample(1, None, t as u64, Value::Blob(vec![7; *len]));
    }
    seal(first_epoch(), prev, Class::P0, first_seq, &[block])
}

fn a_frame_larger_than_the_allowance_does_not_enlarge_it<S: NewServer>() {
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let big = blobs(START, 0, &[4_000; 8]);
    let len = big.frame.len() as u64;
    assert!(len > GRANT);
    let reply = send(&mut server, sid, big.clone());
    // The frame cost its whole length, overdrawing the allowance, and all of it comes back:
    // the balance is the grant again, on both sides.
    assert_eq!(credits(&reply.out), [(0, len)]);
    // So the next frame is within the allowance.
    let next = frame(chain_of(&big), Class::P0, big.end_seq, 1);
    assert!(!send(&mut server, sid, next.clone()).close);
    assert_eq!(server.stored(&DEVICE, Class::P0).len(), 2);

    // Where commits can be held, nothing is handed back meanwhile and the balance shows
    // itself: the grant exactly, not one byte more. The reference server commits at once, so
    // it never holds a balance below the grant to test.
    if server.inject(Fault::CommitDelay { ops: u32::MAX }) {
        let of = |last| blobs(chain_of(&next), next.end_seq, &[4_000, 4_000, last]);
        let spare = GRANT as usize - 1 - of(1_000).frame.len();
        let almost = of(1_000 + spare);
        assert_eq!(almost.frame.len() as u64, GRANT - 1);
        assert!(!send(&mut server, sid, almost.clone()).close, "1 left");
        let over = frame(chain_of(&almost), Class::P0, almost.end_seq, 3);
        assert!(
            !send(&mut server, sid, over.clone()).close,
            "1 byte lets one frame go"
        );
        let none = frame(chain_of(&over), Class::P0, over.end_seq, 4);
        assert!(
            send(&mut server, sid, none).close,
            "the balance is below zero"
        );
    }
}

fn small_frames_are_charged_the_least_a_frame_costs<S: NewServer>() {
    // Only where commits can be held is the balance to be seen: three frames of a few hundred
    // bytes are all that 10,000 bytes allow. `accept.rs` shows the same of the credit that a
    // full quarantine holds back, on both servers.
    let mut server = server::<S>(DeviceState::Active);
    let (sid, _) = handshake(&mut server, &[], [0; 3]);
    let held = server.inject(Fault::CommitDelay { ops: u32::MAX });
    let mut prev = START;
    for seq in 0..4 {
        let f = frame(prev, Class::P0, seq, 1);
        assert!(f.frame.len() < 1_000);
        prev = chain_of(&f);
        let reply = send(&mut server, sid, f);
        assert_eq!(reply.close, held && seq == 3, "frame {seq}");
        if !held {
            assert_eq!(credits(&reply.out), [(0, 4_096)]);
        }
    }
}

sl_sim::every_server! {
    every_welcome_and_ack_carries_its_check,
    a_first_connection_gets_an_epoch_marks_and_credit,
    a_bad_signature_closes_the_session,
    an_unknown_device_is_challenged_and_refused_like_a_bad_signature,
    hold_grants_credit_only_for_the_first_class,
    changing_a_devices_state_ends_its_session,
    an_unclaimed_device_gets_no_credit_and_nothing_is_stored,
    the_same_sequence_with_different_content_is_a_conflict,
    a_cursor_below_the_mark_gets_a_fresh_epoch,
    an_epoch_the_server_does_not_hold_is_replaced,
    a_frame_that_does_not_continue_from_the_mark_ends_the_session,
    a_jump_is_taken_only_from_a_cursor_at_the_mark,
    a_direct_continuation_must_state_the_mark_too,
    a_frame_changed_on_the_way_ends_the_session_and_nothing_is_believed,
    a_frame_of_no_records_is_malformed,
    a_resend_is_acknowledged_whatever_cursor_it_states,
    a_quarantined_frame_moves_the_mark_the_next_one_continues_from,
    a_fresh_epoch_starts_every_cursor_from_nothing,
    backup_advances_the_second_mark_and_tells_active_sessions,
    a_restore_forgets_what_was_not_backed_up,
    a_new_session_evicts_the_old_one,
    the_welcome_carries_the_chain_of_the_last_commit,
    after_a_gap_the_chain_is_taken_from_the_device,
    a_resync_starts_a_fresh_epoch_in_the_same_session,
    a_resync_is_an_answer_to_the_welcome_and_nothing_else,
    a_hello_is_bounded_before_the_device_has_proved_anything,
    a_frame_larger_than_the_allowance_does_not_enlarge_it,
    small_frames_are_charged_the_least_a_frame_costs,
}
