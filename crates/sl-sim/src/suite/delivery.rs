//! Named scenarios with simulated boats.
use std::collections::VecDeque;

use crate::boat::{Boat, HOSTNAME};
use crate::refserver::Alert;
use crate::server::{Fault, NewServer, ProtocolServer};
use crate::world::World;
use prost::Message;
use sl_proto::block::Block;
use sl_proto::frame::block_hash;
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_proto::wire::{Body, DeviceState, Envelope, Frame, Mark};
use sl_server_core::store::FrameStatus;
use sl_server_core::test_identity;

const ROOMY: u64 = 64 << 20;

/// The server holds exactly the blocks each boat made durable, once each, in order.
fn assert_server_matches_boats<S: ProtocolServer>(w: &World<S>) {
    for (i, boat) in w.boats.iter().enumerate() {
        for class in Class::ALL {
            assert_eq!(
                w.server.stored_hashes(&boat.device_id, class),
                boat.truth[class.index()],
                "boat {i} {class:?}"
            );
        }
    }
}

pub fn everything_recorded_arrives_once<S: NewServer>() {
    let mut w = World::<S>::new(3, ROOMY);
    for i in 0..3 {
        w.connect(i);
        w.boats[i].run(120);
        w.pump(i);
    }
    w.settle();
    assert!(w.boats.iter().all(|b| b.truth[0].len() >= 20));
    assert_server_matches_boats(&w);
    assert!(w.server.alerts().is_empty());
}

pub fn after_an_outage_the_track_uploads_before_everything_else<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    w.boats[0].run(600);
    w.connect(0);
    w.pump(0);

    let classes: Vec<Class> = w
        .server
        .arrivals()
        .iter()
        .map(|(_, class)| *class)
        .collect();
    let last_p0 = classes.iter().rposition(|c| *c == Class::P0).unwrap();
    let first_other = classes.iter().position(|c| *c != Class::P0).unwrap();
    assert!(
        last_p0 < first_other,
        "a lower class arrived before the track finished"
    );
    w.settle();
    assert_server_matches_boats(&w);
}

pub fn power_cuts_lose_only_what_was_not_yet_sealed<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    w.connect(0);
    for round in 0..40u64 {
        w.boats[0].run(7);
        w.boats[0].cut_power_after(round * 13 % 200);
        w.boats[0].run(3);
        w.connect(0);
        w.pump(0);
    }
    assert!(
        w.boats[0].boot_id > 20,
        "power cuts should have forced reboots"
    );
    w.settle();
    assert_server_matches_boats(&w);
}

pub fn a_device_keeps_data_until_it_is_backed_up<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    w.boats[0].run(60);
    w.boats[0].flush();
    w.connect(0);
    w.pump(0);
    assert_eq!(
        w.server.committed_next(&w.boats[0].device_id, Class::P0),
        w.boats[0].log().next_seq(Class::P0)
    );
    assert_eq!(
        w.boats[0].log().first_retained_seq(Class::P0).unwrap(),
        0,
        "committed is not enough to trim"
    );

    w.backup();
    assert_eq!(w.boats[0].log().storage().used(), 0);
}

pub fn a_server_restore_loses_nothing<S: NewServer>() {
    let mut w = World::<S>::new(2, ROOMY);
    for i in 0..2 {
        w.boats[i].run(60);
        w.connect(i);
        w.pump(i);
    }
    w.backup();
    for i in 0..2 {
        w.boats[i].run(60);
        w.send_now(i);
    }
    let before = w
        .server
        .stored_hashes(&w.boats[0].device_id, Class::P0)
        .len();

    w.restore();
    assert!(
        w.server
            .stored_hashes(&w.boats[0].device_id, Class::P0)
            .len()
            < before
    );

    for i in 0..2 {
        w.boats[i].run(30);
    }
    w.settle();
    assert_server_matches_boats(&w);
}

pub fn on_hold_everything_waits_on_the_boat<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let id = w.boats[0].device_id;
    w.server.set_state(&id, DeviceState::Hold);
    w.boats[0].run(90);
    w.settle();

    for class in Class::ALL {
        assert!(w.server.stored_hashes(&id, class).is_empty());
        // It goes on recording, and drops none of it.
        let held = w.boats[0].log().read_all(class).unwrap().len();
        assert_eq!(held, w.boats[0].truth[class.index()].len());
    }
    assert!(w.boats[0].truth[1].len() > 10);

    w.server.set_state(&id, DeviceState::Active);
    w.settle();
    assert_server_matches_boats(&w);
}

/// Connect boat 0, let it record, and carry its frames to the server by hand, `change` applied to
/// the first one of P1 on the way. Then bring everything to rest. Returns that frame as it was
/// changed, and the hashes of the blocks it held.
fn change_one_frame<S: NewServer>(
    w: &mut World<S>,
    change: impl Fn(Frame) -> Frame,
) -> (Frame, Vec<[u8; 32]>) {
    w.boats[0].run(20);
    w.settle();
    let settled = w.boats[0].truth[1].len();
    w.boats[0].run(20);
    w.boats[0].flush();
    let held = w.boats[0].truth[1][settled..].to_vec();
    assert!(!held.is_empty());
    w.boats[0].send_now();

    let sid = w.link(0).expect("connected");
    let mut changed = None;
    'link: loop {
        let up = w.boats[0].poll();
        if up.is_empty() {
            break;
        }
        for mut msg in up {
            if let Some(Body::Frame(f)) = &mut msg.body
                && f.class == Class::P1 as u32
                && changed.is_none()
            {
                *f = change(f.clone());
                changed = Some(f.clone());
            }
            let reply = w.server.on_message(sid, msg);
            for answer in reply.out {
                w.boats[0].receive(answer);
            }
            if reply.close {
                w.disconnect(0);
                break 'link;
            }
        }
    }
    w.boats[0].run(20);
    w.settle();
    (changed.expect("a P1 frame was sent"), held)
}

pub fn a_frame_the_server_cannot_open_does_not_wedge_the_cursor<S: NewServer>() {
    // These are the bytes the device means to send: the check says so. It would send them again
    // whatever the server answered, so they are kept as they came, and the class goes on.
    let mut w = World::<S>::new(1, ROOMY);
    let id = w.boats[0].device_id;
    let (sent, lost) = change_one_frame(&mut w, |mut f| {
        *f.frame.last_mut().unwrap() ^= 1;
        f.with_check()
    });

    assert_eq!(w.server.quarantined(&id, Class::P1), 1);
    let frames = w.server.frames(&id, Class::P1);
    let kept: Vec<_> = frames
        .iter()
        .filter(|f| f.status != FrameStatus::Stored)
        .collect();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].frame, sent.frame);
    assert!(
        matches!(w.server.alerts(), [Alert::Quarantined(_, Class::P1, seq, _)] if *seq == sent.first_seq)
    );
    let stored = w.server.stored_hashes(&id, Class::P1);
    let expected: Vec<_> = w.boats[0].truth[1]
        .iter()
        .copied()
        .filter(|hash| !lost.contains(hash))
        .collect();
    assert_eq!(stored, expected, "everything around it is stored");
    assert_eq!(w.server.stored_hashes(&id, Class::P0), w.boats[0].truth[0]);
    assert_eq!(w.boats[0].log().storage().used(), 0);
}

pub fn a_frame_damaged_on_its_way_is_not_acknowledged_and_comes_again<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let id = w.boats[0].device_id;
    let (sent, _) = change_one_frame(&mut w, |mut f| {
        *f.frame.last_mut().unwrap() ^= 1;
        f
    });

    assert!(
        matches!(w.server.alerts(), [Alert::Damaged(_, Class::P1, seq)] if *seq == sent.first_seq)
    );
    assert_eq!(w.server.quarantined(&id, Class::P1), 0);
    assert_server_matches_boats(&w);
}

pub fn a_cloned_device_raises_an_alert_and_neither_copy_loses_data<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let id = w.boats[0].device_id;
    w.boats[0].run(60);
    w.connect(0);
    w.pump(0);

    let twin = w.boats[0].clone_device();
    let twin = w.add_unregistered(twin);
    w.boats[0].run(60);
    w.boats[twin].run(60);
    w.settle();

    assert!(
        w.server
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::CursorBelowMark(_) | Alert::StaleEpoch(_)))
    );
    for class in Class::ALL {
        let stored = w.server.stored_hashes(&id, class);
        for boat in [&w.boats[0], &w.boats[twin]] {
            for hash in &boat.truth[class.index()] {
                assert_eq!(
                    stored.iter().filter(|h| *h == hash).count(),
                    1,
                    "{class:?} block missing or doubled"
                );
            }
        }
    }
}

/// Whether `msg` is a Welcome, whose marks are kept in `marks` as (committed, backed up).
fn welcomed(msg: &Envelope, marks: &mut Vec<(u64, u64)>) -> bool {
    let Some(Body::Welcome(welcome)) = &msg.body else {
        return false;
    };
    let of = |m: &Mark| (m.committed_next, m.backed_up_next);
    *marks = welcome.marks.iter().map(of).collect();
    true
}

/// How many records boat `i` holds, per class.
fn held<S: ProtocolServer>(w: &World<S>, i: usize) -> [usize; 3] {
    Class::ALL.map(|class| w.boats[i].log().read_all(class).unwrap().len())
}

pub fn marks_belong_to_the_epoch_they_were_made_in<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let id = w.boats[0].device_id;
    w.boats[0].run(20);
    w.settle();
    let copy = w.boats[0].clone_device();
    let copy = w.add_unregistered(copy);
    w.boats[0].run(120);
    w.send_now(0);
    w.boats[copy].run(20);
    w.boats[copy].flush();
    let first = w.server.epoch(&id);

    // The copy is behind the marks, so it gets a fresh epoch. It sends nothing under it, and the
    // server backs up all it has. At the next Welcome the marks of that epoch are still zero.
    let mut marks = Vec::new();
    assert!(w.connect_until(copy, |msg| welcomed(msg, &mut marks)));
    let second = w.server.epoch(&id);
    assert_ne!(first, second);
    let before = held(&w, copy);
    assert!(before.iter().all(|n| *n > 0), "{before:?}");
    w.backup();
    assert!(w.connect_until(copy, |msg| welcomed(msg, &mut marks)));
    assert_eq!(w.server.epoch(&id), second);
    assert_eq!(marks, [(0, 0); 3]);
    assert_eq!(held(&w, copy), before);

    w.settle();
    for class in Class::ALL {
        let stored = w.server.stored_hashes(&id, class);
        for boat in &w.boats {
            let sealed = &boat.truth[class.index()];
            assert!(sealed.iter().all(|hash| stored.contains(hash)), "{class:?}");
        }
    }
}

pub fn the_marks_are_taken_for_every_class_or_for_none<S: NewServer>() {
    // Both copies hold the same P1, so its chain agrees at the mark whichever of them uploaded
    // it. Their P0 differs, as each boot declares itself there. `more`: whether the original's
    // P0 ends below the mark or beyond it.
    for more in [0, 60] {
        let mut w = World::<S>::new(1, ROOMY);
        let id = w.boats[0].device_id;
        w.boats[0].run(20);
        w.settle();
        w.disconnect(0);
        w.boats[0].run(60);
        w.boats[0].flush();
        let copy = w.boats[0].clone_device();
        let copy = w.add_unregistered(copy);
        w.boats[0].run(more);
        w.boats[0].flush();
        w.connect(copy);
        w.backup();
        let (epoch, before) = (w.server.epoch(&id), held(&w, 0));
        let mark = w.server.committed_next(&id, Class::P1);
        assert!(mark > 0 && mark <= w.boats[0].log().next_seq(Class::P1));

        w.connect(0);
        assert_ne!(w.server.epoch(&id), epoch, "{more}");
        assert_eq!(held(&w, 0), before, "{more}");
        assert_eq!(
            Class::ALL.map(|class| w.server.committed_next(&id, class)),
            Class::ALL.map(|class| w.boats[0].log().next_seq(class)),
            "{more}"
        );
    }
}

pub fn a_full_buffer_gives_up_raw_capture_first_and_says_so<S: NewServer>() {
    let mut w = World::<S>::new(1, 40_000);
    let id = w.boats[0].device_id;
    w.boats[0].run(3_000);
    assert!(
        w.boats[0].log().first_retained_seq(Class::P2).unwrap() > 0,
        "raw capture should be evicted first"
    );
    w.settle();

    let lost: u64 = w
        .server
        .stored(&id, Class::P0)
        .iter()
        .flat_map(|stored| stored.block.gaps.iter())
        .filter(|gap| gap.lost_class == Class::P2 as u8)
        .map(|gap| gap.lost_records)
        .sum();
    assert!(lost > 0, "evictions must be reported as gaps");
}

/// Append one valid one-record block whose content depends on `tag`; returns its hash.
fn append_distinct(boat: &mut Boat, tag: i64) -> [u8; 32] {
    let mut block = Block::new(99, 1, 0);
    block.push_sample(77, None, 1, Value::I64(tag));
    let mut encoded = Vec::new();
    block.encode(&mut encoded).unwrap();
    boat.log_mut()
        .append(Class::P1, 99, 1, 1, &encoded)
        .unwrap();
    block_hash(&encoded)
}

pub fn clones_whose_counters_match_but_whose_content_differs_both_arrive<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let id = w.boats[0].device_id;
    w.boats[0].run(20);
    w.boats[0].flush();
    w.connect(0);
    w.pump(0);
    // The Welcome left a Server anchor in the open P0 block: seal and upload it too, so the
    // clone starts from a log the server holds all of, as the scenario intends.
    w.boats[0].flush();
    w.send_now(0);

    // Two devices, one identity, the same sequence numbers, different data. Counters alone
    // cannot tell them apart; only the chain can.
    let twin = w.boats[0].clone_device();
    let twin = w.add_unregistered(twin);
    // The clone is a new boot, which it declared in one block. So is the original from here on.
    w.boats[0].reboot();
    let original = append_distinct(&mut w.boats[0], 1);
    let copy = append_distinct(&mut w.boats[twin], 2);
    for class in [Class::P0, Class::P1] {
        assert_eq!(
            w.boats[0].log().next_seq(class),
            w.boats[twin].log().next_seq(class),
            "{class:?}"
        );
    }
    w.settle();

    let stored = w.server.stored_hashes(&id, Class::P1);
    assert!(
        stored.contains(&original),
        "the original's block is missing"
    );
    assert!(stored.contains(&copy), "the clone's block is missing");
    assert!(
        w.server
            .alerts()
            .iter()
            .any(|a| matches!(a, Alert::Diverged(_)))
    );
}

pub fn a_hold_applied_while_connected_loses_nothing<S: NewServer>() {
    // The boat still has credit for every class when the hold lands. What it sends under
    // that credit must not vanish: it comes back once the hold is lifted.
    let mut w = World::<S>::new(1, ROOMY);
    let id = w.boats[0].device_id;
    w.connect(0);
    w.boats[0].run(10);
    w.send_now(0);

    w.server.set_state(&id, DeviceState::Hold);
    w.boats[0].run(10);
    w.send_now(0);

    w.server.set_state(&id, DeviceState::Active);
    w.boats[0].run(10);
    w.send_now(0);
    w.backup();
    w.settle();
    assert_server_matches_boats(&w);
}

pub fn a_loss_is_declared_before_the_upload_passes_it<S: NewServer>() {
    // A record reads badly while the upload runs, the power goes before the recorder's next
    // tick, and the record reads well again. Whatever the device made durable is then with the
    // server or named in a gap there.
    for class in Class::ALL {
        for (header, newest) in [(false, false), (true, false), (false, true), (true, true)] {
            let what = format!("{class:?}, header {header}, newest {newest}");
            let mut w = World::<S>::new(1, ROOMY);
            let id = w.boats[0].device_id;
            w.boats[0].run(60);
            w.boats[0].flush();
            let records = w.boats[0].log().read_all(class).unwrap();
            let damaged = &records[if newest { records.len() - 1 } else { 3 }];
            let at = if header {
                damaged.offset + 20
            } else {
                (damaged.offset + damaged.next_offset) / 2
            };
            w.boats[0].log_mut().storage_mut().corrupt(class, at);

            w.connect(0);
            w.send_now(0);
            w.backup();
            let undeclared = w.boats[0].log().undeclared();
            assert_eq!(undeclared.len(), 1, "{what}");
            assert!(
                w.server.committed_next(&id, class) <= damaged.header.first_seq,
                "{what}: the server has what follows a loss that no gap declares"
            );

            w.boats[0].log_mut().storage_mut().corrupt(class, at);
            w.boats[0].reboot();
            w.settle();
            assert_server_matches_boats(&w);
            assert!(w.server.alerts().is_empty(), "{what}");
        }
    }
}

pub fn the_upload_goes_on_once_a_loss_is_declared<S: NewServer>() {
    // The damage stays. Each loss waits for one tick and no longer, and everything else arrives.
    for class in Class::ALL {
        let mut w = World::<S>::new(1, ROOMY);
        let id = w.boats[0].device_id;
        w.boats[0].run(600);
        w.boats[0].flush();
        let records = w.boats[0].log().read_all(class).unwrap();
        let mut lost = Vec::new();
        for (n, record) in records.iter().enumerate().skip(1).step_by(3) {
            // In the header, or in the block behind it.
            let at = if n % 2 == 0 { 20 } else { 110 };
            let storage = w.boats[0].log_mut().storage_mut();
            storage.corrupt(class, record.offset + at);
            lost.push(record.header);
        }
        assert!(lost.len() > 10);

        w.connect(0);
        for _ in 0..lost.len() {
            w.boats[0].run(1);
            w.send_now(0);
        }
        w.backup();
        assert!(w.boats[0].log().undeclared().is_empty(), "{class:?}");
        assert!(
            w.server.committed_next(&id, class) >= records.last().unwrap().end_seq(),
            "{class:?}"
        );
        let stored = w.server.stored(&id, Class::P0);
        let gaps = stored.iter().flat_map(|b| &b.block.gaps);
        let gaps: Vec<_> = gaps.filter(|g| g.lost_class == class as u8).collect();
        for header in &lost {
            let named = gaps.iter().any(|gap| {
                gap.lost_first_seq <= header.first_seq
                    && header.end_seq() <= gap.lost_first_seq + gap.lost_records
            });
            assert!(named, "{class:?} {}", header.first_seq);
        }
        let stored = w.server.stored_hashes(&id, class);
        for record in &records {
            let sent = stored.contains(&record.header.hash);
            assert!(sent != lost.contains(&record.header), "{class:?}");
        }
    }
}

pub fn a_loss_holds_no_class_past_the_end_of_a_session_or_a_restart<S: NewServer>() {
    #[derive(Clone, Copy, Debug)]
    enum Then {
        Cut,
        Stop,
        PowerCut,
    }
    // The damage stays. The upload finds it as the session ends, or it is there before the boot.
    for class in Class::ALL {
        for (header, found) in [(false, false), (false, true), (true, false), (true, true)] {
            for then in [Then::Cut, Then::Stop, Then::PowerCut] {
                let what = format!("{class:?}, header {header}, found {found}, {then:?}");
                let mut w = World::<S>::new(1, ROOMY);
                let id = w.boats[0].device_id;
                w.boats[0].run(60);
                w.boats[0].flush();
                let records = w.boats[0].log().read_all(class).unwrap();
                let damaged = &records[2];
                let at = if header {
                    damaged.offset + 20
                } else {
                    (damaged.offset + damaged.next_offset) / 2
                };
                let storage = w.boats[0].log_mut().storage_mut();
                storage.corrupt(class, at);
                // A header that one bit of rot hit is repaired at the next start, two are not.
                storage.corrupt(class, at + 1);
                if found {
                    w.connect(0);
                    w.send_now(0);
                    assert_eq!(w.boats[0].log().undeclared().len(), 1, "{what}");
                    w.disconnect(0);
                }
                match then {
                    Then::Cut => {}
                    Then::Stop => {
                        w.boats[0].flush();
                        w.boats[0].reboot();
                    }
                    Then::PowerCut => w.boats[0].reboot(),
                }
                w.connect(0);
                w.send_now(0);
                w.boats[0].run(1);
                w.settle();

                assert!(w.boats[0].log().undeclared().is_empty(), "{what}");
                assert_eq!(
                    w.boats[0].log().storage().used(),
                    0,
                    "{what}: all of it went"
                );
                let mut made = w.boats[0].truth[class.index()].clone();
                made.retain(|hash| *hash != damaged.header.hash);
                assert_eq!(w.server.stored_hashes(&id, class), made, "{what}");
                let stored = w.server.stored(&id, Class::P0);
                let mut gaps = stored.iter().flat_map(|b| &b.block.gaps);
                let named = gaps.any(|gap| {
                    gap.lost_class == class as u8
                        && gap.lost_first_seq <= damaged.header.first_seq
                        && damaged.header.end_seq() <= gap.lost_first_seq + gap.lost_records
                });
                assert!(named, "{what}");
            }
        }
    }
}

pub fn a_rotted_newest_record_after_upload_costs_nothing<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let id = w.boats[0].device_id;
    w.connect(0);
    w.boats[0].run(20);
    w.send_now(0);

    // The newest record is on the server, then rots on the boat. The reboot keeps the rotted
    // record and declares it lost, so its sequence numbers are never handed out again. The
    // server holds the data and a gap over it (over-reporting), sees nothing go backwards,
    // and raises no alert: everything arrives once.
    let last = w.boats[0].log().read_all(Class::P0).unwrap().pop().unwrap();
    assert_eq!(w.server.committed_next(&id, Class::P0), last.end_seq());
    w.boats[0]
        .log_mut()
        .storage_mut()
        .corrupt(Class::P0, last.next_offset - 1);
    w.boats[0].reboot();
    w.connect(0);
    w.boats[0].run(5);
    w.pump(0);
    w.settle();

    assert!(w.server.alerts().is_empty(), "{:?}", w.server.alerts());
    assert_server_matches_boats(&w);
}

/// Credits still on the wire while the boat's allowance is nearly spent. Only the
/// gateway-based servers keep a credit balance, so only they can close a session for
/// overspending it: the boat and the server must charge each frame alike, or the server runs
/// dry first and closes a session that kept to its credit. Where commits can be held they
/// also land in bursts. `RefServer` keeps no balance and declines the injects; the only
/// queued Credits there come from the boat reading one message per turn, and the test checks
/// the boat side: the upload completes, and what is stored matches what was recorded, once
/// and in order.
pub fn a_boat_within_its_credit_is_never_closed_while_credit_is_on_the_wire<S: NewServer>() {
    fn wire(m: Envelope) -> Envelope {
        Envelope::decode(m.encode_to_vec().as_slice()).expect("decodes")
    }
    // Room for two small frames and part of a third, each at the least a frame costs.
    let mut gw = S::with_grant(HOSTNAME, [10_000; 3]);
    let mut boat = Boat::new(4, 16 << 20);
    let reg = test_identity::registration(&boat.device_id, boat.public_key(), DeviceState::Active);
    gw.register(boat.device_id, reg);
    let sid = gw.connect(crate::TEST_BINDING);
    let mut out: Vec<Envelope> = boat.connect(crate::TEST_BINDING).into_iter().collect();
    // What the server sent and the boat has not read yet: a socket buffer.
    let mut wire_down: VecDeque<Envelope> = VecDeque::new();
    let mut turn = 0u64;
    loop {
        turn += 1;
        // One that goes on and on is a livelock.
        assert!(turn < 20_000, "the upload never finished");
        // Many small frames: whatever a few seconds gave is sent without waiting for more.
        if turn < 500 {
            boat.run(6);
            boat.send_now();
        } else if turn == 500 {
            boat.flush();
            boat.send_now();
        }
        out.extend(boat.poll());
        for msg in out.drain(..) {
            if matches!(msg.body, Some(Body::Frame(_))) {
                // Commits land in bursts, as from a database under load. Declined (false) by
                // a server that commits at once.
                gw.inject(Fault::CommitDelay { ops: u32::MAX });
            }
            let reply = gw.on_message(sid, wire(msg));
            assert!(
                !reply.close,
                "the server closed a session that kept to its credit"
            );
            wire_down.extend(reply.out);
        }
        if turn.is_multiple_of(256) || wire_down.is_empty() {
            gw.inject(Fault::CommitRelease);
            for d in gw.take_deferred() {
                assert!(!d.close);
                wire_down.extend(d.out);
            }
        }
        match wire_down.pop_front() {
            Some(m) => out.extend(boat.receive(wire(m))),
            None if turn > 500 => break,
            None => {}
        }
    }
    for class in Class::ALL {
        assert_eq!(
            gw.stored_hashes(&boat.device_id, class),
            boat.truth[class.index()],
            "{class:?}"
        );
    }
}
