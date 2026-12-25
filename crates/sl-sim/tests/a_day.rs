//! What slice A promises (spec 8): a boat's day, with outages, power cuts and a week's backlog,
//! is stored whole on both servers, and they send the same bytes.
use std::collections::{HashMap, HashSet};

use sl_proto::frame;
use sl_proto::ids::Class;
use sl_proto::record::GapReason;
use sl_server_core::store::FrameStatus;
use sl_sim::gateway::SimGateway;
use sl_sim::refserver::RefServer;
use sl_sim::server::{NewServer, ProtocolServer};
use sl_sim::world::World;

fn day<S: NewServer>() -> World<S> {
    let mut w = World::<S>::new(1, 256 << 20);
    w.record_sent();
    w.boats[0].run(7 * 86_400); // a week without a link
    w.boats[0].reboot();
    w.connect(0);
    w.settle();
    for hour in 0..24u64 {
        w.boats[0].run(3_000);
        match hour % 6 {
            1 => w.disconnect(0),
            2 => w.connect(0),
            3 => {
                w.boats[0].cut_power_after(37 * hour);
                w.boats[0].run(60);
                w.boats[0].reboot();
                w.connect(0);
            }
            4 => w.backup(),
            _ => {}
        }
        w.pump_all();
    }
    w.boats[0].flush();
    w.settle();
    w.backup();
    w
}

/// What must hold of a day, whichever server it ran on.
trait Checked {
    fn assert_every_sealed_block_is_stored_or_declared(&self);
    fn assert_nothing_was_lost(&self);
    fn assert_every_stored_frame_opens(&self);
    fn assert_outages(&self, expected: usize);
    fn assert_no_class_has_an_undeclared_hole(&self);
    fn assert_nothing_left_on_the_boat(&self);
}

impl<S: ProtocolServer> Checked for World<S> {
    /// The server's blocks are the boat's, each once and in order, and with the losses the boat
    /// declared they account for every sequence number it used. A loss may be declared twice: the
    /// first eviction after a restart names the class's whole missing front.
    fn assert_every_sealed_block_is_stored_or_declared(&self) {
        let boat = &self.boats[0];
        for class in Class::ALL {
            let stored = self.server.stored(&boat.device_id, class);
            let mut truth = boat.truth[class.index()].iter();
            for block in stored.iter() {
                assert!(
                    truth.any(|hash| *hash == block.hash),
                    "{class:?}: the block at {} is not one the boat sealed next",
                    block.first_seq
                );
            }
            let mut ranges: Vec<(u64, u64)> = stored
                .iter()
                .map(|b| (b.first_seq, u64::from(b.block.record_count())))
                .collect();
            let p0 = self.server.stored(&boat.device_id, Class::P0);
            ranges.extend(
                p0.iter()
                    .flat_map(|b| &b.block.gaps)
                    .filter(|g| g.lost_records > 0 && g.lost_class == class as u8)
                    .map(|g| (g.lost_first_seq, g.lost_records)),
            );
            ranges.sort_unstable();
            let mut next = 0;
            for (first, count) in ranges {
                assert!(
                    first <= next,
                    "{class:?}: {next}..{first} is neither stored nor declared"
                );
                next = next.max(first + count);
            }
            assert_eq!(
                next,
                boat.log().next_seq(class),
                "{class:?}: the end is missing"
            );
        }
    }

    /// The log has room for the whole week, so there is no loss to declare, and every block the
    /// boat sealed is stored. Samples lost before they were sealed do not show here, but in
    /// `assert_no_class_has_an_undeclared_hole`.
    fn assert_nothing_was_lost(&self) {
        let boat = &self.boats[0];
        for class in Class::ALL {
            let sealed = &boat.truth[class.index()];
            let stored = self.server.stored_hashes(&boat.device_id, class);
            assert!(
                stored == *sealed,
                "{class:?}: {} blocks sealed, {} stored, first difference at {:?}",
                sealed.len(),
                stored.len(),
                sealed.iter().zip(&stored).position(|(x, y)| x != y)
            );
        }
        for block in self.server.stored(&boat.device_id, Class::P0).iter() {
            let lost = block.block.gaps.iter().find(|g| g.lost_records > 0);
            assert_eq!(lost, None, "declared in the block at {}", block.first_seq);
        }
    }

    fn assert_every_stored_frame_opens(&self) {
        let boat = &self.boats[0];
        for class in Class::ALL {
            let mut opened = Vec::new();
            for row in self.server.frames(&boat.device_id, class) {
                assert_eq!(
                    row.status,
                    FrameStatus::Stored,
                    "{class:?} at {}",
                    row.first_seq
                );
                let f = frame::open(&row.frame, &boat.public_key())
                    .unwrap_or_else(|e| panic!("{class:?} at {}: {e:?}", row.first_seq));
                assert_eq!(
                    (
                        f.header.device_id,
                        f.header.class,
                        f.header.first_seq,
                        f.header.end_seq
                    ),
                    (boat.device_id, class, row.first_seq, row.end_seq)
                );
                opened.extend(f.blocks.iter().map(|b| frame::block_hash(&b.encoded)));
            }
            // They hold what the server says it stored, and no more.
            assert!(
                opened == self.server.stored_hashes(&boat.device_id, class),
                "{class:?}"
            );
        }
    }

    /// Every restart of the boat, and nothing else, is one gap without lost records, declared in
    /// the boot it began. It starts 10 s before the newest block of the boot before (spec 4.2),
    /// and ends when the new boot starts.
    fn assert_outages(&self, expected: usize) {
        let boat = &self.boats[0];
        // Time of the first and last sample of each boot, over the classes.
        let mut recorded: HashMap<u32, (u64, u64)> = HashMap::new();
        let mut outages = Vec::new();
        for class in Class::ALL {
            for b in self.server.stored(&boat.device_id, class).iter() {
                let boot = b.block.boot_id;
                for (at, _) in b.block.columns.iter().flat_map(|c| &c.samples) {
                    let (first, last) = recorded.entry(boot).or_insert((*at, *at));
                    (*first, *last) = ((*first).min(*at), (*last).max(*at));
                }
                let gaps = b.block.gaps.iter().filter(|g| g.lost_records == 0);
                outages.extend(gaps.map(|g| (boot, *g)));
            }
        }
        let boots: Vec<u32> = outages.iter().map(|(boot, _)| *boot).collect();
        assert_eq!(
            boots,
            (2..=boat.boot_id).collect::<Vec<_>>(),
            "one outage a restart"
        );
        for (boot, gap) in &outages {
            assert_eq!((gap.reason, gap.from_boot), (GapReason::PowerOff, boot - 1));
            let (last, first) = (recorded[&(boot - 1)].1, recorded[boot].0);
            // The simulated clock runs on through a restart, so the two boots' times compare. The
            // boat samples every second: any more than that has to be in the gap.
            assert!(
                (last..=last + 1_000).contains(&(gap.from_mono_ms + 10_000))
                    && (gap.to_mono_ms..=gap.to_mono_ms + 1_000).contains(&first),
                "boot {boot}: nothing recorded from {last} to {first}, declared {gap:?}"
            );
        }
        assert_eq!(outages.len(), expected);
    }

    /// Every sample the boat took is stored, or was taken in the time of a declared outage. The
    /// boat samples P0 and P1 every second and P2 every ten.
    fn assert_no_class_has_an_undeclared_hole(&self) {
        let boat = &self.boats[0];
        let blocks = Class::ALL.map(|class| self.server.stored(&boat.device_id, class));
        // The simulated clock runs on through a restart, so one time says when, in any boot.
        let outages: Vec<(u64, u64)> = blocks[Class::P0.index()]
            .iter()
            .flat_map(|b| &b.block.gaps)
            .filter(|g| g.lost_records == 0)
            .map(|g| (g.from_mono_ms, g.to_mono_ms))
            .collect();
        for (class, every_ms) in Class::ALL.into_iter().zip([1_000, 1_000, 10_000]) {
            let columns = blocks[class.index()].iter().flat_map(|b| &b.block.columns);
            let stored: HashSet<u64> = columns
                .flat_map(|c| c.samples.iter().map(|(at, _)| *at))
                .collect();
            let holes: Vec<u64> = (every_ms..=boat.mono_ms)
                .step_by(every_ms as usize)
                .filter(|at| !stored.contains(at))
                .filter(|at| !outages.iter().any(|(from, to)| from <= at && at <= to))
                .collect();
            assert!(
                holes.is_empty(),
                "{class:?}: neither stored nor declared: {holes:?}"
            );
        }
    }

    fn assert_nothing_left_on_the_boat(&self) {
        let boat = &self.boats[0];
        for class in Class::ALL {
            let next = boat.log().next_seq(class);
            assert_eq!(
                boat.log().first_retained_seq(class).unwrap(),
                next,
                "{class:?}"
            );
            assert_eq!(self.server.committed_next(&boat.device_id, class), next);
        }
        assert_eq!(boat.log().storage().used(), 0);
    }
}

#[test]
fn a_day_is_stored_whole_and_both_servers_say_the_same() {
    let (a, b) = std::thread::scope(|s| {
        let core = s.spawn(day::<SimGateway>);
        (day::<RefServer>(), core.join().expect("the gateway's day"))
    });
    let (from_ref, from_core) = (a.sent(), b.sent());
    // An Ack for each frame, most of them full: the week alone is over 200.
    assert!(from_ref.len() > 200, "only {} messages", from_ref.len());
    assert!(
        from_ref == from_core,
        "first difference at message {:?} of {} and {}",
        from_ref.iter().zip(from_core).position(|(x, y)| x != y),
        from_ref.len(),
        from_core.len()
    );
    for w in [&a as &dyn Checked, &b] {
        w.assert_every_sealed_block_is_stored_or_declared();
        w.assert_every_stored_frame_opens();
        w.assert_nothing_was_lost();
        w.assert_no_class_has_an_undeclared_hole();
        // The week's reboot, and two in each of hours 3, 9, 15 and 21: the power cut's, and the
        // one a minute later.
        w.assert_outages(9);
        w.assert_nothing_left_on_the_boat();
    }
}
