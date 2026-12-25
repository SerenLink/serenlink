//! Whatever happens to a device, everything it numbered reaches the server or is declared lost to
//! it, and so is every time it was off (spec 4.2). Checked over random runs of sampling, uploads,
//! full stores, failed writes, power cuts and rot.
mod common;

use std::collections::BTreeMap;

use common::rig::*;
use proptest::prelude::*;
use proptest::sample::Index;
use sl_core::framer::{self, Limits, Signing};
use sl_core::gaps::Dated;
use sl_core::log::{DECLARATION_RESERVE, DurableLog};
use sl_core::mem_storage::MemStorage;
use sl_core::record::OVERHEAD;
use sl_core::recorder::{Recorder, RecorderConfig, Restart, Sealed};
use sl_proto::auth::KeySigner;
use sl_proto::compress::Compression;
use sl_proto::frame::{self, block_hash};
use sl_proto::ids::Class;
use sl_proto::record::{Gap, GapReason};
use sl_proto::value::{Value, ValueType};

/// The smallest store that is never stuck: evicting all of it frees room for the largest
/// declaration and leaves the reserve whole.
const SMALLEST: u64 = 2 * DECLARATION_RESERVE;

#[derive(Clone, Copy, Debug)]
enum Op {
    /// Record a blob of so many bytes, then tick.
    Record(Class, usize),
    /// Send what a class holds. The server may not have backed it up yet.
    Upload(Class, bool),
    /// The next writes fail after so many bytes, and the flash then works again.
    FailWrites(u64, Class, usize),
    /// The same, but the device goes down with it.
    PowerCut(u64, Class, usize),
    Restart,
    /// Restart, and lose power again after so many bytes of what the new boot writes first.
    RestartTwice(u64),
    /// Flip one bit of one record of a class. A record is hit once: the log repairs
    /// one bit of the newest record's header, or finds its end by its trailer, not both.
    Rot(Class, Index, Index),
    /// Put bytes that are no block in the place of one, under a checksum and a hash that fit
    /// them: only `seal` can tell.
    Garble(Class, Index),
}

fn class() -> impl Strategy<Value = Class> {
    prop::sample::select(Class::ALL.to_vec())
}

fn op(rot: u32) -> impl Strategy<Value = Op> {
    prop_oneof![
        12 => (class(), 1usize..900).prop_map(|(c, n)| Op::Record(c, n)),
        2 => (class(), any::<bool>()).prop_map(|(c, b)| Op::Upload(c, b)),
        2 => (0u64..2_500, class(), 1usize..900).prop_map(|(b, c, n)| Op::FailWrites(b, c, n)),
        2 => (0u64..2_500, class(), 1usize..900).prop_map(|(b, c, n)| Op::PowerCut(b, c, n)),
        1 => Just(Op::Restart),
        1 => (0u64..1_500).prop_map(Op::RestartTwice),
        rot => (class(), any::<Index>(), any::<Index>()).prop_map(|(c, r, b)| Op::Rot(c, r, b)),
        rot => (class(), any::<Index>()).prop_map(|(c, r)| Op::Garble(c, r)),
    ]
}

/// What the server has: every record by class and first sequence, and every gap.
#[derive(Default)]
struct Server {
    records: [BTreeMap<u64, (u32, [u8; 32])>; 3],
    gaps: Vec<Dated>,
    /// The end of the last frame of each class, which it commits at once.
    committed: [u64; 3],
}

impl Server {
    fn holds(&self, class: Class, seq: u64) -> bool {
        let before = self.records[class.index()].range(..=seq).next_back();
        before.is_some_and(|(first, (count, _))| seq < first + u64::from(*count))
    }

    fn lost(&self, class: Class, seq: u64) -> bool {
        self.gaps.iter().any(|d| {
            let gap = &d.gap;
            gap.lost_class == class as u8
                && (gap.lost_first_seq..gap.lost_first_seq + gap.lost_records).contains(&seq)
        })
    }
}

struct Device {
    log: DurableLog<MemStorage>,
    rec: Recorder,
    boot: u32,
    now: u64,
    server: Server,
    /// The time off before each boot, as the log told it at `start`.
    off: Vec<Dated>,
    sealed: Vec<Sealed>,
    rotted: Vec<(Class, u64)>,
}

impl Device {
    fn new(capacity: u64) -> Self {
        let (log, _) = DurableLog::open(MemStorage::new(capacity)).unwrap();
        Device {
            log,
            rec: eager(1),
            boot: 1,
            now: 0,
            server: Server::default(),
            off: Vec::new(),
            sealed: Vec::new(),
            rotted: Vec::new(),
        }
    }

    fn restart(self) -> Self {
        self.restart_with(None)
    }

    /// The next boot, up to `start`, which must succeed unless the power is cut.
    fn restart_with(self, cut_after: Option<u64>) -> Self {
        let mut storage = self.log.into_storage();
        storage.power_on();
        let (log, recovery) = DurableLog::open(storage).unwrap();
        let boot = self.boot + 1;
        // Clocks start again.
        let now = 7;
        let mut off = self.off;
        // With no boot named, all the time before this one, if a number was ever used.
        let used = Class::ALL.iter().any(|&class| log.next_seq(class) > 0);
        if let Some((from_boot, from_mono_ms)) = log.last_boot().or(used.then_some((0, 0))) {
            off.push(Dated {
                end_boot: boot,
                gap: Gap {
                    reason: GapReason::PowerOff,
                    lost_class: 0,
                    from_boot,
                    // What was still in memory when the newest record was sealed.
                    from_mono_ms: from_mono_ms.saturating_sub(10_000),
                    to_mono_ms: now,
                    lost_first_seq: 0,
                    lost_records: 0,
                },
            });
        }
        let mut next = Device {
            log,
            rec: Recorder::new(
                RecorderConfig {
                    seal_ms: 0,
                    ..RecorderConfig::default()
                },
                boot,
            )
            .unwrap(),
            boot,
            now,
            off,
            ..self
        };
        if let Some(bytes) = cut_after {
            next.log.storage_mut().cut_power_after(bytes);
        }
        let (log, sealed) = (&mut next.log, &mut next.sealed);
        let started = next
            .rec
            .start(&recovery, Restart::PowerCut, now, log, sealed);
        assert!(started.is_ok() || cut_after.is_some());
        // The Welcome of the next session.
        for class in Class::ALL {
            let committed = next.server.committed[class.index()];
            next.log.rewind(class, committed).unwrap();
        }
        next
    }

    fn record(&mut self, class: Class, len: usize) -> Result<(), String> {
        self.now += 10;
        let def = def(class as u32 + 1, ValueType::Blob);
        let value = Value::Blob(vec![self.now as u8; len]);
        self.rec.sample(class, &def, true, self.now, value);
        let done = self.rec.tick(self.now, &mut self.log, &mut self.sealed);
        done.map_err(|e| format!("{e:?}"))
    }

    fn upload(&mut self, class: Class, backed_up: bool) {
        let signing = Signing {
            device_id: [7; 16],
            epoch: [8; 16],
            compression: Compression::None,
            signer: &KeySigner::from_seed([5; 32]),
        };
        let committed = &mut self.server.committed[class.index()];
        while let Some(built) =
            framer::next(&mut self.log, class, &Limits::default(), &signing).unwrap()
        {
            let frame = frame::open(&built.signed, &signing.signer.public_key()).unwrap();
            for sent in frame.blocks {
                let what = (sent.count, block_hash(&sent.encoded));
                let known = self.server.records[class.index()].insert(sent.first_seq, what);
                // A number never means two things.
                assert!(known.is_none_or(|k| k == what));
                if class == Class::P0 {
                    let block = decode(&sent.encoded);
                    let end_boot = block.boot_id;
                    let gaps = block.gaps.into_iter();
                    self.server
                        .gaps
                        .extend(gaps.map(|gap| Dated { end_boot, gap }));
                }
            }
            *committed = built.end_seq;
            self.log.mark_sent(class, built.end_seq).unwrap();
        }
        let mark = if backed_up {
            *committed
        } else {
            self.log.backed_up_next(class)
        };
        self.log.ack(class, *committed, mark).unwrap();
    }

    fn rot(&mut self, class: Class, record: Index, byte: Index) {
        let mut sound = self.log.read_all(class).unwrap();
        sound.retain(|r| !self.rotted.contains(&(class, r.offset)));
        if sound.is_empty() {
            return;
        }
        let record = record.get(&sound);
        let offset = record.offset + byte.index(OVERHEAD + record.block.len()) as u64;
        self.log.storage_mut().corrupt(class, offset);
        self.rotted.push((class, record.offset));
    }

    fn garble(&mut self, class: Class, record: Index) {
        let mut sound = self.log.read_all(class).unwrap();
        sound.retain(|r| !self.rotted.contains(&(class, r.offset)));
        if sound.is_empty() {
            return;
        }
        let record = record.get(&sound);
        self.rotted.push((class, record.offset));
        // No block starts so: its boot id would be a varint without an end.
        let garbage = vec![0xFF; record.block.len()];
        let (offset, header) = (record.offset, record.header);
        let hash = block_hash(&garbage);
        rewrite(&mut self.log, class, offset, &header, &garbage, hash);
    }

    fn run(mut self, op: Op) -> Self {
        match op {
            Op::Record(class, len) => self.record(class, len).unwrap(),
            Op::Upload(class, backed_up) => self.upload(class, backed_up),
            Op::FailWrites(bytes, class, len) => {
                self.log.storage_mut().cut_power_after(bytes);
                let _ = self.record(class, len);
                self.log.storage_mut().power_on();
            }
            Op::PowerCut(bytes, class, len) => {
                self.log.storage_mut().cut_power_after(bytes);
                let _ = self.record(class, len);
                return self.restart();
            }
            Op::Restart => return self.restart(),
            Op::RestartTwice(bytes) => return self.restart_with(Some(bytes)).restart(),
            Op::Rot(class, record, byte) => self.rot(class, record, byte),
            Op::Garble(class, record) => self.garble(class, record),
        }
        self
    }

    /// Restart once more, send everything, and hold the server's account against what was
    /// numbered.
    fn check(self) {
        let mut device = self.restart();
        // A class may wait for a tick at each run of refused records.
        for _ in 0..20 {
            for class in Class::ALL {
                device.upload(class, true);
            }
            device.now += 10;
            let now = device.now;
            device
                .rec
                .flush(now, &mut device.log, &mut device.sealed)
                .unwrap();
        }
        assert!(device.log.undeclared().is_empty());
        let server = &device.server;
        for class in Class::ALL {
            for seq in 0..device.log.next_seq(class) {
                assert!(
                    server.holds(class, seq) || server.lost(class, seq),
                    "{class:?} {seq} is neither held nor declared"
                );
            }
        }
        for off in &device.off {
            assert!(
                server.gaps.iter().any(|gap| gap.covers(off)),
                "the server does not know of {off:?}"
            );
        }
    }
}

fn account(capacity: u64, ops: Vec<Op>) {
    let mut device = Device::new(capacity);
    for op in ops {
        device = device.run(op);
    }
    device.check();
}

proptest! {
    #[test]
    fn everything_numbered_is_delivered_or_declared(
        capacity in SMALLEST..14_000,
        ops in prop::collection::vec(op(0), 1..80),
    ) {
        account(capacity, ops);
    }

    #[test]
    fn rot_does_not_hide_a_loss(
        capacity in SMALLEST..14_000,
        ops in prop::collection::vec(op(2), 1..80),
    ) {
        account(capacity, ops);
    }
}
