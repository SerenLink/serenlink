//! Seeded faults on the whole plugin, judged by the hunt's oracle and by an account of every
//! value it was given: each is on the server, or a gap there says that time is missing.
mod world;

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};

use rand::Rng;
use sl_core::log::DurableLog;
use sl_hunt::device::SealRec;
use sl_hunt::oracle::{self, DeviceView, Event, Missing, Oracle, Snapshot, Span};
use sl_plugin::files::FileStore;
use sl_plugin::identity::Home;
use sl_plugin::settings::Settings;
use sl_plugin::shell::Slot;
use sl_proto::frame;
use sl_proto::ids::Class;
use sl_proto::value::Value;
use sl_server_core::store::FrameStatus;
use sl_server_core::test_identity;
use sl_sim::server::ProtocolServer;
use world::*;

type Held = [Vec<SealRec>; 3];

/// A value the plugin was given, and when.
#[derive(Clone, Copy, Debug)]
struct Given {
    class: Class,
    at: (u32, u64),
    value: f64,
}

struct Hunt {
    world: World,
    slot: Slot,
    home: Home,
    settings: Settings,
    oracle: Oracle,
    ledger: Vec<SealRec>,
    seen: BTreeSet<(usize, u64)>,
    held: Option<Held>,
    boot: u32,
    key: [u8; 32],
    /// The newest durable record: its boot, and when it was sealed.
    newest: Option<(u32, u64)>,
    restarts: Vec<oracle::Restart>,
    given: Vec<Given>,
    /// The class and value given in the call under way, whose boot is known only after it.
    giving: Option<(Class, u64, f64)>,
    trust: Option<sl_proto::trust::TrustStore>,
    phase: sl_core::session::Phase,
    steps: usize,
    panics: u32,
}

impl Hunt {
    fn new(seed: u64, dir: &std::path::Path, log_bytes: u64) -> Self {
        let mut hunt = Self {
            world: World::new(seed),
            slot: Slot::new(),
            home: Home::new(dir),
            settings: Settings {
                server: Some((HOSTNAME.into(), 443)),
                device_id: Some(DEVICE),
                log_bytes,
            },
            oracle: Oracle::new(),
            ledger: Vec::new(),
            seen: BTreeSet::new(),
            held: None,
            boot: 0,
            key: [0; 32],
            newest: None,
            restarts: Vec::new(),
            given: Vec::new(),
            giving: None,
            trust: None,
            phase: sl_core::session::Phase::Disconnected,
            steps: 0,
            panics: 0,
        };
        hunt.oracle.frames_taken = true;
        hunt.start();
        let now = hunt.world.now_ms;
        let key = &mut hunt.key;
        hunt.slot.enter(&mut hunt.world, now, |shell, _| {
            *key = shell.engine().public_key();
        });
        hunt.world.server.register(DEVICE, registration(hunt.key));
        hunt
    }

    fn start(&mut self) {
        let now = self.world.now_ms;
        let (home, settings) = (self.home.clone(), self.settings.clone());
        let started = catch_unwind(AssertUnwindSafe(|| {
            self.slot
                .start(&mut self.world, build(), home, settings, now)
        }));
        match started {
            Ok(result) => result.unwrap(),
            Err(_) => {
                self.panics += 1;
                self.start();
            }
        }
        self.look();
    }

    /// The process is killed: nothing is flushed, and its connections are gone.
    fn kill(&mut self) {
        self.slot = Slot::new();
        self.world.cut();
        self.start();
    }

    /// Learn what is durable. Read from the files, as after a panic there is no engine.
    fn look(&mut self) {
        let store = FileStore::open(&self.home.log(), self.settings.log_bytes).unwrap();
        let (log, _) = DurableLog::open(store).unwrap();
        let mut held = Held::default();
        let before = self.newest;
        let mut started = None;
        let mut first_boot = None;
        for class in Class::ALL {
            for r in log.read_all(class).unwrap() {
                let (h, c) = (r.header, class.index());
                let rec = SealRec {
                    class: c,
                    first_seq: h.first_seq,
                    count: h.count,
                    hash: h.hash,
                };
                if self.seen.insert((c, h.first_seq)) {
                    self.ledger.push(rec);
                }
                held[c].push(rec);
                self.newest = self.newest.max(Some((h.boot_id, h.sealed_at_ms)));
                if h.boot_id > self.boot && started.is_none_or(|(b, _)| h.boot_id < b) {
                    started = Some((h.boot_id, h.sealed_at_ms));
                }
                first_boot = first_boot.max(Some(h.boot_id));
            }
        }
        if let Some((boot, _)) = started {
            // The gap of a start is sealed at the start itself.
            if let Some(from) = before {
                self.restarts.push(oracle::Restart {
                    off: Span {
                        from,
                        to: (boot, self.world.now_ms),
                    },
                    lost: [None; 3],
                });
            }
            self.boot = first_boot.unwrap();
        }
        self.held = Some(held);
    }

    /// One call of the plugin, as SignalK makes it.
    fn call(&mut self, f: impl FnOnce(&mut sl_plugin::shell::Shell, &mut World)) {
        let now = self.world.now_ms;
        let ran = catch_unwind(AssertUnwindSafe(|| {
            self.slot.enter(&mut self.world, now, |shell, world| {
                f(shell, world);
                self.trust = Some(shell.engine().trust().clone());
                self.phase = shell.engine().phase();
            })
        }));
        self.look();
        match ran {
            Ok(true) => {}
            Ok(false) => self.start(),
            Err(_) => {
                self.panics += 1;
                self.phase = sl_core::session::Phase::Disconnected;
            }
        }
        if let Some((class, at, value)) = self.giving.take() {
            // The call may have begun this boot itself, also if it did not come to its end.
            let count = std::fs::read(self.home.log().with_file_name("boot")).unwrap();
            let boot = u32::from_le_bytes(count.try_into().unwrap());
            self.given.push(Given {
                class,
                at: (boot, at),
                value,
            });
        }
    }

    fn step(&mut self, give: bool) {
        self.steps += 1;
        for i in 0..2 {
            self.world.advance(500);
            if !give {
                continue;
            }
            let now = self.world.now_ms;
            let at = (self.steps * 2 + i) % 14;
            let (class, path) = match at {
                0..10 => (Class::P1, format!("environment.inside.z{at}.temperature")),
                _ => (Class::P0, format!("notifications.test.a{at}")),
            };
            let value = (self.steps * 2 + i) as f64 + 0.25;
            self.giving = Some((class, now, value));
            let text = delta("test.1", &path, &value.to_string());
            self.call(|shell, world| shell.delta(world, &text, now, UTC_MS + now));
        }
        let now = self.world.now_ms;
        self.call(|shell, world| shell.poll(world, now));
        self.judge("Poll");
    }

    fn judge(&mut self, kind: &'static str) {
        let snap = self.snapshot();
        let events = std::mem::take(&mut self.world.events);
        let judged = self.oracle.observe(self.steps, kind, &snap, &events);
        judged.unwrap_or_else(|failure| panic!("{failure}"));
    }

    fn backup(&mut self) {
        self.world.backup();
        self.world.events.push(Event::Backup);
        self.judge("Backup");
    }

    fn snapshot(&self) -> Snapshot {
        let server = &self.world.server;
        let key = self.key;
        let mut snap = Snapshot {
            alerts: server.alerts.len(),
            alert_log: server.alerts.clone(),
            ..Snapshot::default()
        };
        snap.devices.push(DeviceView {
            device_id: DEVICE,
            ledger: self.ledger.clone(),
            held: self.held.clone(),
            phase: self.phase,
            impostor: false,
            impostor_anchors: 0,
            applied: Vec::new(),
            installs: Vec::new(),
            trust: self.trust.clone().unwrap_or_else(test_identity::trust),
        });
        snap.restarts.push(self.restarts.clone());
        let mut stored: [Vec<_>; 3] = Default::default();
        let mut frames: [Vec<_>; 3] = Default::default();
        let mut declared: [Vec<_>; 3] = Default::default();
        let mut missing = Vec::new();
        for class in Class::ALL {
            let c = class.index();
            for b in server.stored(&DEVICE, class) {
                stored[c].push((b.first_seq, b.hash));
                for gap in &b.block.gaps {
                    let lost = usize::from(gap.lost_class);
                    if gap.lost_records > 0 {
                        let end = gap.lost_first_seq + gap.lost_records;
                        declared[lost].push((gap.lost_first_seq, end));
                    }
                    if gap.lost_records == 0 || lost == Class::P0.index() {
                        missing.push(Missing {
                            block: (b.first_seq, b.hash),
                            span: Span {
                                from: (gap.from_boot, gap.from_mono_ms),
                                to: (b.block.boot_id, gap.to_mono_ms),
                            },
                        });
                    }
                }
            }
            for row in server.frames(&DEVICE, class) {
                assert_eq!(row.status, FrameStatus::Stored);
                let opened = frame::open(&row.frame, &key).map_err(|e| format!("{e:?}"));
                frames[c].push(opened.map(|o| {
                    let blocks = o.blocks.iter();
                    blocks
                        .map(|b| (b.first_seq, frame::block_hash(&b.encoded)))
                        .collect()
                }));
            }
        }
        let committed = Class::ALL.map(|c| server.committed_next(&DEVICE, c));
        snap.epochs
            .insert(DEVICE, ProtocolServer::epoch(server, &DEVICE));
        snap.stored.insert(DEVICE, stored);
        snap.frames.insert(DEVICE, frames);
        snap.declared.insert(DEVICE, declared);
        snap.missing.insert(DEVICE, missing);
        snap.committed.insert(DEVICE, committed);
        snap.quarantined.insert(DEVICE, Default::default());
        snap.damaged_before.insert(DEVICE, Default::default());
        snap
    }

    /// Every value given is on the server, at its time, or a gap says that time is missing. What a
    /// full log lost is told by number and not by time: there must be as many.
    fn account(&self) -> usize {
        let mut on_server: BTreeMap<u64, (u32, u64)> = BTreeMap::new();
        let mut gaps = Vec::new();
        let mut numbers = [0; 3];
        for class in Class::ALL {
            for b in self.world.server.stored(&DEVICE, class) {
                for column in &b.block.columns {
                    for (at, value) in &column.samples {
                        let Value::F64(v) = value else { continue };
                        // A heartbeat repeats it later.
                        on_server
                            .entry(v.to_bits())
                            .and_modify(|t| *t = (*t).min((b.block.boot_id, *at)))
                            .or_insert((b.block.boot_id, *at));
                    }
                }
                for g in &b.block.gaps {
                    if g.lost_records > 0 {
                        numbers[usize::from(g.lost_class)] += g.lost_records;
                        continue;
                    }
                    let from = (g.from_boot, g.from_mono_ms);
                    gaps.push((from, (b.block.boot_id, g.to_mono_ms)));
                }
            }
        }
        let mut lost = 0;
        for given in &self.given {
            if on_server.get(&given.value.to_bits()) == Some(&given.at) {
                continue;
            }
            lost += 1;
            let told = |(from, to): &((u32, u64), (u32, u64))| *from <= given.at && given.at <= *to;
            if gaps.iter().any(told) {
                continue;
            }
            let left = &mut numbers[given.class.index()];
            assert!(
                *left > 0,
                "{given:?} is not on the server ({:?}), and no gap says so: {gaps:?}",
                on_server.get(&given.value.to_bits())
            );
            *left -= 1;
        }
        lost
    }
}

fn hunt(seed: u64) -> (usize, usize, u32, usize) {
    let dir = tempfile::tempdir().unwrap();
    let small = seed.is_multiple_of(4);
    let mut h = Hunt::new(seed, dir.path(), if small { 24_000 } else { 64 << 20 });
    let steps = 300;
    for _ in 0..steps {
        match h.world.rng.gen_range(0..100) {
            0..4 => h.world.cut(),
            4..6 => h.world.down = !h.world.down,
            6..8 => h.world.silent = !h.world.silent,
            8..11 => h.world.delay_ms = [0, 40, 700, 2_500][h.world.rng.gen_range(0..4)],
            11..14 => h.world.split = [0, 1, 100, 5_000][h.world.rng.gen_range(0..4)],
            14..17 => h.world.panic_in = Some(h.world.rng.gen_range(0..40)),
            17..18 => h.kill(),
            18..19 => {
                let now = h.world.now_ms;
                h.world.panic_in = None;
                h.slot.stop(&mut h.world, now);
                h.look();
                h.start();
            }
            19..25 => h.backup(),
            25..27 => {
                let ms = h.world.rng.gen_range(1_000..400_000);
                h.world.advance(ms);
            }
            27..29 => h.world.ping(),
            _ => {}
        }
        h.step(true);
    }
    (h.world.down, h.world.silent, h.world.split) = (false, false, 0);
    (h.world.panic_in, h.world.delay_ms) = (None, 20);
    for i in 0..900 {
        h.step(false);
        if i % 60 == 59 {
            h.backup();
        }
    }
    let snap = h.snapshot();
    let healed = h.oracle.finish(h.steps, &snap, true);
    healed.unwrap_or_else(|failure| panic!("{failure}"));
    (h.given.len(), h.account(), h.panics, h.restarts.len())
}

#[test]
fn nothing_is_lost_without_a_gap_that_says_so() {
    let seeds = std::env::var("SEEDS").map_or(0..12, |s| {
        let (from, to) = s.split_once("..").unwrap();
        from.parse().unwrap()..to.parse().unwrap()
    });
    // The planted panics would fill the output.
    let trace = std::env::var_os("TRACE").is_some();
    std::panic::set_hook(Box::new(move |info| {
        if trace {
            println!("{info}\n{}", std::backtrace::Backtrace::force_capture());
        }
    }));
    let mut failed = Vec::new();
    for seed in seeds {
        match catch_unwind(|| hunt(seed)) {
            Ok((given, lost, panics, restarts)) => println!(
                "seed {seed}: {given} values, {lost} lost and told, {panics} panics, {restarts} restarts"
            ),
            Err(e) => {
                let text = e.downcast_ref::<String>().cloned();
                let text = text.or_else(|| Some(e.downcast_ref::<&str>()?.to_string()));
                let text = text.unwrap_or_else(|| "a panic without a text".into());
                println!(
                    "seed {seed}: {}",
                    text.chars().take(900).collect::<String>()
                );
                failed.push(seed);
            }
        }
    }
    let _ = std::panic::take_hook();
    assert!(failed.is_empty(), "seeds {failed:?}");
}
