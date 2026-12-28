//! Seeded faults on the whole plugin, judged by the hunt's oracle and by an account of every
//! value it was given: each is on the server, or a gap there says that it is missing.
//! `crates/sl-hunt/HUNTING.md` says how to run it and what to do with a finding.
mod world;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use sl_core::log::DurableLog;
use sl_core::session::Phase;
use sl_hunt::device::SealRec;
use sl_hunt::oracle::{self, DeviceView, Event, Missing, Oracle, Snapshot, Span};
use sl_plugin::files::FileStore;
use sl_plugin::identity::Home;
use sl_plugin::settings::Settings;
use sl_plugin::shell::{Shell, Slot};
use sl_proto::block::Block;
use sl_proto::frame;
use sl_proto::ids::Class;
use sl_proto::trust::TrustStore;
use sl_proto::value::Value;
use sl_server_core::store::FrameStatus;
use sl_server_core::test_identity;
use sl_sim::server::ProtocolServer;
use world::*;

/// Of faults, one a second at most.
const WORN_OUT: &str = "stopped after 10 restarts, restart SignalK";
const STEPS: usize = 500;
/// The longest wait between two attempts to connect is five minutes.
const HEAL_STEPS: usize = 900;
/// The last seconds of the heal bring values again, and then the plugin has time to send them.
const LAST_VALUES: std::ops::Range<usize> = 600..660;
/// Of every fourth seed: full after a minute or two without the server.
const SMALL_LOG: u64 = 8_000;
/// The slot waits this long for the next restart after one that failed.
const RESTART_AGAIN_MS: u64 = 60_000;
/// The server's pings. The plugin leaves a connection that has been silent for 90 s.
const PING_MS: u64 = 30_000;

/// A moment as the plugin knows it: its boot, and the monotonic clock.
type At = (u32, u64);

/// A value the plugin was given, and when.
#[derive(Clone, Debug)]
struct Given {
    class: Class,
    path: String,
    at: At,
    value: f64,
}

/// A block read from the plugin's files.
struct Read {
    end_seq: u64,
    boot: u32,
    /// The first and the last time of its values, if it has any.
    times: Option<(u64, u64)>,
    values: BTreeSet<u64>,
}

/// What the slot does with the next call, as far as SignalK can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Runs,
    /// A call did not end. The next one that comes at this time or later starts the plugin again,
    /// or is told that it has given up.
    Restarts(u64),
    /// Stopped with an error on show. Somebody starts it at this time of the world.
    Stopped(u64),
}

/// What happened in a run, so that a hunt that no longer reaches something is seen.
#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    given: usize,
    /// While the plugin did not run.
    unheard: usize,
    on_server: usize,
    /// Told by a gap of time, by the numbers of a sealed block, and by those of one never sealed.
    in_time: usize,
    in_blocks: usize,
    in_numbers: usize,
    panics: usize,
    /// Restarts that the slot made by itself, calls it refused while it waited for one, and the
    /// times it gave up.
    restarts: usize,
    waits: usize,
    gave_up: usize,
    /// Of these, the times that only a restart of SignalK helped.
    worn_out: usize,
    /// Starts by SignalK or its owner, and those that failed.
    starts: usize,
    refused_starts: usize,
    disk_faults: usize,
    sessions: usize,
}

type Count = fn(&Counts) -> usize;

struct Hunt {
    world: World,
    faults: SmallRng,
    slot: Slot,
    state: State,
    home: Home,
    dir: PathBuf,
    settings: Settings,
    oracle: Oracle,
    /// The world's time when the plugin's monotonic clock was 0.
    booted_ms: u64,
    pinged_ms: u64,
    ledger: Vec<SealRec>,
    read: [BTreeMap<u64, Read>; 3],
    held: [Vec<SealRec>; 3],
    /// What the files were at the last look.
    looked: Vec<(PathBuf, u64, Vec<u8>)>,
    key: [u8; 32],
    /// The newest durable record: its boot, and when it was sealed.
    newest: Option<At>,
    /// When each boot started.
    boots: BTreeMap<u32, u64>,
    restarts: Vec<oracle::Restart>,
    given: Vec<Given>,
    /// How many of them came before the heal's last values.
    given_in_faults: usize,
    trust: TrustStore,
    phase: Phase,
    steps: usize,
    /// The disk refuses writes until this step.
    disk_until: Option<usize>,
    counts: Counts,
}

impl Drop for Hunt {
    /// Or the folder could not be deleted.
    fn drop(&mut self) {
        self.disk_allows();
    }
}

fn trace() -> bool {
    std::env::var_os("TRACE").is_some()
}

fn mode(path: &Path, mode: u32) {
    if path.exists() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).unwrap();
    let mut files: Vec<_> = entries.map(|e| e.unwrap().path()).collect();
    files.sort();
    files
}

impl Hunt {
    fn new(seed: u64, dir: &Path, log_bytes: u64) -> Self {
        let mut hunt = Self {
            world: World::new(seed),
            faults: SmallRng::seed_from_u64(!seed),
            slot: Slot::new(),
            state: State::Stopped(0),
            home: Home::new(dir),
            dir: dir.into(),
            settings: Settings {
                server: Some((HOSTNAME.into(), 443)),
                device_id: Some(DEVICE),
                log_bytes,
            },
            oracle: Oracle::new(),
            booted_ms: 0,
            pinged_ms: 0,
            ledger: Vec::new(),
            read: Default::default(),
            held: Default::default(),
            looked: Vec::new(),
            key: [0; 32],
            newest: None,
            boots: BTreeMap::new(),
            restarts: Vec::new(),
            given: Vec::new(),
            given_in_faults: 0,
            trust: test_identity::trust(),
            phase: Phase::Disconnected,
            steps: 0,
            disk_until: None,
            counts: Counts::default(),
        };
        hunt.oracle.frames_taken = true;
        hunt.start();
        let mut key = [0; 32];
        hunt.call(|shell, _| key = shell.engine().public_key());
        hunt.key = key;
        hunt.world.server.register(DEVICE, registration(key));
        hunt
    }

    /// The plugin's monotonic clock.
    fn now(&self) -> u64 {
        self.world.now_ms - self.booted_ms
    }

    fn say(&self, what: std::fmt::Arguments) {
        if trace() {
            println!("step {} at {} ms: {what}", self.steps, self.world.now_ms);
        }
    }

    /// The id of the newest boot.
    fn boot(&self) -> u32 {
        let count = std::fs::read(self.dir.join("boot")).unwrap_or_default();
        count.try_into().map_or(0, u32::from_le_bytes)
    }

    /// SignalK starts the plugin, or its owner does.
    fn start(&mut self) {
        let now = self.now();
        let (home, settings) = (self.home.clone(), self.settings.clone());
        let started = catch_unwind(AssertUnwindSafe(|| {
            self.slot
                .start(&mut self.world, build(), home, settings, now)
        }));
        self.counts.starts += 1;
        self.say(format_args!("started: {started:?}"));
        self.state = match started {
            Ok(Ok(())) => State::Runs,
            failed => {
                self.counts.panics += usize::from(failed.is_err());
                self.counts.refused_starts += usize::from(failed.is_ok());
                self.stopped()
            }
        };
        self.look();
    }

    /// The owner sees the error, some time later.
    fn stopped(&mut self) -> State {
        State::Stopped(self.world.now_ms + self.faults.gen_range(0..60_000))
    }

    /// The process is killed: nothing is flushed, and its connections are gone. If the computer
    /// goes with it, its monotonic clock starts at 0 again.
    fn kill(&mut self) {
        self.slot = Slot::new();
        self.world.cut();
        self.phase = Phase::Disconnected;
        let off_ms = [0, 5_000, 200_000][self.faults.gen_range(0..3)];
        self.world.advance(off_ms);
        let computer = self.faults.gen_bool(0.5);
        self.say(format_args!("killed for {off_ms} ms, computer: {computer}"));
        if computer {
            self.booted_ms = self.world.now_ms;
        }
        self.start();
    }

    /// A clean stop, and a start.
    fn stop(&mut self) {
        let now = self.now();
        self.world.panic_in = None;
        self.slot.stop(&mut self.world, now);
        self.phase = Phase::Disconnected;
        self.look();
        let off_ms = [0, 100_000][self.faults.gen_range(0..2)];
        self.world.advance(off_ms);
        self.start();
    }

    /// Some of the files can be read and not written. One that the plugin has open for writing
    /// stays so, and thus a call that does not end goes with it.
    fn disk_refuses(&mut self) {
        let which = self.faults.gen_range(1..16);
        let steps = self.faults.gen_range(1..70);
        self.say(format_args!("disk refuses {which:04b} for {steps} steps"));
        for (bit, name) in ["", "log/meta", "log/p0", "log/p1"].into_iter().enumerate() {
            let dir = self.dir.join(name);
            if which & 1 << bit == 0 || !dir.exists() {
                continue;
            }
            if bit > 0 {
                files(&dir).iter().for_each(|file| mode(file, 0o444));
            }
            mode(&dir, 0o555);
        }
        self.world.panic_in = Some(self.faults.gen_range(0..5));
        self.disk_until = Some(self.steps + steps);
        self.counts.disk_faults += 1;
    }

    fn disk_allows(&mut self) {
        self.disk_until = None;
        mode(&self.dir, 0o755);
        for name in ["log/meta", "log/p0", "log/p1"] {
            let dir = self.dir.join(name);
            mode(&dir, 0o755);
            if dir.exists() {
                files(&dir).iter().for_each(|file| mode(file, 0o644));
            }
        }
    }

    /// Learn what is durable. Read from the files, as after a panic there is no engine.
    fn look(&mut self) {
        let boot = self.boot();
        let now = self.now();
        self.boots.entry(boot).or_insert(now);
        if !self.home.log().join("p0").exists() {
            return;
        }
        let mut now = Vec::new();
        for lane in ["p0", "p1", "p2"] {
            for path in files(&self.home.log().join(lane)) {
                let len = std::fs::metadata(&path).unwrap().len();
                let start = path
                    .ends_with("start")
                    .then(|| std::fs::read(&path).unwrap());
                now.push((path, len, start.unwrap_or_default()));
            }
        }
        if now == self.looked {
            return;
        }
        self.looked = now;
        let store = FileStore::open(&self.home.log(), self.settings.log_bytes).unwrap();
        let (log, _) = DurableLog::open(store).unwrap();
        let before = self.newest;
        let mut held = <[Vec<SealRec>; 3]>::default();
        for class in Class::ALL {
            for r in log.read_all(class).unwrap() {
                let (h, c) = (r.header, class.index());
                let rec = SealRec {
                    class: c,
                    first_seq: h.first_seq,
                    count: h.count,
                    hash: h.hash,
                };
                held[c].push(rec);
                if self.read[c].contains_key(&h.first_seq) {
                    continue;
                }
                self.ledger.push(rec);
                self.newest = self.newest.max(Some((h.boot_id, h.sealed_at_ms)));
                let block = Block::decode_bounded(&r.block, h.count).unwrap();
                let samples = || block.columns.iter().flat_map(|column| &column.samples);
                let times = samples().map(|(at, _)| *at);
                let read = Read {
                    end_seq: h.end_seq(),
                    boot: h.boot_id,
                    times: times.clone().min().zip(times.max()),
                    values: samples().filter_map(|(_, value)| number(value)).collect(),
                };
                self.read[c].insert(h.first_seq, read);
            }
        }
        self.held = held;
        if let (Some(from), Some((boot, _))) = (before, self.newest)
            && boot > from.0
        {
            self.restarts.push(oracle::Restart {
                off: Span {
                    from,
                    to: (boot, self.boots[&boot]),
                },
                // `account` knows each value.
                lost: [None; 3],
            });
        }
    }

    /// One call of the plugin, as SignalK makes it. False: the plugin did not run.
    fn call(&mut self, f: impl FnOnce(&mut Shell, &mut World)) -> bool {
        let now = self.now();
        let (errors, debugs) = (self.world.errors.len(), self.world.debugs.len());
        let mut made = false;
        let ran = catch_unwind(AssertUnwindSafe(|| {
            self.slot.enter(&mut self.world, now, |shell, world| {
                made = true;
                f(shell, world);
                self.trust = shell.engine().trust().clone();
                self.phase = shell.engine().phase();
            })
        }));
        assert!(
            !made || !matches!(self.state, State::Stopped(_)),
            "it runs, and nobody started it"
        );
        if !matches!(ran, Ok(true)) {
            self.phase = Phase::Disconnected;
        }
        let gave_up = self.world.errors[errors..].iter().any(|text| {
            text.starts_with("stopped after 3 restarts within an hour") || text == WORN_OUT
        });
        let tried = self.world.debugs[debugs..]
            .iter()
            .any(|text| text.contains("starting again from disk"));
        self.counts.panics += usize::from(ran.is_err());
        self.counts.restarts += usize::from(made && self.state != State::Runs);
        let before = self.state;
        self.state = match (ran, before) {
            (_, State::Stopped(at)) => State::Stopped(at),
            (Ok(true), _) => State::Runs,
            _ if gave_up => {
                self.counts.gave_up += 1;
                self.stopped()
            }
            (Err(_), _) if made => State::Restarts(now),
            (Err(_), _) => State::Restarts(now + RESTART_AGAIN_MS),
            (Ok(false), _) if tried => State::Restarts(now + RESTART_AGAIN_MS),
            (Ok(false), State::Restarts(at)) => {
                assert!(now < at, "it neither runs nor says that it has stopped");
                self.counts.waits += 1;
                State::Restarts(at)
            }
            (Ok(false), State::Runs) => panic!("a call was not made, and none before it failed"),
        };
        if self.state != before {
            self.say(format_args!("{:?}", self.state));
        }
        self.look();
        made
    }

    /// A delta with one value, that no other delta has.
    fn give(&mut self, class: Class, path: String, value: f64) {
        let (now, utc_ms) = (self.now(), UTC_MS + self.world.now_ms);
        let text = delta("test.1", &path, &value.to_string());
        let made = self.call(|shell, world| shell.delta(world, &text, now, utc_ms));
        self.counts.unheard += usize::from(!made);
        // If nothing ran, it came after all of the last boot. The clock may have begun again
        // since, and then its time says nothing.
        let at_ms = if made { now } else { u64::MAX };
        self.given.push(Given {
            class,
            path,
            // The call may have begun this boot itself, also if it did not come to its end.
            at: (self.boot(), at_ms),
            value,
        });
    }

    /// A second: two deltas, and a poll.
    fn step(&mut self, give: bool) {
        self.steps += 1;
        if self.disk_until.is_some_and(|until| self.steps >= until) {
            self.disk_allows();
        }
        if let State::Stopped(at) = self.state
            && self.world.now_ms >= at
        {
            // What the error tells the owner to do.
            if self.world.errors.last().is_some_and(|e| e == WORN_OUT) {
                self.counts.worn_out += 1;
                self.kill();
            } else {
                self.start();
            }
        }
        if self.world.now_ms - self.pinged_ms >= PING_MS && !self.world.silent {
            self.pinged_ms = self.world.now_ms;
            self.world.ping();
        }
        for i in 0..2 {
            self.world.advance(500);
            if !give {
                continue;
            }
            let n = self.steps * 2 + i;
            // Each path every 7 s, so that no limit on the rate holds a value back.
            let (class, path) = match n % 14 {
                z @ 0..10 => (Class::P1, format!("environment.inside.z{z}.temperature")),
                a => (Class::P0, format!("notifications.test.a{a}")),
            };
            self.give(class, path, n as f64 + 0.25);
        }
        let now = self.now();
        self.call(|shell, world| shell.poll(world, now));
    }

    fn judge(&mut self, kind: &'static str) {
        let snap = self.snapshot();
        let events = std::mem::take(&mut self.world.events);
        let welcomes = events.iter().filter(|e| matches!(e, Event::Welcome { .. }));
        self.counts.sessions += welcomes.count();
        let judged = self.oracle.observe(self.steps, kind, &snap, &events);
        judged.unwrap_or_else(|failure| panic!("{failure}"));
    }

    fn backup(&mut self) {
        self.world.backup();
        self.world.events.push(Event::Backup);
        self.judge("Backup");
    }

    fn fault(&mut self) {
        let small = self.settings.log_bytes == SMALL_LOG;
        let world = &mut self.world;
        let rng = &mut self.faults;
        // For so long on average, so that the small log fills up.
        let seconds = if small { 80 } else { 12 };
        if (world.down || world.silent || world.mute) && rng.gen_ratio(1, seconds) {
            // Messages to a mute one were lost, which no open connection allows.
            if world.mute {
                world.cut();
            }
            (world.down, world.silent, world.mute) = (false, false, false);
        }
        match rng.gen_range(0..200) {
            0..3 => world.cut(),
            3..5 => {
                world.down = true;
                world.cut();
            }
            5..7 => world.silent = true,
            7..9 => world.mute = true,
            9..12 => world.delay_ms = [0, 40, 700, 2_500][rng.gen_range(0..4)],
            12..16 => world.split = [0, 1, 100, 5_000][rng.gen_range(0..4)],
            16..20 => world.panic_in = Some(rng.gen_range(0..40)),
            20..21 => self.kill(),
            21..22 => self.stop(),
            22..23 if self.disk_until.is_none() => self.disk_refuses(),
            23..32 => self.backup(),
            32..34 => {
                let ms = rng.gen_range(1_000..400_000);
                world.advance(ms);
            }
            _ => return,
        }
        let w = &self.world;
        self.say(format_args!(
            "down {}, silent {}, mute {}, delay {}, split {}, panic {:?}",
            w.down, w.silent, w.mute, w.delay_ms, w.split, w.panic_in
        ));
    }

    /// All faults end, and the plugin gets the time to send what it has.
    fn heal(&mut self) {
        self.disk_allows();
        let world = &mut self.world;
        if std::mem::take(&mut world.mute) {
            world.cut();
        }
        (world.down, world.silent, world.split) = (false, false, 0);
        (world.panic_in, world.delay_ms) = (None, 20);
        self.given_in_faults = self.given.len();
        for i in 0..HEAL_STEPS {
            self.step(LAST_VALUES.contains(&i));
            if i % 10 == 9 {
                self.judge("Poll");
            }
            if i % 60 == 59 {
                self.backup();
            }
        }
    }

    fn snapshot(&self) -> Snapshot {
        let server = &self.world.server;
        let mut snap = Snapshot {
            alerts: server.alerts.len(),
            alert_log: server.alerts.clone(),
            ..Snapshot::default()
        };
        snap.devices.push(DeviceView {
            device_id: DEVICE,
            ledger: self.ledger.clone(),
            held: Some(self.held.clone()),
            phase: self.phase,
            impostor: false,
            impostor_anchors: 0,
            applied: Vec::new(),
            installs: Vec::new(),
            trust: self.trust.clone(),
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
                let opened = frame::open(&row.frame, &self.key).map_err(|e| format!("{e:?}"));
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

    /// Every value given is on the server, at its time and under its path. If it is not, the gaps
    /// there say so: one of time spans it, or its block's numbers are declared lost, or numbers
    /// are that no block has, from where its block would have been, one for each such value.
    fn account(&mut self) -> Result<(), String> {
        let mut on_server: BTreeMap<u64, (At, Option<&str>)> = BTreeMap::new();
        let mut paths = BTreeMap::new();
        let mut times: Vec<(At, At)> = Vec::new();
        let mut numbers: [BTreeSet<u64>; 3] = Default::default();
        let stored = Class::ALL.map(|class| self.world.server.stored(&DEVICE, class));
        let blocks = || stored.iter().flat_map(|blocks| blocks.iter());
        for b in blocks() {
            for define in &b.block.defines {
                paths.insert((b.block.boot_id, define.local_id), define.path.as_str());
            }
            for g in &b.block.gaps {
                if g.lost_records > 0 {
                    let lost = g.lost_first_seq..g.lost_first_seq + g.lost_records;
                    numbers[usize::from(g.lost_class)].extend(lost);
                } else {
                    let from = (g.from_boot, g.from_mono_ms);
                    times.push((from, (b.block.boot_id, g.to_mono_ms)));
                }
            }
        }
        for b in blocks() {
            for column in &b.block.columns {
                let path = paths.get(&(b.block.boot_id, column.local_id)).copied();
                for (at, value) in &column.samples {
                    let Some(bits) = number(value) else { continue };
                    let here = ((b.block.boot_id, *at), path);
                    // A heartbeat repeats it later.
                    let first = on_server.entry(bits).or_insert(here);
                    *first = (*first).min(here);
                }
            }
        }
        // Those that no block read from the files has.
        let mut unread = numbers.clone();
        for (unread, read) in unread.iter_mut().zip(&self.read) {
            for (first, block) in read {
                (*first..block.end_seq).for_each(|seq| {
                    unread.remove(&seq);
                });
            }
        }
        let counts = &mut self.counts;
        for (i, given) in self.given.iter().enumerate() {
            counts.given += 1;
            let found = on_server.get(&given.value.to_bits());
            // A path is not known if the block that defines it was lost with the log.
            if let Some((at, path)) = found
                && *at == given.at
                && path.is_none_or(|path| path == given.path)
            {
                counts.on_server += 1;
                continue;
            }
            if found.is_some() {
                return Err(format!("{given:?} is on the server as {found:?}"));
            }
            if i >= self.given_in_faults {
                return Err(format!("{given:?} came when all was well, and is lost"));
            }
            if times.iter().any(|(a, b)| (*a..=*b).contains(&given.at)) {
                counts.in_time += 1;
                continue;
            }
            let c = given.class.index();
            let read = &self.read[c];
            let bits = given.value.to_bits();
            if let Some((first, _)) = read.iter().find(|(_, b)| b.values.contains(&bits)) {
                // The oracle has judged that a block is declared lost as a whole.
                if !numbers[c].contains(first) {
                    return Err(format!("{given:?} is in block {first}, and that nowhere"));
                }
                counts.in_blocks += 1;
                continue;
            }
            // Blocks are sealed in the order they were filled. One without values may be a
            // declaration in the name of an earlier boot, written much later.
            let span = |b: &Read| b.times.map(|(from, to)| ((b.boot, from), (b.boot, to)));
            let before = read
                .values()
                .filter(|b| span(b).is_some_and(|(_, to)| to < given.at));
            let after = read.iter().find(|(_, b)| match span(b) {
                Some((from, _)) => from > given.at,
                None => b.boot > given.at.0,
            });
            let from = before.map(|b| b.end_seq).max().unwrap_or(0);
            let to = after.map_or(u64::MAX, |(first, _)| *first);
            let lost = (from < to).then(|| unread[c].range(from..to).next().copied());
            let Some(seq) = lost.flatten() else {
                return Err(format!(
                    "{given:?} is not on the server, and no gap says so: times {times:?}, numbers \
                     of no block {:?}, looked for in {from}..{to}",
                    unread[c]
                ));
            };
            unread[c].remove(&seq);
            counts.in_numbers += 1;
        }
        Ok(())
    }
}

fn number(value: &Value) -> Option<u64> {
    match value {
        Value::F64(v) => Some(v.to_bits()),
        _ => None,
    }
}

fn hunt(seed: u64) -> Counts {
    let dir = tempfile::tempdir().unwrap();
    let small = seed.is_multiple_of(4);
    let mut h = Hunt::new(seed, dir.path(), if small { SMALL_LOG } else { 64 << 20 });
    for _ in 0..STEPS {
        h.fault();
        h.step(true);
        h.judge("Poll");
    }
    h.heal();
    let snap = h.snapshot();
    let healed = h.oracle.finish(h.steps, &snap, true);
    healed.unwrap_or_else(|failure| panic!("{failure}"));
    h.account().unwrap_or_else(|failure| panic!("{failure}"));
    // All is well again: it says so, and it has one connection.
    assert_eq!(h.state, State::Runs);
    assert_eq!(h.world.status(), "Up to date · development build");
    assert_eq!(h.world.open_connections(), 1);
    std::mem::take(&mut h.counts)
}

/// The text of a panic.
fn text(e: &(dyn std::any::Any + Send)) -> String {
    let text = e.downcast_ref::<String>().cloned();
    let text = text.or_else(|| Some(e.downcast_ref::<&str>()?.to_string()));
    text.unwrap_or_else(|| "a panic without a text".into())
}

/// The planted panics would fill the output.
fn quiet() {
    let trace = trace();
    std::panic::set_hook(Box::new(move |info| {
        if trace {
            println!("{info}\n{}", std::backtrace::Backtrace::force_capture());
        }
    }));
}

#[test]
fn nothing_is_lost_without_a_gap_that_says_so() {
    let seeds = std::env::var("SEEDS").map_or(0..12, |s| {
        let (from, to) = s.split_once("..").unwrap();
        from.parse().unwrap()..to.parse().unwrap()
    });
    quiet();
    let mut failed = Vec::new();
    let mut all = Vec::new();
    for seed in seeds {
        match catch_unwind(|| hunt(seed)) {
            Ok(counts) => {
                println!("seed {seed}: {counts:?}");
                all.push(counts);
            }
            Err(e) => {
                let text: String = text(&*e).chars().take(900).collect();
                println!("seed {seed}: {text}");
                failed.push(seed);
            }
        }
    }
    let _ = std::panic::take_hook();
    assert!(failed.is_empty(), "seeds {failed:?}");
    if std::env::var_os("SEEDS").is_some() {
        return;
    }
    // A hunt that no longer reaches a fault finds nothing there.
    let floors: [(&str, Count, usize); 11] = [
        ("on the server", |c| c.on_server, 5_000),
        ("lost in a gap of time", |c| c.in_time, 500),
        ("lost with a block", |c| c.in_blocks, 100),
        ("lost by numbers", |c| c.in_numbers, 50),
        ("panics", |c| c.panics, 40),
        ("restarts", |c| c.restarts, 30),
        ("waits for a restart", |c| c.waits, 100),
        ("gave up", |c| c.gave_up, 3),
        ("starts refused", |c| c.refused_starts, 1),
        ("disk faults", |c| c.disk_faults, 8),
        ("sessions", |c| c.sessions, 60),
    ];
    for (what, count, floor) in floors {
        let sum: usize = all.iter().map(count).sum();
        println!("{what}: {sum}, at least {floor}");
        assert!(sum >= floor, "{what}: {sum}, fewer than {floor}");
    }
}
