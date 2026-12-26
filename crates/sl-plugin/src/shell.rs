//! The engine inside SignalK: opens it on the plugin's files, feeds it deltas, and once a second
//! gives it its time and its connection.
use std::collections::VecDeque;

use prost::Message;
use sl_core::device::{Device, DeviceConfig, OpenDeviceError};
use sl_core::framer::Limits;
use sl_core::recorder::{RecorderConfig, Restart, Sealed};
use sl_core::session::Phase;
use sl_core::storage::StorageError;
use sl_proto::block::{Define, TimeAnchor};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::record::Kind;
use sl_proto::value::{Value, ValueType};
use sl_proto::wire::{DeviceState, Envelope};

use crate::files::FileStore;
use crate::host::Host;
use crate::identity::{Home, hex};
use crate::intake::{Intake, Out};
use crate::net::{self, Event, Net};
use crate::settings::Settings;
use crate::signals::MAX_SIGNALS;
use crate::sink::TrustSink;

pub const HARDWARE_ID: &str = "signalk-wasm";
/// Of the plugin, as the server sees it.
const FIRMWARE_VERSION: u32 = 1;
/// The recording policy's rules (`policy`), which take the place of tables here.
const TABLE_VERSION: u32 = 1;
/// Each is up to 256 KiB to read, compress, sign and encrypt while SignalK waits.
const FRAMES_PER_POLL: usize = 4;
/// Between two looks at a connection that is being opened, when deltas come.
const PUMP_MS: u64 = 50;
/// How long a storage fault stays in the status.
const FAULT_SHOWN_MS: u64 = 60_000;

/// What is compiled in.
#[derive(Clone, Copy, Debug)]
pub struct Build {
    /// The signed trust store that a new device starts from.
    pub trust_store: &'static [u8],
    /// A development build's own root certificate, in DER. Empty in a production build.
    pub dev_root: &'static [u8],
}

type Engine = Device<FileStore, TrustSink>;

struct Record<'a>(&'a mut Engine);

impl Out for Record<'_> {
    fn sample(&mut self, class: Class, define: &Define, force: bool, now_ms: u64, value: Value) {
        self.0.sample(class, define, force, now_ms, value);
    }
    fn anchor(&mut self, anchor: TimeAnchor) {
        self.0.anchor(anchor);
    }
}

/// When what is not uploaded was sealed: one entry a minute is enough for an age.
#[derive(Debug, Default)]
struct Backlog([VecDeque<(u64, Option<u64>)>; 3]);

impl Backlog {
    const MAX: usize = 10_000;

    /// `at_ms`: `None` for data of an earlier boot.
    fn add(&mut self, class: Class, end_seq: u64, at_ms: Option<u64>) {
        let entries = &mut self.0[class.index()];
        let near = |a: &Option<u64>, b: u64| a.is_some_and(|a| b.saturating_sub(a) < 60_000);
        match (entries.back_mut(), at_ms) {
            // The older time stays: the age is that of the oldest record.
            (Some((end, at)), Some(now)) if near(at, now) => *end = end_seq,
            _ => entries.push_back((end_seq, at_ms)),
        }
        if entries.len() > Self::MAX {
            let mut n = 0;
            entries.retain(|_| {
                n += 1;
                n % 2 == 1
            });
        }
    }

    /// The oldest entry with something at or above its class's mark.
    fn oldest(&mut self, committed: [u64; 3]) -> Option<Option<u64>> {
        for (entries, mark) in self.0.iter_mut().zip(committed) {
            while entries.front().is_some_and(|(end, _)| *end <= mark) {
                entries.pop_front();
            }
        }
        // `None`, an earlier boot, sorts first.
        let fronts = self.0.iter().filter_map(|e| e.front());
        fronts.map(|(_, at)| *at).min()
    }
}

pub struct Shell {
    home: Home,
    device_id: Option<[u8; 16]>,
    /// The device id is on disk beside the log.
    device_id_kept: bool,
    dev_build: bool,
    engine: Engine,
    intake: Intake,
    net: Option<Net>,
    backlog: Backlog,
    pumped_ms: u64,
    fault: Option<(StorageError, u64)>,
    last_closed: Option<String>,
    status: String,
}

impl Shell {
    /// Open the engine as a new boot on what `home` holds.
    pub fn open(
        host: &mut impl Host,
        build: Build,
        home: Home,
        settings: &Settings,
        now_ms: u64,
    ) -> Result<Self, String> {
        if build.trust_store.is_empty() {
            return Err("this build has no trust store".into());
        }
        let seed = home.seed().map_err(|e| e.to_string())?;
        let kept = home.device_id().map_err(|e| e.to_string())?;
        if let (Some(kept), Some(set)) = (kept, settings.device_id)
            && kept != set
        {
            return Err(format!(
                "the data here was recorded by device {}: set that device id, or move the \
                 plugin's data away to start as a new device",
                hex(&kept)
            ));
        }
        let device_id = kept.or(settings.device_id);
        let hostname = settings.server.as_ref().map_or("", |(name, _)| name);
        let mut newest = 0;
        let (engine, sealed) = loop {
            let boot_id = home.next_boot(newest).map_err(|e| e.to_string())?;
            let storage = FileStore::open(&home.log(), settings.log_bytes)
                .map_err(|e| format!("the recorded data: {e}"))?;
            let config = DeviceConfig {
                device_id: device_id.unwrap_or_default(),
                seed,
                hostname: hostname.into(),
                hardware_id: HARDWARE_ID.into(),
                boot_id,
                restart: Restart::PowerCut,
                running: [0, TABLE_VERSION, FIRMWARE_VERSION, 0],
                recorder: RecorderConfig {
                    table_version: TABLE_VERSION,
                    ..RecorderConfig::default()
                },
                limits: Limits::default(),
                compression: Compression::Zstd,
                max_frames_per_poll: FRAMES_PER_POLL,
                control_lane: true,
            };
            let sink = TrustSink::default();
            match Device::open(config, storage, sink, build.trust_store, now_ms) {
                Ok((engine, _, sealed)) => break (engine, sealed),
                // The count of boots was lost, and the log knows better.
                Err(OpenDeviceError::BootId { newest: held }) if held > newest => newest = held,
                Err(e) => return Err(format!("the recorded data cannot be opened: {e:?}")),
            }
        };
        let net = match (&settings.server, device_id) {
            (Some((name, port)), Some(_)) => {
                let extra = (!build.dev_root.is_empty()).then_some(build.dev_root);
                let tls = net::tls_config(extra).map_err(|e| format!("TLS: {e}"))?;
                let net = Net::new(tls, name, *port);
                Some(net.ok_or("Server: not a name")?)
            }
            _ => None,
        };
        let mut backlog = Backlog::default();
        for class in Class::ALL {
            let next = engine.log().next_seq(class);
            if next > engine.log().committed_next(class) {
                backlog.add(class, next, None);
            }
        }
        let mut shell = Self {
            home,
            device_id,
            device_id_kept: kept.is_some(),
            dev_build: !build.dev_root.is_empty(),
            engine,
            intake: Intake::new(own_context(host), now_ms),
            net,
            backlog,
            pumped_ms: now_ms,
            fault: None,
            last_closed: None,
            status: String::new(),
        };
        shell.note(sealed, now_ms);
        shell.record_start(now_ms);
        Ok(shell)
    }

    /// Every start leaves a record on the disk at once: the version that runs. A later start
    /// declares what a fault took from memory as lost since the newest record, and if the very
    /// first one left none, the engine would find an empty log and nothing to declare.
    fn record_start(&mut self, now_ms: u64) {
        let version = Define {
            local_id: MAX_SIGNALS as u32 + 1,
            stable_key: 0,
            path: "serenlink.plugin.version".into(),
            source: 0,
            value_type: ValueType::Blob,
            unit: String::new(),
            kind: Kind::Linear,
            scale: None,
            heartbeat_ms: 0,
        };
        let value = Value::Blob(env!("CARGO_PKG_VERSION").into());
        self.engine
            .sample(Class::P0, &version, false, now_ms, value);
        let mut sealed = Vec::new();
        let result = self.engine.flush(now_ms, &mut sealed);
        self.after_seal(result, sealed, now_ms);
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// A delta has come. `utc_ms` is the computer's clock.
    pub fn delta(&mut self, host: &mut impl Host, text: &str, now_ms: u64, utc_ms: u64) {
        let mut out = Record(&mut self.engine);
        self.intake.delta(text, now_ms, utc_ms, &mut out);
        // Opening a session takes several turns, and the server waits 10 s for all of them.
        let opening = self.net.as_ref().is_some_and(Net::is_opening)
            || matches!(
                self.engine.phase(),
                Phase::AwaitChallenge | Phase::AwaitWelcome
            );
        if opening && now_ms.saturating_sub(self.pumped_ms) >= PUMP_MS {
            self.pump(host, now_ms);
        }
    }

    /// Once a second.
    pub fn poll(&mut self, host: &mut impl Host, now_ms: u64) {
        self.pump(host, now_ms);
        self.intake.tick(now_ms, &mut Record(&mut self.engine));
        let mut sealed = Vec::new();
        let result = self.engine.tick(now_ms, &mut sealed);
        self.after_seal(result, sealed, now_ms);
        if let Some(net) = self.net.as_mut().filter(|n| n.is_open()) {
            for message in self.engine.poll(now_ms) {
                net.send(host, message.encode_to_vec());
            }
        }
        for path in self.intake.take_newly_dropped() {
            host.debug(&format!("not recorded, text or a structure: {path}"));
        }
        self.show(host, now_ms);
    }

    /// The plugin is being stopped: what is open is sealed, and stays in the log.
    pub fn stop(&mut self, host: &mut impl Host, now_ms: u64) {
        let mut sealed = Vec::new();
        let result = self.engine.flush(now_ms, &mut sealed);
        self.after_seal(result, sealed, now_ms);
        if let Some(net) = &mut self.net {
            net.close(host, now_ms, 0);
        }
        self.engine.disconnect();
    }

    fn after_seal(&mut self, result: Result<(), StorageError>, sealed: Vec<Sealed>, now_ms: u64) {
        self.note(sealed, now_ms);
        if let Some(e) = result.err().or(self.engine.take_storage_fault()) {
            self.fault = Some((e, now_ms));
        }
    }

    fn note(&mut self, sealed: Vec<Sealed>, now_ms: u64) {
        for s in sealed {
            let end_seq = s.first_seq + u64::from(s.count);
            self.backlog.add(s.class, end_seq, Some(now_ms));
        }
    }

    /// Take what the connection has, and answer it.
    fn pump(&mut self, host: &mut impl Host, now_ms: u64) {
        self.pumped_ms = now_ms;
        let Some(net) = &mut self.net else { return };
        let random = host.random();
        for event in net.step(host, now_ms, random) {
            let answer = match event {
                Event::Opened(binding) => match self.engine.connect(binding, now_ms) {
                    Some(hello) => Ok(vec![hello]),
                    None => Err("the recorded data cannot be read".into()),
                },
                Event::Message(bytes) => match Envelope::decode(&bytes[..]) {
                    Ok(message) => self
                        .engine
                        .receive(message, now_ms)
                        .map_err(|e| format!("the server's answer was refused: {e:?}")),
                    Err(_) => Err("the server's message cannot be read".into()),
                },
                Event::Closed(why) => Err(why),
            };
            match answer {
                Ok(messages) => {
                    for message in messages {
                        net.send(host, message.encode_to_vec());
                    }
                }
                Err(why) => {
                    self.engine.disconnect();
                    net.close(host, now_ms, random);
                    host.debug(&format!("disconnected: {why}"));
                    self.last_closed = Some(why);
                    break;
                }
            }
        }
        if self.engine.phase().is_open() {
            net.let_in(now_ms);
            self.last_closed = None;
            if let Some(id) = self.device_id.filter(|_| !self.device_id_kept) {
                match self.home.set_device_id(id) {
                    Ok(()) => self.device_id_kept = true,
                    Err(e) => host.debug(&format!("the device id is not kept: {e}")),
                }
            }
        }
    }

    fn show(&mut self, host: &mut impl Host, now_ms: u64) {
        let text = self.status_text(now_ms);
        if text != self.status {
            host.status(&text);
            self.status = text;
        }
    }

    pub fn status_text(&mut self, now_ms: u64) -> String {
        let log = self.engine.log();
        let committed = Class::ALL.map(|c| log.committed_next(c));
        let oldest = self.backlog.oldest(committed);
        let phase = self.engine.phase();
        let state = match (phase, self.engine.state()) {
            _ if self.device_id.is_none() => format!(
                "Recording. Waiting for registration, public key {}",
                hex(&self.engine.public_key())
            ),
            _ if self.net.is_none() => "Recording. No server set".into(),
            (Phase::UpdateOnly, _) => "Recording. Update needed: the server is newer".into(),
            (Phase::Active, DeviceState::Active | DeviceState::Stolen) => match oldest {
                None => "Up to date".into(),
                Some(Some(at)) if now_ms.saturating_sub(at) < 120_000 => "Up to date".into(),
                Some(_) => "Uploading".into(),
            },
            (Phase::Active, state) => format!("Recording. Upload paused by the server: {state:?}"),
            _ => match &self.last_closed {
                Some(why) => format!("Recording. Connecting; last: {why}"),
                None => "Recording. Connecting".into(),
            },
        };
        let mut parts = vec![state];
        match oldest {
            Some(None) => parts.push("oldest not uploaded: from before the last start".into()),
            Some(Some(at)) if now_ms.saturating_sub(at) >= 120_000 => {
                let minutes = now_ms.saturating_sub(at) / 60_000;
                parts.push(match minutes {
                    0..120 => format!("oldest not uploaded: {minutes} min"),
                    _ => format!("oldest not uploaded: {} h", minutes / 60),
                });
            }
            _ => {}
        }
        if let Some((e, at)) = self.fault
            && now_ms.saturating_sub(at) < FAULT_SHOWN_MS
        {
            parts.push(match e {
                StorageError::Full => "disk full: data may be lost".into(),
                e => format!("disk fault ({e:?}): data may be lost"),
            });
        }
        let counts = self.intake.counts();
        for (n, what) in [
            (counts.paths_dropped as u64, "paths not recorded (text)"),
            (counts.contested as u64, "paths with more than one source"),
            (counts.values_refused, "values refused"),
            (counts.over_limit, "values over the limit of signals"),
        ] {
            if n > 0 {
                parts.push(format!("{n} {what}"));
            }
        }
        if self.dev_build {
            parts.push("development build".into());
        }
        parts.join(" · ")
    }
}

/// The own vessel's context: SignalK names it by its MMSI, or else by a UUID of its own.
fn own_context(host: &mut impl Host) -> String {
    let mut text = |path: &str| {
        let json = host.self_path(path)?;
        serde_json::from_str::<String>(&json).ok()
    };
    if let Some(mmsi) = text("mmsi") {
        return format!("vessels.urn:mrn:imo:mmsi:{mmsi}");
    }
    match text("uuid") {
        Some(uuid) => format!("vessels.{uuid}"),
        None => "vessels.self".into(),
    }
}

/// Restarts after a panic within `RESTART_MS` before the plugin gives up.
const MAX_RESTARTS: usize = 3;
const RESTART_MS: u64 = 3_600_000;

/// Runs the shell for calls of which any may panic. In WASM a panic ends the call at once: nothing
/// is unwound, memory is as it was in the middle, and SignalK goes on calling. So a call takes
/// the shell out and puts it back at its end. A call that finds none knows that the last one did
/// not end, and opens a new boot from disk.
pub struct Slot {
    shell: std::cell::Cell<Option<Box<Shell>>>,
    start: std::cell::Cell<Option<Box<Start>>>,
}

struct Start {
    build: Build,
    home: Home,
    settings: Settings,
    restarts: VecDeque<u64>,
}

impl Slot {
    pub const fn new() -> Self {
        Self {
            shell: std::cell::Cell::new(None),
            start: std::cell::Cell::new(None),
        }
    }

    pub fn start(
        &self,
        host: &mut impl Host,
        build: Build,
        home: Home,
        settings: Settings,
        now_ms: u64,
    ) -> Result<(), String> {
        let shell = Shell::open(host, build, home.clone(), &settings, now_ms)?;
        self.shell.set(Some(Box::new(shell)));
        self.start.set(Some(Box::new(Start {
            build,
            home,
            settings,
            restarts: VecDeque::new(),
        })));
        Ok(())
    }

    /// Give the running shell to `call`. After a call that did not end, a new one is opened first.
    /// False: the plugin is stopped, or has given up.
    pub fn enter<H: Host>(
        &self,
        host: &mut H,
        now_ms: u64,
        call: impl FnOnce(&mut Shell, &mut H),
    ) -> bool {
        let mut shell = match self.shell.take() {
            Some(shell) => shell,
            None => match self.restart(host, now_ms) {
                Some(shell) => shell,
                None => return false,
            },
        };
        call(&mut shell, host);
        self.shell.set(Some(shell));
        true
    }

    fn restart(&self, host: &mut impl Host, now_ms: u64) -> Option<Box<Shell>> {
        // Taken out as well: a panic while opening leaves nothing to try again with.
        let mut start = self.start.take()?;
        start
            .restarts
            .retain(|t| now_ms.saturating_sub(*t) < RESTART_MS);
        if start.restarts.len() >= MAX_RESTARTS {
            host.error("stopped after three faults within an hour; what is recorded is safe");
            return None;
        }
        start.restarts.push_back(now_ms);
        host.debug("the last call did not end: starting again from disk");
        let opened = Shell::open(
            host,
            start.build,
            start.home.clone(),
            &start.settings,
            now_ms,
        );
        match opened {
            Ok(shell) => {
                self.start.set(Some(start));
                Some(Box::new(shell))
            }
            Err(e) => {
                host.error(&e);
                None
            }
        }
    }

    pub fn stop(&self, host: &mut impl Host, now_ms: u64) {
        self.start.set(None);
        if let Some(mut shell) = self.shell.take() {
            shell.stop(host, now_ms);
        }
    }
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}
