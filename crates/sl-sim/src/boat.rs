use std::sync::OnceLock;

use sl_core::device::{Device, DeviceConfig, OpenDeviceError};
use sl_core::framer::Limits;
use sl_core::log::DurableLog;
use sl_core::mem_sink::MemSink;
use sl_core::mem_storage::MemStorage;
use sl_core::recorder::{RecorderConfig, Restart, Sealed};
use sl_core::session::SessionError;
use sl_core::trust::{OfferError, OpenError};
use sl_proto::artifact::{ArtifactKind, Outcome, Reason};
use sl_proto::block::Define;
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::record::Kind;
use sl_proto::value::{Value, ValueType};
use sl_proto::wire::{Body, Envelope};
use sl_server_core::test_identity::{self, HARDWARE_ID};

pub const HOSTNAME: &str = "ingest.sim";

/// A boat built from the real edge engine, with simulated storage and no real transport.
pub struct Boat {
    pub device_id: [u8; 16],
    pub mono_ms: u64,
    pub boot_id: u32,
    /// Hash of every block that became durable, per class, in the order it was sealed.
    pub truth: [Vec<[u8; 32]>; 3],
    /// How many Server time anchors it took from Welcomes.
    pub server_anchors: u64,
    seed: [u8; 32],
    /// The hostname it connects to and its session signs for.
    hostname: String,
    /// `None` only inside `reboot`, while the parts are taken apart.
    device: Option<Device<MemStorage, MemSink>>,
    /// The compiled-in trust store the trust anchor opens over.
    baseline: Vec<u8>,
    defs: [Define; 4],
    step: u64,
}

/// What every SessionConfig and `Control` start from, by `ArtifactKind::index`: the factory
/// configuration, version 0 (no configuration from the server yet), and firmware and tables 1.
const RUNNING: [u32; 4] = [0, 1, 1, 0];

/// The test trust store, signed: the baseline of every boat not given another. Signed once.
fn test_baseline() -> &'static [u8] {
    static BASELINE: OnceLock<Vec<u8>> = OnceLock::new();
    BASELINE.get_or_init(test_identity::trust_store)
}

fn config(
    device_id: [u8; 16],
    seed: [u8; 32],
    hostname: &str,
    boot_id: u32,
    running: [u32; 4],
) -> DeviceConfig {
    DeviceConfig {
        device_id,
        seed,
        hostname: hostname.into(),
        hardware_id: HARDWARE_ID.into(),
        boot_id,
        restart: Restart::PowerCut,
        running,
        recorder: RecorderConfig {
            table_version: 1,
            ..RecorderConfig::default()
        },
        limits: Limits::default(),
        compression: Compression::Zstd,
        max_frames_per_poll: 32,
        control_lane: true,
    }
}

fn defs() -> [Define; 4] {
    let def = |local_id: u32, path: &str, value_type, unit: &str, kind| Define {
        local_id,
        stable_key: u64::from(local_id),
        path: path.into(),
        source: 0xc078_af00_8ff6_7ca1,
        value_type,
        unit: unit.into(),
        kind,
        scale: None,
        heartbeat_ms: 60_000,
    };
    [
        def(
            1,
            "navigation.position",
            ValueType::Position,
            "deg",
            Kind::Linear,
        ),
        def(
            2,
            "environment.depth.belowTransducer",
            ValueType::F64,
            "m",
            Kind::Linear,
        ),
        def(
            3,
            "navigation.headingMagnetic",
            ValueType::F32,
            "rad",
            Kind::WrappingAngle,
        ),
        def(4, "raw.pgn.130916", ValueType::Blob, "", Kind::Linear),
    ]
}

impl Boat {
    pub fn new(index: u32, capacity: u64) -> Self {
        let mut device_id = [0u8; 16];
        device_id[..4].copy_from_slice(&index.to_le_bytes());
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&index.to_le_bytes());
        Self::build(device_id, seed, HOSTNAME, capacity, test_baseline())
            .expect("the test trust store verifies")
    }

    /// A boat on fresh storage whose trust anchor opens over `baseline`.
    fn build(
        device_id: [u8; 16],
        seed: [u8; 32],
        hostname: &str,
        capacity: u64,
        baseline: &[u8],
    ) -> Result<Self, OpenError> {
        let cfg = config(device_id, seed, hostname, 1, RUNNING);
        // Nothing was ever recorded on fresh storage, so there is nothing to declare.
        let (device, ..) =
            match Device::open(cfg, MemStorage::new(capacity), MemSink::new(), baseline, 0) {
                Ok(opened) => opened,
                Err(OpenDeviceError::Trust(e)) => return Err(e),
                Err(e) => panic!("fresh storage opens: {e:?}"),
            };
        Ok(Self {
            device_id,
            mono_ms: 0,
            boot_id: 1,
            truth: Default::default(),
            server_anchors: 0,
            seed,
            hostname: hostname.into(),
            device: Some(device),
            baseline: baseline.to_vec(),
            defs: defs(),
            step: 0,
        })
    }

    fn dev(&self) -> &Device<MemStorage, MemSink> {
        self.device.as_ref().expect("device is present")
    }

    fn dev_mut(&mut self) -> &mut Device<MemStorage, MemSink> {
        self.device.as_mut().expect("device is present")
    }

    /// A boat whose compiled-in trust store is `baseline` rather than the test store. Every
    /// boat's trust store lives in its storage, so stores accepted later persist across reboots.
    pub fn with_trust(index: u32, capacity: u64, baseline: &[u8]) -> Self {
        let mut device_id = [0u8; 16];
        device_id[..4].copy_from_slice(&index.to_le_bytes());
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&index.to_le_bytes());
        Self::build(device_id, seed, HOSTNAME, capacity, baseline).expect("the baseline verifies")
    }

    /// A boat with a chosen identity, for a server that is not simulated: device id `device_id`,
    /// key from `seed`, connecting to `hostname`, trusting `baseline`. Fails if `baseline` is not
    /// a valid baseline.
    pub fn for_device(
        device_id: [u8; 16],
        seed: [u8; 32],
        hostname: &str,
        capacity: u64,
        baseline: &[u8],
    ) -> Result<Self, OpenError> {
        Self::build(device_id, seed, hostname, capacity, baseline)
    }

    /// The hostname its session signs for.
    pub fn hostname(&self) -> &str {
        &self.hostname
    }

    /// Hand the boat a newer trust store, as the shell does when one arrives.
    pub fn offer_trust(&mut self, next: &[u8]) -> Result<(), OfferError> {
        self.dev_mut().offer_trust(next)
    }

    /// The version of the trust store the boat holds.
    pub fn trust_version(&self) -> u64 {
        self.dev().trust().version
    }

    /// Where the boat's downloads land, and what it has applied.
    pub fn sink(&self) -> &MemSink {
        self.dev().sink()
    }

    pub fn sink_mut(&mut self) -> &mut MemSink {
        self.dev_mut().sink_mut()
    }

    /// The device's gates open (or not) on an apply the sink deferred: the body is made active,
    /// or the apply fails. The report goes with the next `poll` of an active session. Nothing
    /// happens unless the control lane deferred that apply and it is still fresh.
    pub fn finish_deferred(&mut self, kind: ArtifactKind, version: u32, applied: bool) {
        // Only what the sink holds: a partial a power cut lost cannot be applied.
        let held = self
            .dev()
            .sink()
            .partial(kind)
            .filter(|m| m.version == version)
            .cloned();
        let outcome = match (&held, applied) {
            (Some(_), true) => (Outcome::Applied, Reason::None),
            _ => (Outcome::Failed, Reason::Apply),
        };
        let now = self.mono_ms;
        if !self
            .dev_mut()
            .finish(kind, version, outcome.0, outcome.1, now)
        {
            return;
        }
        if let (Some(m), Outcome::Applied) = (held, outcome.0) {
            self.sink_mut().apply_now(&m);
            self.dev_mut().set_running(kind, version);
        }
    }

    /// What a boat runs of each kind, by `ArtifactKind::index`, as its shell would know it
    /// after a reboot: the newest the sink applied, else the factory's. Trust's entry is unused.
    fn running_of(sink: &MemSink) -> [u32; 4] {
        ArtifactKind::ALL.map(|kind| {
            let applied = sink.applied().iter().filter(|(m, _)| m.kind == kind);
            applied
                .map(|(m, _)| m.version)
                .fold(RUNNING[kind.index()], u32::max)
        })
    }

    /// The session's answer to `msg`, with none of `receive`'s reboot or disconnect handling.
    pub fn receive_raw(&mut self, msg: Envelope) -> Result<Vec<Envelope>, SessionError> {
        let now = self.mono_ms;
        let before = self.dev().server_anchors();
        let out = self.dev_mut().receive_raw(msg, now)?;
        self.server_anchors += self.dev().server_anchors() - before;
        Ok(out)
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.dev().public_key()
    }

    pub fn log(&self) -> &DurableLog<MemStorage> {
        self.dev().log()
    }

    pub fn log_mut(&mut self) -> &mut DurableLog<MemStorage> {
        self.dev_mut().log_mut()
    }

    /// Record for `seconds` seconds. A storage failure is a power cut: the boat reboots.
    pub fn run(&mut self, seconds: u32) {
        for _ in 0..seconds {
            self.mono_ms += 1_000;
            self.step += 1;
            let (t, s) = (self.mono_ms, self.step);
            let position = Value::Position {
                lat_e7: 515_000_000 + (s as i32) * 7,
                lon_e7: -1_000_000 - (s as i32) * 3,
            };
            let dev = self.device.as_mut().expect("device is present");
            dev.sample(Class::P0, &self.defs[0], true, t, position);
            dev.sample(
                Class::P1,
                &self.defs[1],
                false,
                t,
                Value::F64(4.0 + (s % 17) as f64 * 0.1),
            );
            dev.sample(
                Class::P1,
                &self.defs[2],
                false,
                t,
                Value::F32((s % 360) as f32),
            );
            if s % 10 == 0 {
                dev.sample(
                    Class::P2,
                    &self.defs[3],
                    false,
                    t,
                    Value::Blob(s.to_le_bytes().to_vec()),
                );
            }
            let mut sealed = Vec::new();
            let result = dev.tick(t, &mut sealed);
            self.note(sealed);
            if result.is_err() {
                self.reboot();
            }
        }
    }

    /// Seal every open block, as a clean stop does.
    pub fn flush(&mut self) {
        let mut sealed = Vec::new();
        let now = self.mono_ms;
        let result = self.dev_mut().flush(now, &mut sealed);
        self.note(sealed);
        if result.is_err() {
            self.reboot();
        }
    }

    fn note(&mut self, sealed: Vec<Sealed>) {
        for block in sealed {
            self.truth[block.class.index()].push(block.hash);
        }
    }

    /// Lose power after `bytes` more bytes have reached storage.
    pub fn cut_power_after(&mut self, bytes: u64) {
        self.log_mut().storage_mut().cut_power_after(bytes);
    }

    /// Power comes back: a new device over the same storage and sink, a new boot, no connection.
    /// The session, the control lane and the recorder were RAM: they start again from what the
    /// storage and the sink say.
    pub fn reboot(&mut self) {
        let (mut storage, mut sink) = self.device.take().expect("device is present").into_parts();
        storage.power_on();
        sink.power_cut();
        self.boot_id += 1;
        let running = Self::running_of(&sink);
        let cfg = config(
            self.device_id,
            self.seed,
            &self.hostname,
            self.boot_id,
            running,
        );
        // What could not be declared now, the next ticks declare.
        let (device, _, sealed) = Device::open(cfg, storage, sink, &self.baseline, self.mono_ms)
            .expect("storage reopens and the baseline verifies");
        self.device = Some(device);
        self.note(sealed);
    }

    pub fn connected(&self) -> bool {
        self.dev().connected()
    }

    /// Start a connection whose channel binding is `binding`. Returns the Hello to send.
    pub fn connect(&mut self, binding: [u8; 32]) -> Option<Envelope> {
        let now = self.mono_ms;
        self.dev_mut().connect(binding, now)
    }

    pub fn disconnect(&mut self) {
        self.dev_mut().disconnect();
    }

    /// The shell's routing, which the device does: an Offer or a Chunk in an open session goes
    /// to the control lane, everything else to the session. A storage death reboots.
    pub fn receive(&mut self, msg: Envelope) -> Vec<Envelope> {
        let chunk = matches!(msg.body, Some(Body::Chunk(_))) && self.dev().phase().is_open();
        let now = self.mono_ms;
        let before = self.dev().server_anchors();
        let result = self.dev_mut().receive(msg, now);
        self.server_anchors += self.dev().server_anchors() - before;
        let dead = self.log().storage().is_dead();
        match result {
            Ok(out) => {
                // Writing a trust store may have met a power cut.
                if chunk && dead {
                    self.reboot();
                }
                out
            }
            Err(_) => {
                // `Device::receive` already dropped the link.
                if dead {
                    self.reboot();
                }
                Vec::new()
            }
        }
    }

    /// Whatever is sealed goes in the next polls, without waiting for company.
    pub fn send_now(&mut self) {
        self.dev_mut().send_now();
    }

    /// The frames that are due first, then the control lane's reports and its one Fetch, while
    /// the session is active.
    pub fn poll(&mut self) -> Vec<Envelope> {
        let now = self.mono_ms;
        self.dev_mut().poll(now)
    }

    /// A second device made from an image of this one's storage, with the same key. It is a
    /// later boot, which its first block declares, and what it records differs from the original.
    pub fn clone_device(&self) -> Boat {
        let boot_id = self.boot_id + 100;
        let running = ArtifactKind::ALL.map(|kind| self.dev().running(kind));
        let cfg = config(self.device_id, self.seed, &self.hostname, boot_id, running);
        let image = self.log().storage().clone();
        let sink = self.sink().clone();
        let (device, _, sealed) =
            Device::open(cfg, image, sink, &self.baseline, self.mono_ms).expect("image opens");
        let mut twin = Boat {
            device_id: self.device_id,
            mono_ms: self.mono_ms,
            boot_id,
            truth: Default::default(),
            server_anchors: 0,
            seed: self.seed,
            hostname: self.hostname.clone(),
            device: Some(device),
            baseline: self.baseline.clone(),
            defs: defs(),
            step: self.step + 1_000_000,
        };
        twin.note(sealed);
        twin
    }
}
