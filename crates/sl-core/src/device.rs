//! The device half that every shell shares: the durable log, the recorder, the upload session,
//! the control lane and the trust anchor, and the routing between them. A shell (the simulator's
//! boat, the hunt's device, the Linux agent, firmware) owns one and adds only its I/O: where
//! samples come from, the transport, and what a reboot means for its storage and sink.
//!
//! Which messages go to the session and which to the control lane, trust offers, the versions the
//! device runs and the refusals and reports kept across a dropped link all live here, so a shell
//! is thin: change a routing rule here, not in a shell.
use alloc::string::String;
use alloc::vec::Vec;

use sl_proto::artifact::{ArtifactKind, Reason};
use sl_proto::auth::{KeySigner, Signer};
use sl_proto::block::{Define, Entry, TimeAnchor};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::record::AnchorSource;
use sl_proto::trust::TrustStore;
use sl_proto::value::Value;
use sl_proto::wire::{Body, DeviceState, Envelope};

use crate::control::{Control, Event};
use crate::framer::Limits;
use crate::log::{DurableLog, OpenError as OpenLogError, Recovery};
use crate::recorder::{ConfigError, EntryError, Recorder, RecorderConfig, Restart, Sealed};
use crate::session::{Phase, Session, SessionConfig, SessionError};
use crate::sink::ArtifactSink;
use crate::storage::{Storage, StorageError};
use crate::trust::{OfferError, OpenError, TrustAnchor};

#[derive(Clone, Debug)]
pub struct DeviceConfig {
    pub device_id: [u8; 16],
    /// The Ed25519 seed of the device key.
    pub seed: [u8; 32],
    /// The server name the device connects to and its Auth signs.
    pub hostname: String,
    /// The hardware this is: what artifacts must be for, and the server's certificate cover.
    pub hardware_id: String,
    /// This boot's id: after every power cycle or process start, one higher than any before.
    pub boot_id: u32,
    /// Why the device was off before this boot.
    pub restart: Restart,
    /// What the device runs of each kind, by `ArtifactKind::index`; Trust's entry is unused.
    pub running: [u32; 4],
    pub recorder: RecorderConfig,
    /// What one frame may hold, and how it is compressed.
    pub limits: Limits,
    pub compression: Compression,
    pub max_frames_per_poll: usize,
    /// Whether Offers and Chunks of an open session reach the control lane, and its
    /// reports and Fetches go out. Off, they go to the session, as before the control lane.
    pub control_lane: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenDeviceError {
    Storage(StorageError),
    /// The recorder refuses its configuration. Nothing was read or written.
    Recorder(ConfigError),
    /// The storage holds a log of this other format version. Nothing in it was changed.
    LogVersion(u8),
    /// `boot_id` is not above the one the log's newest record names. Two boots under one id
    /// would share a clock, and times from both could not be told apart.
    BootId {
        newest: u32,
    },
    Trust(OpenError),
}

pub struct Device<S: Storage, K: ArtifactSink> {
    cfg: DeviceConfig,
    log: DurableLog<S>,
    recorder: Recorder,
    session: Session<KeySigner>,
    anchor: TrustAnchor,
    control: Control,
    sink: K,
    /// The latest valid GNSS anchor: the only time an artifact's freshness is judged by.
    gnss: Option<TimeAnchor>,
    server_anchors: u64,
    storage_fault: Option<StorageError>,
}

impl<S: Storage, K: ArtifactSink> Device<S, K> {
    /// Open the log on `storage` and the trust anchor over its slots, with `baseline` as the
    /// compiled-in store, and declare the time since the last boot and what the log lost. The
    /// device is then ready to record. The `Recovery` says what was lost, for the shell to
    /// report; the blocks are those the declaration was sealed in. A trust slot that cannot be
    /// read does not keep the device from opening: it runs on the newest store it can read, and
    /// `take_storage_fault` returns the error.
    ///
    /// A shell that keeps no boot counter of its own reads the newest id from
    /// `DurableLog::last_boot`, or from `OpenDeviceError::BootId`.
    pub fn open(
        cfg: DeviceConfig,
        storage: S,
        sink: K,
        baseline: &[u8],
        now_ms: u64,
    ) -> Result<(Self, Recovery, Vec<Sealed>), OpenDeviceError> {
        // Opening the log may cut its torn end: refuse before that.
        let mut recorder =
            Recorder::new(cfg.recorder.clone(), cfg.boot_id).map_err(OpenDeviceError::Recorder)?;
        let (mut log, recovery) = DurableLog::open(storage).map_err(|e| match e {
            OpenLogError::Storage(e) => OpenDeviceError::Storage(e),
            OpenLogError::Version(v) => OpenDeviceError::LogVersion(v),
        })?;
        if let Some((newest, _)) = log.last_boot()
            && newest >= cfg.boot_id
        {
            return Err(OpenDeviceError::BootId { newest });
        }
        let anchor = TrustAnchor::open(log.storage(), baseline).map_err(OpenDeviceError::Trust)?;
        let session_cfg = SessionConfig {
            device_id: cfg.device_id,
            hostname: cfg.hostname.clone(),
            hardware_id: cfg.hardware_id.clone(),
            firmware_version: cfg.running[ArtifactKind::Firmware.index()],
            config_version: cfg.running[ArtifactKind::Configuration.index()],
            table_version: cfg.running[ArtifactKind::Tables.index()],
            boot_id: cfg.boot_id,
            limits: cfg.limits,
            compression: cfg.compression,
            max_frames_per_poll: cfg.max_frames_per_poll,
        };
        let session = Session::new(
            session_cfg,
            KeySigner::from_seed(cfg.seed),
            anchor.active().clone(),
        );
        let mut sealed = Vec::new();
        // A failure here does not keep the device from opening: every `tick` tries again, seals
        // nothing until the declaration is durable, and returns the error.
        let _ = recorder.start(&recovery, cfg.restart, now_ms, &mut log, &mut sealed);
        let control = Control::new(cfg.hardware_id.clone(), cfg.running);
        let storage_fault = anchor.fault();
        let device = Self {
            cfg,
            log,
            recorder,
            session,
            anchor,
            control,
            sink,
            gnss: None,
            server_anchors: 0,
            storage_fault,
        };
        Ok((device, recovery, sealed))
    }

    /// Record a value if it says something new. `position`: the signal is a position, which is
    /// recorded every time.
    pub fn sample(
        &mut self,
        class: Class,
        def: &Define,
        position: bool,
        mono_ms: u64,
        value: Value,
    ) {
        self.recorder.sample(class, def, position, mono_ms, value);
    }

    /// Record a logbook entry, unless it breaks the format's limits.
    pub fn entry(&mut self, entry: Entry) -> Result<(), EntryError> {
        self.recorder.entry(entry)
    }

    /// Record a time anchor. Only a GNSS one that its receiver marked valid tells the device the
    /// time: a receiver without a fix goes on giving the time it last had.
    pub fn anchor(&mut self, anchor: TimeAnchor) {
        if anchor.source == AnchorSource::Gnss
            && anchor.valid
            && self.gnss.is_none_or(|held| anchor.mono_ms >= held.mono_ms)
        {
            self.gnss = Some(anchor);
        }
        self.recorder.anchor(anchor);
    }

    /// UTC by the latest valid GNSS anchor; `None` before the first. Never by the server's clock, or
    /// a server could pass off a stale artifact as fresh, or a fresh one as stale.
    fn now_utc_ms(&self, now_ms: u64) -> Option<u64> {
        self.gnss
            .map(|a| a.utc_ms.saturating_add(now_ms.saturating_sub(a.mono_ms)))
    }

    /// Whether the trust store is past its `fresh_until`; `None` while no GNSS anchor tells the
    /// time. A stale store goes on being used, or a boat laid up for a year would go dark: this
    /// is for the shell to report.
    pub fn trust_is_stale(&self, now_ms: u64) -> Option<bool> {
        self.now_utc_ms(now_ms)
            .map(|utc| !self.anchor.active().is_fresh(utc))
    }

    pub fn tick(&mut self, now_ms: u64, sealed: &mut Vec<Sealed>) -> Result<(), StorageError> {
        self.recorder.tick(now_ms, &mut self.log, sealed)
    }

    /// Seal every open block, as a clean stop does.
    pub fn flush(&mut self, now_ms: u64, sealed: &mut Vec<Sealed>) -> Result<(), StorageError> {
        self.recorder.flush(now_ms, &mut self.log, sealed)
    }

    pub fn phase(&self) -> Phase {
        self.session.phase()
    }

    pub fn connected(&self) -> bool {
        self.session.phase() != Phase::Disconnected
    }

    /// How many messages the device has skipped in open sessions, as `Session::skipped` counts.
    pub fn skipped(&self) -> u64 {
        self.session.skipped()
    }

    /// The state the server reported in its last Welcome.
    pub fn state(&self) -> DeviceState {
        self.session.state()
    }

    /// The transport is up with channel binding `binding`. Returns the Hello to send, or
    /// `None` if the log could not be read.
    pub fn connect(&mut self, binding: [u8; 32], now_ms: u64) -> Option<Envelope> {
        self.session.on_connected(&self.log, binding, now_ms).ok()
    }

    /// The connection is gone, for the session and the control lane alike.
    pub fn disconnect(&mut self) {
        self.session.on_disconnected();
        self.control.on_disconnected();
    }

    /// The shell's routing: with the control lane on and the session open (`Phase::is_open`), an
    /// Offer or a Chunk goes to the control lane; everything else to the session. A session error drops
    /// the link (close the transport) and comes back to the shell, which decides whether it was
    /// its storage failing.
    pub fn receive(&mut self, msg: Envelope, now_ms: u64) -> Result<Vec<Envelope>, SessionError> {
        let lane = self.cfg.control_lane && self.session.phase().is_open();
        let msg = match msg.body {
            Some(Body::Offer(offer)) if lane => {
                let utc = self.now_utc_ms(now_ms);
                self.control.on_offer(
                    offer,
                    self.anchor.active(),
                    self.session.server_versions(),
                    utc,
                );
                return Ok(Vec::new());
            }
            Some(Body::Chunk(chunk)) if lane => {
                let utc = self.now_utc_ms(now_ms);
                let event = self.control.on_chunk(
                    chunk,
                    &mut self.sink,
                    &mut self.anchor,
                    self.log.storage_mut(),
                    utc,
                );
                match event {
                    Event::None => {}
                    Event::TrustChanged => self.session.set_trust(self.anchor.active().clone()),
                    Event::Applied(kind, version) => self.session.set_running(kind, version),
                }
                return Ok(Vec::new());
            }
            body => Envelope { body },
        };
        match self.receive_raw(msg, now_ms) {
            Ok(out) => Ok(out),
            Err(e) => {
                self.disconnect();
                Err(e)
            }
        }
    }

    /// The session's answer to `msg`, with no routing and no disconnect on error. A Welcome's
    /// server time becomes a `Server` anchor at `now_ms`.
    pub fn receive_raw(
        &mut self,
        msg: Envelope,
        now_ms: u64,
    ) -> Result<Vec<Envelope>, SessionError> {
        let out = self.session.on_message(msg, &mut self.log)?;
        if let Some(anchor) = self.session.take_anchor(now_ms) {
            self.recorder.anchor(anchor);
            self.server_anchors += 1;
        }
        Ok(out)
    }

    /// Whatever is unsent is due: it goes in the next polls, without waiting for company.
    pub fn send_now(&mut self) {
        self.session.send_now();
    }

    /// Frames first, then, with the control lane on and the session open, its reports and
    /// its one Fetch. A storage error reading them yields none and is kept for
    /// `take_storage_fault`; the control lane still polls. In an update-only session these polls
    /// are also what tries a failed update again, so a shell goes on polling with nothing to send.
    pub fn poll(&mut self, now_ms: u64) -> Vec<Envelope> {
        let mut out = match self.session.poll(&mut self.log, now_ms) {
            Ok(out) => out,
            Err(e) => {
                self.storage_fault = Some(e);
                Vec::new()
            }
        };
        if self.cfg.control_lane && self.session.phase().is_open() {
            let utc = self.now_utc_ms(now_ms);
            if self.session.phase() == Phase::UpdateOnly {
                self.control.retry_failed(now_ms, utc);
            }
            out.extend(self.control.poll(&mut self.sink, utc));
        }
        out
    }

    /// The last storage error of `poll` reading frames or of `open` reading a trust slot, given
    /// once, for the shell to report.
    pub fn take_storage_fault(&mut self) -> Option<StorageError> {
        self.storage_fault.take()
    }

    /// A newer trust store from outside the protocol (a shell's sideload, a test).
    pub fn offer_trust(&mut self, next: &[u8]) -> Result<(), OfferError> {
        self.anchor.offer(self.log.storage_mut(), next)?;
        self.session.set_trust(self.anchor.active().clone());
        Ok(())
    }

    /// `Control::begin_activation`: whether the shell may make a deferred apply active. It does so
    /// only if this returns `true`, and then gives `finish_activation` the result.
    #[must_use = "the artifact may be made active only if this is true"]
    pub fn begin_activation(&mut self, kind: ArtifactKind, version: u32, now_ms: u64) -> bool {
        let utc = self.now_utc_ms(now_ms);
        self.control.begin_activation(kind, version, utc)
    }

    /// `Control::finish_activation`: what came of the activation that `begin_activation` allowed.
    /// The next Hello names what then runs, so the shell need not call `set_running`.
    #[must_use = "false means that the result was not taken"]
    pub fn finish_activation(
        &mut self,
        kind: ArtifactKind,
        version: u32,
        result: Result<(), Reason>,
    ) -> bool {
        let taken = self.control.finish_activation(kind, version, result);
        if taken && result.is_ok() {
            self.session.set_running(kind, self.running(kind));
        }
        taken
    }

    /// `Control::report_applied`: an artifact that a restart made active, such as firmware that
    /// passed its probation. The next Hello names what then runs, so the shell need not call
    /// `set_running`. The report is kept in RAM until a `poll` sends it.
    pub fn report_applied(&mut self, kind: ArtifactKind, version: u32) {
        self.control.report_applied(kind, version);
        self.session.set_running(kind, self.running(kind));
    }

    /// `Control::report_failed`: an artifact that the shell gave up on across a restart, such as
    /// firmware that failed its probation and was rolled back. What runs stays as it was. The
    /// report is kept in RAM until a `poll` sends it.
    pub fn report_failed(&mut self, kind: ArtifactKind, version: u32, reason: Reason, now_ms: u64) {
        let utc = self.now_utc_ms(now_ms);
        self.control.report_failed(kind, version, reason, utc);
    }

    /// What the Hello names for `kind` from now on.
    pub fn set_running(&mut self, kind: ArtifactKind, version: u32) {
        self.session.set_running(kind, version);
    }

    pub fn running(&self, kind: ArtifactKind) -> u32 {
        self.control.running(kind, self.anchor.active())
    }

    pub fn trust(&self) -> &TrustStore {
        self.anchor.active()
    }

    /// How many Server anchors Welcomes gave this device since it opened.
    pub fn server_anchors(&self) -> u64 {
        self.server_anchors
    }

    pub fn config(&self) -> &DeviceConfig {
        &self.cfg
    }

    pub fn public_key(&self) -> [u8; 32] {
        KeySigner::from_seed(self.cfg.seed).public_key()
    }

    pub fn log(&self) -> &DurableLog<S> {
        &self.log
    }

    pub fn log_mut(&mut self) -> &mut DurableLog<S> {
        &mut self.log
    }

    pub fn sink(&self) -> &K {
        &self.sink
    }

    pub fn sink_mut(&mut self) -> &mut K {
        &mut self.sink
    }

    pub fn control(&self) -> &Control {
        &self.control
    }

    /// The storage and the sink, for a reboot: what survives a power cycle.
    pub fn into_parts(self) -> (S, K) {
        (self.log.into_storage(), self.sink)
    }
}
