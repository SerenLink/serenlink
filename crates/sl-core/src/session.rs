//! The device side of a connection: the handshake, and the frames of the upload.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::{Signer, auth_message};
use sl_proto::block::{BLOCK_VERSION, Leap, TimeAnchor};
use sl_proto::compress::Compression;
use sl_proto::frame::ChainHash;
use sl_proto::identity::{Challenged, verify_identity};
use sl_proto::ids::Class;
use sl_proto::record::AnchorSource;
use sl_proto::trust::TrustStore;
use sl_proto::wire::{
    Auth, Body, Capabilities, Cursor, DeviceState, Envelope, Frame, Hello, PROTOCOL_VERSION,
    Resync, frame_charge,
};

use crate::framer::{self, Limits, Signing, plan};
use crate::log::{DurableLog, Lineage};
use crate::storage::{Storage, StorageError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Disconnected,
    AwaitChallenge,
    AwaitWelcome,
    Active,
    /// The server speaks no protocol version it could hold a full session in with this build.
    /// The control lane works, so the device can be updated; nothing is uploaded.
    UpdateOnly,
}

impl Phase {
    /// Whether the session is up, so that the control lane works and a message from a newer
    /// server is skipped.
    pub fn is_open(self) -> bool {
        matches!(self, Phase::Active | Phase::UpdateOnly)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// The message does not belong in the current phase. Close the connection.
    Unexpected,
    /// The Challenge did not carry a 32-byte nonce.
    BadChallenge,
    /// The Challenge's server identity did not verify, so nothing was signed. The
    /// session stays in `AwaitChallenge`; the shell must close the transport, since the peer on
    /// this channel is not the server.
    BadIdentity,
    /// The Welcome was malformed, or named a protocol version that was not offered.
    BadWelcome,
    /// An Ack claimed more than this session has sent, or more backed up than committed.
    BadAck,
    /// A Rewind asked for sequences above the upload cursor: it would skip records not sent.
    BadRewind,
    /// A Welcome, Ack or Rewind did not carry the check over its fields, or carried one that
    /// does not match them: it was damaged on the way, or is malformed. Nothing in it was
    /// acted on.
    BadCheck,
    Storage(StorageError),
}

impl From<StorageError> for SessionError {
    fn from(e: StorageError) -> Self {
        SessionError::Storage(e)
    }
}

#[derive(Clone, Debug)]
pub struct SessionConfig {
    pub device_id: [u8; 16],
    /// The server name the device connected to; part of what it signs.
    pub hostname: String,
    /// The hardware the server's certificate and every artifact must cover.
    pub hardware_id: String,
    pub firmware_version: u32,
    /// The configuration the device runs. A device that has never applied a configuration
    /// from the server runs its factory configuration, version 0, so the server's first
    /// (version 1) is newer.
    pub config_version: u32,
    pub table_version: u32,
    /// This boot, as the recorder writes it: a record of an earlier one waits for no company.
    pub boot_id: u32,
    pub limits: Limits,
    pub compression: Compression,
    /// Upper bound on frames produced by one `poll`.
    pub max_frames_per_poll: usize,
}

/// The device side of one connection, as a state machine with no I/O of its own. The shell
/// feeds it received messages and sends whatever it returns.
pub struct Session<G: Signer> {
    cfg: SessionConfig,
    signer: G,
    /// The active trust store: what a Challenge's certificate is checked against, and whose
    /// version the Hello names.
    trust: TrustStore,
    phase: Phase,
    state: DeviceState,
    /// The allowance per class as a balance: a frame costs `frame_charge`, and any balance
    /// above zero lets one frame go, so it can fall below zero by less than one frame's.
    credit: [i64; 3],
    /// One past the highest sequence the server can hold in this session, per class: its
    /// mark at the Welcome, then the end of each frame sent. An Ack beyond it is a lie.
    /// Everything held between the mark and here has been sent: the cursor starts at the
    /// mark, goes forward one frame at a time, and a Rewind can only take it back.
    sent_next: [u64; 3],
    /// The server's committed mark per class. Below `sent_next`, an Ack is on its way.
    acked: [u64; 3],
    /// Whether a frame of the class has gone since the session became active.
    sent_since: [bool; 3],
    /// The log's next sequence at the Welcome. What is below it is a backlog, and goes at once.
    catch_up_to: [u64; 3],
    /// `send_now` was called, and something it covers may still be unsent.
    send_all: bool,
    /// Where the upload cursor of each class stands, as a sequence number: the server's mark
    /// at the Welcome, then the end of each frame sent, or where a Rewind put it back to.
    /// Every frame states it, so the server can tell a sequence jump the device made from a
    /// frame that went missing on the way.
    cursor: [u64; 3],
    /// The RFC 9266 tls-exporter value of the connection the session is on, which its Auth
    /// signs.
    binding: [u8; 32],
    /// The monotonic time the Hello went out, which starts the round trip a server anchor's
    /// quality is measured by.
    hello_at_ms: u64,
    /// The server's wall clock from the Welcome of this authenticated session, until the
    /// shell takes it as an anchor.
    server_time: Option<u64>,
    /// A failed read met by a poll that had frames to return: the next poll returns it.
    fault: Option<StorageError>,
    /// The protocol versions the server said it speaks, in this session's Welcome or
    /// UpdateRequired.
    server_versions: Vec<u32>,
    /// How many messages open sessions have skipped.
    skipped: u64,
}

/// What this build can read, for the Hello.
fn capabilities() -> Capabilities {
    let mut compressions = vec![Compression::None as u32];
    if cfg!(feature = "zstd") {
        compressions.push(Compression::Zstd as u32);
    }
    Capabilities {
        compressions,
        block_versions: vec![u32::from(BLOCK_VERSION)],
    }
}

/// The uncertainty of a server anchor whose round trip took `rtt_ms`, on a log2 scale:
/// `ceil(log2(rtt_ms + 1))`, so 0 under 1 ms and 10 for about a second.
pub fn anchor_quality(rtt_ms: u64) -> u8 {
    (u64::BITS - rtt_ms.leading_zeros()) as u8
}

/// The trust store's version as messages state it, in 32 bits. One past them is stated as the
/// highest, which nothing offered can be newer than.
pub(crate) fn stated_version(trust: &TrustStore) -> u32 {
    u32::try_from(trust.version).unwrap_or(u32::MAX)
}

impl<G: Signer> Session<G> {
    pub fn new(cfg: SessionConfig, signer: G, trust: TrustStore) -> Self {
        Self {
            cfg,
            signer,
            trust,
            phase: Phase::Disconnected,
            state: DeviceState::Unclaimed,
            credit: [0; 3],
            sent_next: [0; 3],
            acked: [0; 3],
            sent_since: [false; 3],
            catch_up_to: [0; 3],
            send_all: false,
            cursor: [0; 3],
            binding: [0; 32],
            hello_at_ms: 0,
            server_time: None,
            fault: None,
            server_versions: Vec::new(),
            skipped: 0,
        }
    }

    /// After the shell's `TrustAnchor` accepted a new store.
    pub fn set_trust(&mut self, trust: TrustStore) {
        self.trust = trust;
    }

    /// The Hello's version of `kind` from now on. Trust is ignored: it follows `set_trust`.
    pub fn set_running(&mut self, kind: ArtifactKind, version: u32) {
        match kind {
            ArtifactKind::Configuration => self.cfg.config_version = version,
            ArtifactKind::Tables => self.cfg.table_version = version,
            ArtifactKind::Firmware => self.cfg.firmware_version = version,
            ArtifactKind::Trust => {}
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// The state the server reported in its Welcome, for display. It does not gate
    /// uploads: the server withholds credit from a device it will not accept data from.
    pub fn state(&self) -> DeviceState {
        self.state
    }

    /// The protocol versions the server of this session speaks; empty until the session is open.
    pub fn server_versions(&self) -> &[u32] {
        &self.server_versions
    }

    /// How many messages this device has skipped in open sessions, because it does not know
    /// them or they do not belong there. A newer server's are expected; a count that goes up
    /// with a server of the same version is a fault to look for.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// Skip a message in an open session.
    fn skip(&mut self) -> Result<Vec<Envelope>, SessionError> {
        self.skipped = self.skipped.saturating_add(1);
        Ok(Vec::new())
    }

    /// The transport is up. `binding` is the RFC 9266 tls-exporter value of its TLS session,
    /// and `now_ms` the monotonic time the Hello is sent. Returns the Hello to send.
    pub fn on_connected<S: Storage>(
        &mut self,
        log: &DurableLog<S>,
        binding: [u8; 32],
        now_ms: u64,
    ) -> Result<Envelope, StorageError> {
        self.binding = binding;
        self.hello_at_ms = now_ms;
        self.server_time = None;
        self.phase = Phase::AwaitChallenge;
        self.credit = [0; 3];
        self.server_versions.clear();
        let mut cursors = Vec::with_capacity(3);
        for class in Class::ALL {
            cursors.push(Cursor {
                class: class as u32,
                first_retained_seq: log.first_retained_seq(class)?,
                next_seq: log.next_seq(class),
            });
        }
        Ok(Envelope::of(Body::Hello(Hello {
            protocol_versions: vec![PROTOCOL_VERSION],
            device_id: self.cfg.device_id.to_vec(),
            epoch: log.epoch().map(|e| e.to_vec()).unwrap_or_default(),
            cursors,
            firmware_version: self.cfg.firmware_version,
            config_version: self.cfg.config_version,
            table_version: self.cfg.table_version,
            trust_version: stated_version(&self.trust),
            hardware_id: self.cfg.hardware_id.clone(),
            capabilities: Some(capabilities()),
        })))
    }

    pub fn on_disconnected(&mut self) {
        self.phase = Phase::Disconnected;
        self.credit = [0; 3];
        self.server_time = None;
        self.server_versions.clear();
    }

    /// The server's time from the Welcome of this authenticated session, as an anchor, once.
    /// Call right after `on_message`, with the monotonic time the message arrived: any wait in
    /// between would count as clock error. Hand the anchor to the recorder.
    pub fn take_anchor(&mut self, now_ms: u64) -> Option<TimeAnchor> {
        let utc_ms = self.server_time.take()?;
        Some(TimeAnchor {
            mono_ms: now_ms,
            utc_ms,
            source: AnchorSource::Server,
            quality: anchor_quality(now_ms.saturating_sub(self.hello_at_ms)),
            valid: true,
            leap: Leap::None,
        })
    }

    pub fn on_message<S: Storage>(
        &mut self,
        msg: Envelope,
        log: &mut DurableLog<S>,
    ) -> Result<Vec<Envelope>, SessionError> {
        let Some(body) = msg.body else {
            // A message kind added after this build. Once the session is open it is skipped,
            // so a newer server can speak to older devices.
            return if self.phase.is_open() {
                self.skip()
            } else {
                Err(SessionError::Unexpected)
            };
        };
        match (self.phase, body) {
            (Phase::AwaitChallenge, Body::Challenge(challenge)) => {
                // A fixed size, so that this is not a service that signs anything it is sent.
                let nonce: [u8; 32] = challenge
                    .nonce
                    .as_slice()
                    .try_into()
                    .map_err(|_| SessionError::BadChallenge)?;
                // The server proves, for this channel, a key our release keys certified;
                // until it has, this device signs nothing and believes nothing.
                verify_identity(
                    &self.trust,
                    &challenge.identity_cert,
                    &challenge.identity_sig,
                    &Challenged {
                        binding: &self.binding,
                        nonce: &nonce,
                        device_id: &self.cfg.device_id,
                        hostname: &self.cfg.hostname,
                        hardware_id: &self.cfg.hardware_id,
                    },
                )
                .map_err(|_| SessionError::BadIdentity)?;
                let message = auth_message(
                    &nonce,
                    &self.cfg.device_id,
                    &self.cfg.hostname,
                    &self.binding,
                );
                let signature = self.signer.sign(&message).to_vec();
                self.phase = Phase::AwaitWelcome;
                Ok(vec![Envelope::of(Body::Auth(Auth { signature }))])
            }
            (Phase::AwaitWelcome, Body::Welcome(welcome)) => {
                // Nothing in a Welcome is believed until its check matches. One flipped bit in
                // a mark can stay inside every bound below and still trim a record no backup
                // holds, and a flipped epoch would throw away the marks altogether.
                if !welcome.is_intact() {
                    return Err(SessionError::BadCheck);
                }
                if welcome.protocol_version != PROTOCOL_VERSION {
                    return Err(SessionError::BadWelcome);
                }
                let epoch: [u8; 16] = welcome
                    .epoch
                    .as_slice()
                    .try_into()
                    .map_err(|_| SessionError::BadWelcome)?;
                if log.epoch() == Some(epoch) {
                    // Same epoch: the server's marks must describe this log. If they describe
                    // another device's history, skipping to them would discard our own.
                    for mark in &welcome.marks {
                        // A class added after this build: nothing of ours to compare.
                        let Some(class) = Class::from_u32(mark.class) else {
                            continue;
                        };
                        if mark.backed_up_next > mark.committed_next {
                            return Err(SessionError::BadWelcome);
                        }
                        if mark.committed_next == 0 {
                            continue;
                        }
                        // A mark above zero without a chain cannot be checked, and an
                        // unchecked mark must never be trimmed against.
                        let chain = ChainHash::try_from(mark.chain.as_slice())
                            .map_err(|_| SessionError::BadWelcome)?;
                        if log.lineage(class, mark.committed_next, &chain)? == Lineage::Diverged {
                            return Ok(vec![Envelope::of(Body::Resync(Resync {}))]);
                        }
                    }
                    for class in Class::ALL {
                        let mark = welcome.marks.iter().find(|m| m.class == class as u32);
                        let (committed, backed_up) =
                            mark.map_or((0, 0), |m| (m.committed_next, m.backed_up_next));
                        log.ack(class, committed, backed_up)?;
                        log.rewind(class, committed)?;
                        self.sent_next[class.index()] = committed;
                        self.cursor[class.index()] = committed;
                    }
                } else {
                    log.set_epoch(epoch)?;
                    self.sent_next = [0; 3];
                    self.cursor = [0; 3];
                }
                self.acked = self.sent_next;
                self.sent_since = [false; 3];
                self.catch_up_to = Class::ALL.map(|class| log.next_seq(class));
                // Everything unsent is a backlog now, so nothing is left for it to do.
                self.send_all = false;
                // A state added after this build: the one that uploads nothing.
                self.state = DeviceState::try_from(welcome.state).unwrap_or(DeviceState::Hold);
                // Zero is a server with no clock to offer.
                self.server_time = (welcome.server_time_ms != 0).then_some(welcome.server_time_ms);
                self.server_versions = welcome.protocol_versions;
                self.phase = Phase::Active;
                Ok(Vec::new())
            }
            // The server has proved who it is, so its word that this build is too old, or too
            // new, is believed. An Offer follows, which the control lane takes.
            (Phase::AwaitWelcome, Body::UpdateRequired(update)) => {
                self.server_versions = update.protocol_versions;
                self.phase = Phase::UpdateOnly;
                Ok(Vec::new())
            }
            // Sent by the server alongside a Welcome that was answered with a Resync: its
            // Credits, Acks and Offer. The Offer that follows the next Welcome replaces it.
            // A Chunk answers a Fetch, which no session sends before it is active.
            (Phase::AwaitWelcome, Body::Credit(_) | Body::Ack(_) | Body::Offer(_)) => {
                Ok(Vec::new())
            }
            // In an active session a message about a class this build does not know is
            // skipped, for the same reason as an unknown message kind.
            (Phase::Active, Body::Ack(ack)) => {
                // Checked before anything else, the class included: the bounds below hold a
                // lying server to what it was sent, but a backup mark raised by one flipped
                // bit can stay inside them and trim a record no backup holds.
                if !ack.is_intact() {
                    return Err(SessionError::BadCheck);
                }
                let Some(class) = Class::from_u32(ack.class) else {
                    return self.skip();
                };
                if ack.backed_up_next > ack.committed_next
                    || ack.committed_next > self.sent_next[class.index()]
                {
                    return Err(SessionError::BadAck);
                }
                log.ack(class, ack.committed_next, ack.backed_up_next)?;
                self.acked[class.index()] = ack.committed_next;
                Ok(Vec::new())
            }
            (Phase::Active, Body::Rewind(rewind)) => {
                if !rewind.is_intact() {
                    return Err(SessionError::BadCheck);
                }
                let Some(class) = Class::from_u32(rewind.class) else {
                    return self.skip();
                };
                // A Rewind only ever asks for something again. One that points above the
                // cursor would step over records that were never sent: the next frame would
                // raise `sent_next` past them, and an Ack could then trim them unsent.
                let i = class.index();
                if rewind.from_seq > self.cursor[i] {
                    return Err(SessionError::BadRewind);
                }
                log.rewind(class, rewind.from_seq)?;
                self.cursor[i] = rewind.from_seq;
                Ok(Vec::new())
            }
            (Phase::Active, Body::Credit(credit)) => {
                let Some(class) = Class::from_u32(credit.class) else {
                    return self.skip();
                };
                let i = class.index();
                self.credit[i] =
                    self.credit[i].saturating_add(i64::try_from(credit.bytes).unwrap_or(i64::MAX));
                Ok(Vec::new())
            }
            // The control lane's: the shell routes these to `Control`.
            (Phase::Active | Phase::UpdateOnly, Body::Offer(_) | Body::Chunk(_)) => Ok(Vec::new()),
            // One only a device sends, and one that comes instead of a Welcome: skipped like a
            // kind it does not know.
            (Phase::Active, Body::Frame(_) | Body::UpdateRequired(_)) => self.skip(),
            // Nothing else belongs in an update-only session, and nothing in it is acted on.
            (Phase::UpdateOnly, _) => self.skip(),
            _ => Err(SessionError::Unexpected),
        }
    }

    /// Whatever is unsent is due: it goes in the next polls, without waiting for company.
    pub fn send_now(&mut self) {
        self.send_all = true;
    }

    /// The frames that are due and the credit allows, highest class first. Call after every
    /// received message, whenever the recorder has sealed something, and as time passes.
    ///
    /// A read that fails after frames were built does not cost those frames: they are returned,
    /// and the next poll returns the error, whatever the phase is by then. Their credit is
    /// spent and the cursor is past them, so were they dropped, no Ack could come for them, and
    /// a class out of credit would wait for one until the link went.
    pub fn poll<S: Storage>(
        &mut self,
        log: &mut DurableLog<S>,
        now_ms: u64,
    ) -> Result<Vec<Envelope>, StorageError> {
        if let Some(fault) = self.fault.take() {
            return Err(fault);
        }
        let mut out = Vec::new();
        match self.build(log, now_ms, &mut out) {
            Err(e) if out.is_empty() => Err(e),
            Err(e) => {
                self.fault = Some(e);
                Ok(out)
            }
            Ok(()) => Ok(out),
        }
    }

    /// Put the frames `poll` returns in `out`. A frame counts as sent once it is in there, and
    /// nothing in the session changes for one that is not.
    fn build<S: Storage>(
        &mut self,
        log: &mut DurableLog<S>,
        now_ms: u64,
        out: &mut Vec<Envelope>,
    ) -> Result<(), StorageError> {
        if self.phase != Phase::Active {
            return Ok(());
        }
        // An active session has one: the Welcome set it.
        let Some(epoch) = log.epoch() else {
            return Ok(());
        };
        let mut all_sent = true;
        for class in Class::ALL {
            let i = class.index();
            while let Some(plan) = plan(log.unsent(class)?, &self.cfg.limits) {
                let catching_up =
                    self.send_all || !self.sent_since[i] || self.cursor[i] < self.catch_up_to[i];
                if !plan.is_due(self.cfg.boot_id, now_ms, catching_up) {
                    break;
                }
                if out.len() >= self.cfg.max_frames_per_poll {
                    return Ok(());
                }
                // Any credit at all lets one frame go, however large: a frame bigger than the
                // whole allowance would otherwise never be sent, and would block its class for
                // good. The balance can go below zero, and the server hands the whole charge
                // back when it commits.
                if self.credit[i] <= 0 {
                    // Waiting for an Ack: what is below it waits too. With nothing in flight the
                    // server is taking nothing of this class, and the rest must not wait for that.
                    if self.sent_next[i] > self.acked[i] {
                        return Ok(());
                    }
                    all_sent = false;
                    break;
                }
                let signing = Signing {
                    device_id: self.cfg.device_id,
                    epoch,
                    compression: self.cfg.compression,
                    signer: &self.signer,
                };
                let Some(built) = framer::next(log, class, &self.cfg.limits, &signing)? else {
                    break;
                };
                let charge = i64::try_from(frame_charge(built.signed.len())).unwrap_or(i64::MAX);
                self.credit[i] = self.credit[i].saturating_sub(charge);
                let cursor_seq = core::mem::replace(&mut self.cursor[i], built.end_seq);
                self.sent_next[i] = self.sent_next[i].max(built.end_seq);
                self.sent_since[i] = true;
                let marked = log.mark_sent(class, built.end_seq);
                let frame = Frame {
                    class: class as u32,
                    first_seq: built.first_seq,
                    end_seq: built.end_seq,
                    cursor_seq: Some(cursor_seq),
                    chain_after: built.chain_after.to_vec(),
                    frame: built.signed,
                    check: Vec::new(),
                };
                out.push(Envelope::of(Body::Frame(frame.with_check())));
                marked?;
            }
            // What is behind a loss that no gap declares yet goes in a later poll.
            all_sent &= !log.is_held(class);
        }
        if all_sent {
            self.send_all = false;
        }
        Ok(())
    }
}
