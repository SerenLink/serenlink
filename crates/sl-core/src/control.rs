//! The device's half of the control lane (spec 4.5): which offered artifacts to take, fetching
//! them one chunk at a time, checking what arrived, and the reports the server is owed.
//!
//! `Control` sits beside `Session`, not inside it: the shell routes `Offer` and `Chunk` here
//! while the session is open (`Active` or `UpdateOnly`) and sends what `poll` returns after `Session::poll`, so data
//! frames go first in each round and one `Fetch` in flight bounds what the lane costs them.
//!
//! Of the four kinds, only the trust store is applied here (through `TrustAnchor::offer`); the
//! rest go to the shell's `ArtifactSink`. Versions only go up: an offer that is not newer than
//! what the device runs is refused `NotNewer`, so a rollback is a re-publish under a newer
//! version. A device's factory configuration is version 0.
//!
//! Freshness is judged by trusted time as it is at that moment: `now_utc_ms` below is always
//! UTC now by the device's own valid GNSS anchor, `None` before the first, and never the
//! server's. It is passed in and not kept, since an anchor may come, or a `fresh_until` pass,
//! long after the `Offer`. With `None`, freshness is not checked.
//!
//! An apply the sink defers is finished in two steps, so that nothing is reported before it is
//! true: `begin_activation` says whether the shell may make the artifact active, and
//! `finish_activation` takes what came of it. Firmware that restarts the device to become active
//! has no second step in the same boot: `report_applied` and `report_failed` are for after it.
//!
//! What failed is not fetched again in the session, except in an update-only one, where the update
//! is all the device can do: there `retry_failed` tries it again after a delay that grows.
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};
use sl_proto::artifact::{ArtifactKind, MAX_CHUNK, Outcome, Reason};
use sl_proto::manifest::{MAX_MANIFEST_BYTES, Manifest};
use sl_proto::refusal::Refusal;
use sl_proto::signed::{self, Kind};
use sl_proto::trust::{MAX_TRUST_STORE_BYTES, TrustStore};
use sl_proto::wire::{Body, Chunk, Envelope, Fetch, Offer, Report};

use crate::session::stated_version;
use crate::sink::{ApplyResult, ArtifactSink};
use crate::storage::Storage;
use crate::trust::{OfferError, TrustAnchor, parse_unverified};

/// What a `Chunk` changed that the shell must act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    None,
    /// The trust anchor took a new store: the shell hands it to the session.
    TrustChanged,
    /// `kind` now runs `version`.
    Applied(ArtifactKind, u32),
}

/// The most (kind, version) refusals remembered in a session. Past it a refusal is neither
/// reported nor remembered, though the manifest is still not fetched: a byzantine server can
/// offer endlessly many bad manifests, and the device's memory must not grow with them.
pub const MAX_REFUSED: usize = 32;

/// How long an update-only session waits, after an update failed, before it tries it again. Each
/// further failure of the same (kind, version) doubles the wait, up to `RETRY_MAX_MS`.
pub const RETRY_FIRST_MS: u64 = 5 * 60 * 1000;
/// The longest wait: each try may fetch a whole artifact, over a link that may be metered.
pub const RETRY_MAX_MS: u64 = 24 * 60 * 60 * 1000;

/// The failures of one (kind, version) this session.
#[derive(Default)]
struct Failures {
    count: u32,
    /// When it may be fetched again, on the device's monotonic clock; `None` until the next
    /// `retry_failed` sets it.
    again_ms: Option<u64>,
}

impl Failures {
    fn delay_ms(&self) -> u64 {
        let doublings = self.count.saturating_sub(1).min(32);
        (RETRY_FIRST_MS << doublings).min(RETRY_MAX_MS)
    }
}

/// A manifest that verified, and the bytes it verified as: what it is judged again by when the
/// trust store changes.
struct Verified {
    m: Manifest,
    signed: Vec<u8>,
}

/// An apply the sink deferred: its body is verified and in the sink's slot for its kind.
struct Deferred {
    held: Verified,
    /// `begin_activation` let the shell go ahead, and the result has not come.
    permitted: bool,
}

/// The download under way: one at a time, across all kinds.
struct Download {
    m: Manifest,
    /// The offset the next `Fetch` asks for; every byte below it is in the sink.
    next: u64,
    /// The body already failed its hash once and was fetched again from 0.
    mismatched: bool,
}

pub struct Control {
    hardware_id: String,
    /// By `ArtifactKind::index`; Trust's entry is unused (the trust store knows its version).
    running: [u32; 4],
    /// The last `Offer` as it arrived, and the trust store it was last judged against: judged
    /// again when the store changes, or when a trust store it holds fails.
    offer: Option<Offer>,
    store: Option<TrustStore>,
    /// The protocol versions the server speaks, as of the last `Offer`.
    server_versions: Vec<u32>,
    /// The current offer, by kind, with every manifest already verified.
    offered: [Option<Verified>; 4],
    current: Option<Download>,
    /// The (kind, version) of the `Fetch` not yet answered. It outlives a withdrawn download:
    /// the server allows one `Fetch` outstanding, so nothing is fetched until its `Chunk`
    /// arrives, even when that `Chunk` is no longer wanted.
    in_flight: Option<(u32, u32)>,
    /// (kind, version) already reported refused this session, so each is reported once; at
    /// most `MAX_REFUSED` of them.
    refused: BTreeSet<(ArtifactKind, u32)>,
    /// Failed this session, or a trust store refused once read: not fetched again until the
    /// next one, or until `retry_failed` takes it out.
    failed: BTreeSet<(ArtifactKind, u32)>,
    /// What `retry_failed` tries again. A refused trust store is not here: the same bytes would
    /// be refused again.
    retries: BTreeMap<(ArtifactKind, u32), Failures>,
    /// The server answered an empty `Chunk`: no longer offered, until the next `Offer` says.
    gone: BTreeSet<(ArtifactKind, u32)>,
    /// Verified and held by the sink, waiting on the device's own gates or being made active.
    /// Kept across sessions: the shell may apply one long after the link dropped.
    deferred: Vec<Deferred>,
    reports: Vec<Report>,
    /// Offered manifests that named nothing to report.
    skipped: u64,
}

fn report(kind: ArtifactKind, version: u32, outcome: Outcome, reason: u32) -> Report {
    Report {
        kind: kind as u32,
        version,
        outcome: outcome as u32,
        reason,
    }
}

fn applied(kind: ArtifactKind, version: u32) -> Report {
    report(kind, version, Outcome::Applied, Reason::None as u32)
}

/// Whether a trust store still to come could turn this refusal: its new keys may be the ones that
/// signed, or its thresholds others.
fn may_yet_verify(refusal: Refusal) -> bool {
    matches!(
        refusal,
        Refusal::BadSignature | Refusal::ThresholdNotMet | Refusal::UnknownAlgorithm
    )
}

/// Whether `m` is past its `fresh_until`: `Manifest::open`'s rule, for one already verified.
fn is_stale(m: &Manifest, now_utc_ms: Option<u64>) -> bool {
    matches!((now_utc_ms, m.fresh_until_ms), (Some(now), Some(fresh)) if now > fresh)
}

/// What a signed manifest says, not believed: only to tell which (kind, version) it is about.
fn read_unverified(signed: &[u8]) -> Result<Manifest, Refusal> {
    let payload = signed::payload_unverified(signed, Kind::ReleaseManifest, MAX_MANIFEST_BYTES)?;
    Manifest::from_payload(&payload)
}

impl Control {
    /// `running[k.index()]` for Configuration, Tables, Firmware; Trust's entry is ignored
    /// (the trust store's own version is used).
    pub fn new(hardware_id: String, running: [u32; 4]) -> Self {
        Self {
            hardware_id,
            running,
            offer: None,
            store: None,
            server_versions: Vec::new(),
            offered: Default::default(),
            current: None,
            in_flight: None,
            refused: BTreeSet::new(),
            failed: BTreeSet::new(),
            retries: BTreeMap::new(),
            gone: BTreeSet::new(),
            deferred: Vec::new(),
            reports: Vec::new(),
            skipped: 0,
        }
    }

    pub fn running(&self, kind: ArtifactKind, trust: &TrustStore) -> u32 {
        match kind {
            ArtifactKind::Trust => stated_version(trust),
            k => self.running[k.index()],
        }
    }

    /// How many offered manifests could not be read, or were of a kind this build does not know.
    /// They name nothing a report could be about.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// The session ended. The sink keeps its partial, so the next session resumes it; what was
    /// refused or failed is tried afresh, with no delay and its failures forgotten, and queued
    /// reports wait for the next `poll`.
    pub fn on_disconnected(&mut self) {
        self.offer = None;
        self.store = None;
        self.offered = Default::default();
        self.current = None;
        self.in_flight = None;
        self.refused.clear();
        self.failed.clear();
        self.retries.clear();
        self.gone.clear();
    }

    /// Replace what is offered. A manifest is believed only once it verifies; a refusal is
    /// reported once per (kind, version) per session, so a server that keeps offering the same
    /// bad manifest hears about it once.
    ///
    /// `server_versions` are the protocol versions this server speaks.
    pub fn on_offer(
        &mut self,
        offer: Offer,
        trust: &TrustStore,
        server_versions: &[u32],
        now_utc_ms: Option<u64>,
    ) {
        self.gone.clear();
        for signed in &offer.signed {
            self.skipped += u64::from(read_unverified(signed).is_err());
        }
        self.offer = Some(offer);
        self.store = Some(trust.clone());
        self.server_versions = server_versions.to_vec();
        self.judge(now_utc_ms);
    }

    /// Judge again if something offered or waiting has gone stale since it was judged. It is
    /// then refused as in any `judge`, which ends its download. The sink keeps the partial, as
    /// of any withdrawn download, until the next `begin` of its kind.
    fn recheck_freshness(&mut self, now_utc_ms: Option<u64>) {
        let waiting = self.deferred.iter().filter(|d| !d.permitted);
        let offered = self.offered.iter().flatten();
        let mut held = offered.chain(waiting.map(|d| &d.held));
        if held.any(|v| is_stale(&v.m, now_utc_ms)) {
            self.judge(now_utc_ms);
        }
    }

    /// The manifest in `signed`, if this device may install it.
    fn verify(
        &self,
        signed: &[u8],
        trust: &TrustStore,
        now_utc_ms: Option<u64>,
    ) -> Result<Manifest, Refusal> {
        let m = Manifest::open(signed, trust, &self.hardware_id, None, now_utc_ms)?;
        if m.kind == ArtifactKind::Firmware
            && !m
                .protocol_versions
                .iter()
                .any(|v| self.server_versions.contains(v))
        {
            // It could never reach this server again.
            return Err(Refusal::Unsupported);
        }
        Ok(m)
    }

    /// A newer trust store this offer holds, that verifies, has not failed this session and
    /// was not withdrawn (an empty `Chunk`): it may carry the key that signs the rest (amended
    /// in the final review).
    fn pending_trust(&self, offer: &Offer, trust: &TrustStore, now_utc_ms: Option<u64>) -> bool {
        offer.signed.iter().any(|signed| {
            read_unverified(signed).is_ok_and(|m| {
                let at = (ArtifactKind::Trust, m.version);
                m.kind == ArtifactKind::Trust
                    && m.version > stated_version(trust)
                    && !self.failed.contains(&at)
                    && !self.gone.contains(&at)
            }) && self.verify(signed, trust, now_utc_ms).is_ok()
        })
    }

    /// Judge the kept offer against the kept store. While it holds a pending trust store, a
    /// manifest of another kind whose signatures do not verify is neither refused nor
    /// fetched: it is judged again once that store is applied, refused or failed. A manifest
    /// that cannot be read, or of a kind this device does not know, is skipped without a
    /// report, for a newer server's sake. Deferred applies that no longer verify are dropped
    /// and refused, but for one the shell may be making active.
    fn judge(&mut self, now_utc_ms: Option<u64>) {
        let (Some(offer), Some(trust)) = (self.offer.take(), self.store.take()) else {
            return;
        };
        let pending = self.pending_trust(&offer, &trust, now_utc_ms);
        let mut offered: [Option<Verified>; 4] = Default::default();
        for signed in &offer.signed {
            let Ok(stated) = read_unverified(signed) else {
                continue;
            };
            let (kind, version) = (stated.kind, stated.version);
            let running = self.running(kind, &trust);
            // The version the device runs is skipped before its signature: the store may since
            // have dropped the key that signed it, and nothing is fetched either way. So is one
            // being made active, which may run by now.
            if version == running || self.is_permitted(kind, version) {
                continue;
            }
            let m = match self.verify(signed, &trust, now_utc_ms) {
                Ok(m) => m,
                Err(refusal) => {
                    let held_back =
                        pending && may_yet_verify(refusal) && kind != ArtifactKind::Trust;
                    // One that failed was reported so, and time passing is no news of it.
                    let told = refusal == Refusal::Stale && self.failed.contains(&(kind, version));
                    if !held_back && !told {
                        self.refuse(kind, version, refusal);
                    }
                    continue;
                }
            };
            if self.failed.contains(&(kind, version)) || self.is_deferred(kind, version) {
                continue;
            }
            if version < running {
                self.refuse(kind, version, Refusal::NotNewer);
                continue;
            }
            // Two of one kind in one offer: the newer is the one worth having.
            let slot = &mut offered[kind.index()];
            if slot.as_ref().is_none_or(|held| held.m.version < version) {
                *slot = Some(Verified {
                    m,
                    signed: signed.clone(),
                });
            }
        }
        // A deferred apply is believed only while it still verifies.
        let mut kept = Vec::new();
        for d in core::mem::take(&mut self.deferred) {
            if d.permitted {
                kept.push(d);
                continue;
            }
            match self.verify(&d.held.signed, &trust, now_utc_ms) {
                Ok(_) => kept.push(d),
                Err(refusal) => self.refuse_deferred(d.held.m.kind, d.held.m.version, refusal),
            }
        }
        self.deferred = kept;
        self.offered = offered;
        if let Some(d) = &self.current
            // The whole manifest, not just (kind, version): one of other bytes under the same
            // version restarts the download, since the sink's partial is of the old ones.
            && (self.offered[d.m.kind.index()].as_ref().map(|o| &o.m) != Some(&d.m)
                // A pending trust store goes first, so what it revokes is never applied; the
                // sink keeps the partial, and the download resumes from it afterwards.
                || (pending && d.m.kind != ArtifactKind::Trust))
        {
            // Withdrawn: its Fetch stays in flight, and the Chunk answering it is ignored,
            // being no longer current.
            self.drop_download();
        }
        self.offer = Some(offer);
        self.store = Some(trust);
    }

    /// The trust store changed or a trust download ended without one: judge the kept offer
    /// again, against `trust`.
    fn rejudge(&mut self, trust: Option<&TrustStore>, now_utc_ms: Option<u64>) {
        if let Some(trust) = trust {
            self.store = Some(trust.clone());
        }
        self.judge(now_utc_ms);
    }

    fn refuse(&mut self, kind: ArtifactKind, version: u32, refusal: Refusal) {
        if self.refused.len() >= MAX_REFUSED || self.refused.contains(&(kind, version)) {
            return;
        }
        self.refused.insert((kind, version));
        let code = refusal.code().into();
        self.reports
            .push(report(kind, version, Outcome::Refused, code));
    }

    /// Refuse a deferred apply that was dropped. Always reported, past `MAX_REFUSED` too: the
    /// shell held it, and the server must learn it will not run. The cap bounds what is
    /// remembered, not this.
    fn refuse_deferred(&mut self, kind: ArtifactKind, version: u32, refusal: Refusal) {
        if self.refused.contains(&(kind, version)) {
            return;
        }
        if self.refused.len() < MAX_REFUSED {
            self.refused.insert((kind, version));
        }
        let code = refusal.code().into();
        self.reports
            .push(report(kind, version, Outcome::Refused, code));
    }

    /// (kind, version) failed: it is not fetched again before `retry_failed` allows it.
    fn note_failure(&mut self, kind: ArtifactKind, version: u32) {
        self.failed.insert((kind, version));
        let failures = self.retries.entry((kind, version)).or_default();
        failures.count = failures.count.saturating_add(1);
        failures.again_ms = None;
    }

    /// For an update-only session, before each `poll`: what failed may be fetched again once its
    /// delay has passed (spec 4.5). The delay runs from the first call after the failure, by
    /// `now_ms`, the device's monotonic clock.
    pub fn retry_failed(&mut self, now_ms: u64, now_utc_ms: Option<u64>) {
        let mut due = false;
        for (at, failures) in &mut self.retries {
            if !self.failed.contains(at) {
                continue;
            }
            let again_ms = *failures
                .again_ms
                .get_or_insert(now_ms.saturating_add(failures.delay_ms()));
            if now_ms >= again_ms {
                self.failed.remove(at);
                due = true;
            }
        }
        if due {
            self.judge(now_utc_ms);
        }
    }

    /// Queue a `Failed` report and stop fetching (kind, version), as `note_failure` says. A
    /// trust store that fails frees what waited on it.
    fn fail(&mut self, kind: ArtifactKind, version: u32, reason: Reason, now_utc_ms: Option<u64>) {
        self.note_failure(kind, version);
        self.reports
            .push(report(kind, version, Outcome::Failed, reason as u32));
        if kind == ArtifactKind::Trust {
            self.rejudge(None, now_utc_ms);
        }
    }

    /// End the current download; the `failed` and `gone` sets, or the offer, say whether it
    /// starts again. A `Fetch` in flight stays so until answered.
    fn drop_download(&mut self) {
        self.current = None;
    }

    /// Queued reports, then at most one `Fetch`: nothing is fetched while one is unanswered, and
    /// the next download is the first offered kind in `FETCH_ORDER`. What has gone stale is
    /// refused first (spec 4.5, "Freshness").
    pub fn poll<K: ArtifactSink>(
        &mut self,
        sink: &mut K,
        now_utc_ms: Option<u64>,
    ) -> Vec<Envelope> {
        self.recheck_freshness(now_utc_ms);
        let mut out: Vec<Envelope> = self
            .reports
            .drain(..)
            .map(|r| Envelope::of(Body::Report(r)))
            .collect();
        if self.in_flight.is_some() {
            return out;
        }
        if self.current.is_none() {
            self.start(sink, now_utc_ms);
        }
        // `start` may have queued a storage failure.
        out.extend(
            self.reports
                .drain(..)
                .map(|r| Envelope::of(Body::Report(r))),
        );
        if let Some(d) = &self.current {
            out.push(Envelope::of(Body::Fetch(Fetch {
                kind: d.m.kind as u32,
                version: d.m.version,
                offset: d.next,
            })));
            self.in_flight = Some((d.m.kind as u32, d.m.version));
        }
        out
    }

    /// Start the first download the offer allows, resuming the sink's partial when it is of
    /// the same version. A partial already whole resumes at its last byte: `Fetch.offset` is
    /// always below the size, and that byte arriving completes it and runs the check.
    fn start<K: ArtifactSink>(&mut self, sink: &mut K, now_utc_ms: Option<u64>) {
        for kind in ArtifactKind::FETCH_ORDER {
            let Some(m) = self.offered[kind.index()].as_ref().map(|o| o.m.clone()) else {
                continue;
            };
            // A deferred apply owns the sink's slot for its kind until its result comes:
            // beginning another download would discard its body.
            if self.deferred.iter().any(|d| d.held.m.kind == kind) {
                continue;
            }
            if self.gone.contains(&(kind, m.version)) || self.failed.contains(&(kind, m.version)) {
                continue;
            }
            let next = match sink.progress(kind) {
                Some((version, held)) if version == m.version && held <= m.size => {
                    held.min(m.size - 1)
                }
                _ => {
                    if sink.begin(&m).is_err() {
                        self.fail(kind, m.version, Reason::Storage, now_utc_ms);
                        continue;
                    }
                    0
                }
            };
            self.current = Some(Download {
                m,
                next,
                mismatched: false,
            });
            return;
        }
    }

    /// The answer to the `Fetch` in flight. Any chunk of the (kind, version) in flight answers it;
    /// only one of the current download is used. A chunk at the wrong offset, longer than
    /// `MAX_CHUNK` or past the size is dropped and the next `poll` asks again; the body is believed
    /// only once all of it has been read back from the sink and its hash matches the manifest. One
    /// gone stale meanwhile is refused and its chunk ignored, so what is applied here is fresh now.
    pub fn on_chunk<K: ArtifactSink, S: Storage>(
        &mut self,
        chunk: Chunk,
        sink: &mut K,
        anchor: &mut TrustAnchor,
        storage: &mut S,
        now_utc_ms: Option<u64>,
    ) -> Event {
        if self.in_flight != Some((chunk.kind, chunk.version)) {
            return Event::None;
        }
        self.in_flight = None;
        self.recheck_freshness(now_utc_ms);
        // In flight implies current or withdrawn: `poll` starts a download only with nothing
        // in flight, so a current download is always the one fetched.
        let Some(d) = &mut self.current else {
            return Event::None;
        };
        let (kind, version) = (d.m.kind, d.m.version);
        if chunk.bytes.is_empty() {
            self.gone.insert((kind, version));
            self.drop_download();
            // A withdrawn trust store no longer holds back the refusals that waited on it.
            if kind == ArtifactKind::Trust {
                self.rejudge(None, now_utc_ms);
            }
            return Event::None;
        }
        let len = chunk.bytes.len() as u64;
        if chunk.offset != d.next
            || chunk.bytes.len() > MAX_CHUNK
            || chunk
                .offset
                .checked_add(len)
                .is_none_or(|end| end > d.m.size)
        {
            return Event::None;
        }
        if sink.write(kind, chunk.offset, &chunk.bytes).is_err() {
            self.drop_download();
            self.fail(kind, version, Reason::Storage, now_utc_ms);
            return Event::None;
        }
        d.next += len;
        if d.next < d.m.size {
            return Event::None;
        }
        match body_hash(sink, kind, d.m.size) {
            None => {
                self.drop_download();
                self.fail(kind, version, Reason::Storage, now_utc_ms);
                Event::None
            }
            Some(sha) if sha == d.m.sha256 => {
                // The download is over whatever `complete` decides; the offer no longer holds it.
                self.drop_download();
                match self.offered[kind.index()].take() {
                    Some(done) => self.complete(done, sink, anchor, storage, now_utc_ms),
                    // Not reached: `judge` drops a download the offer does not hold.
                    None => Event::None,
                }
            }
            Some(_) if !d.mismatched => {
                d.mismatched = true;
                d.next = 0;
                if sink.begin(&d.m).is_err() {
                    self.drop_download();
                    self.fail(kind, version, Reason::Storage, now_utc_ms);
                }
                Event::None
            }
            Some(_) => {
                self.drop_download();
                self.fail(kind, version, Reason::Hash, now_utc_ms);
                Event::None
            }
        }
    }

    /// The first of the two steps of a deferred apply: its gates have opened, and the shell asks
    /// whether it may make (`kind`, `version`) active. It does so only if `true` comes back, and
    /// then gives the result to `finish_activation`. Nothing is reported as applied here, and what
    /// runs stays as it was: the power may go before the artifact is active.
    ///
    /// `false` means the shell must make nothing active: this is not a deferred apply, which is
    /// ignored, or it is one that is no longer to be applied, which is dropped. One gone stale
    /// while it waited is refused as `Stale`, and one older than what now runs as `NotNewer`; what
    /// already runs is dropped without a report.
    ///
    /// The permission is the last check: until the result comes, neither time passing nor a new
    /// trust store turns it into a refusal, since the artifact may be active by then. It outlives
    /// a dropped link, and a reboot forgets it with the deferral. A shell that put the activation
    /// off asks again, and is judged afresh.
    #[must_use = "the artifact may be made active only if this is true"]
    pub fn begin_activation(
        &mut self,
        kind: ArtifactKind,
        version: u32,
        now_utc_ms: Option<u64>,
    ) -> bool {
        if let Some(at) = self.deferred_at(kind, version)
            && core::mem::take(&mut self.deferred[at].permitted)
        {
            // Asked again: what changed under the old permission is judged now.
            self.judge(now_utc_ms);
        }
        let Some(at) = self.deferred_at(kind, version) else {
            return false;
        };
        let running = self.running[kind.index()];
        if version > running && !is_stale(&self.deferred[at].held.m, now_utc_ms) {
            self.deferred[at].permitted = true;
            return true;
        }
        self.deferred.remove(at);
        if version > running {
            self.refuse_deferred(kind, version, Refusal::Stale);
        } else if version < running {
            self.refuse_deferred(kind, version, Refusal::NotNewer);
        }
        false
    }

    /// The second step: what came of the activation `begin_activation` allowed. `Ok` once the
    /// artifact is active: it raises what runs and queues the `Applied` report. `Err` if it could
    /// not be made active: it queues a `Failed` report, what runs stays as it was, and (kind,
    /// version) is not fetched again before `retry_failed` allows it. The report waits for the
    /// next `poll`, which may be in a later session. `Session::set_running` must then be given
    /// what `running` says, as `Device` does.
    ///
    /// Without a permission the result is not taken: `false` comes back, nothing is reported,
    /// what runs stays as it was, and a deferred apply goes on waiting. So a shell that finds
    /// it cannot activate one, its body lost say, asks first and then says that it failed.
    ///
    /// What runs never goes down. If something newer was reported applied since the permission,
    /// `Ok` is reported and what runs stays the newer. Something newer offered since is fetched
    /// after the result, whichever it is; anything offered that is no newer than what now runs is
    /// not fetched.
    #[must_use = "false means that the result was not taken"]
    pub fn finish_activation(
        &mut self,
        kind: ArtifactKind,
        version: u32,
        result: Result<(), Reason>,
    ) -> bool {
        let Some(at) = self
            .deferred_at(kind, version)
            .filter(|at| self.deferred[*at].permitted)
        else {
            return false;
        };
        self.deferred.remove(at);
        match result {
            Ok(()) => {
                self.raise(kind, version);
                self.reports.push(applied(kind, version));
            }
            Err(reason) => {
                self.note_failure(kind, version);
                self.reports
                    .push(report(kind, version, Outcome::Failed, reason as u32));
            }
        }
        true
    }

    fn deferred_at(&self, kind: ArtifactKind, version: u32) -> Option<usize> {
        self.deferred
            .iter()
            .position(|d| d.held.m.kind == kind && d.held.m.version == version)
    }

    /// Whether (`kind`, `version`) is a deferred apply: waiting on `begin_activation`, or on the
    /// result that `finish_activation` takes.
    pub fn is_deferred(&self, kind: ArtifactKind, version: u32) -> bool {
        self.deferred_at(kind, version).is_some()
    }

    /// Whether the shell may be making (`kind`, `version`) active now.
    fn is_permitted(&self, kind: ArtifactKind, version: u32) -> bool {
        self.deferred_at(kind, version)
            .is_some_and(|at| self.deferred[at].permitted)
    }

    /// An artifact the shell applied outside a live deferral, such as firmware that passed its
    /// probation after a reboot (`deferred` is RAM only, so `finish_activation` cannot know it).
    /// Raises what runs and queues the `Applied` report for the next `poll`. `Session::set_running`
    /// must then be given what `running` says, as `Device` does.
    pub fn report_applied(&mut self, kind: ArtifactKind, version: u32) {
        self.raise(kind, version);
        self.reports.push(applied(kind, version));
    }

    /// The failing twin of `report_applied`: an artifact the shell tried outside a live
    /// deferral and gave up on, such as firmware that failed its probation after a reboot and
    /// was rolled back (amended in the final review). Queues `Report{failed, reason}` for the
    /// next `poll`, and (kind, version) is not fetched again before `retry_failed` allows it.
    pub fn report_failed(
        &mut self,
        kind: ArtifactKind,
        version: u32,
        reason: Reason,
        now_utc_ms: Option<u64>,
    ) {
        self.fail(kind, version, reason, now_utc_ms);
    }

    /// What runs never goes down. What is offered was judged against what ran before, so any of it
    /// that is no newer than what runs now (a pin cleared back to an older version, say) is
    /// withdrawn: fetched, it would replace the newer.
    fn raise(&mut self, kind: ArtifactKind, version: u32) {
        if kind == ArtifactKind::Trust {
            return;
        }
        let running = self.running[kind.index()].max(version);
        self.running[kind.index()] = running;
        self.offered[kind.index()].take_if(|o| o.m.version <= running);
        if let Some(d) = &self.current
            && d.m.kind == kind
            && d.m.version <= running
        {
            self.drop_download();
        }
    }

    /// A verified body: offer it to the trust anchor or the sink, and act on the answer.
    fn complete<K: ArtifactSink, S: Storage>(
        &mut self,
        done: Verified,
        sink: &mut K,
        anchor: &mut TrustAnchor,
        storage: &mut S,
        now_utc_ms: Option<u64>,
    ) -> Event {
        let (kind, version) = (done.m.kind, done.m.version);
        if kind == ArtifactKind::Trust {
            return self.complete_trust(&done.m, sink, anchor, storage, now_utc_ms);
        }
        match sink.apply(&done.m) {
            ApplyResult::Applied => {
                self.raise(kind, version);
                self.reports.push(applied(kind, version));
                Event::Applied(kind, version)
            }
            ApplyResult::Deferred => {
                self.deferred.push(Deferred {
                    held: done,
                    permitted: false,
                });
                Event::None
            }
            ApplyResult::Failed => {
                self.fail(kind, version, Reason::Apply, now_utc_ms);
                Event::None
            }
        }
    }

    fn complete_trust<K: ArtifactSink, S: Storage>(
        &mut self,
        m: &Manifest,
        sink: &K,
        anchor: &mut TrustAnchor,
        storage: &mut S,
        now_utc_ms: Option<u64>,
    ) -> Event {
        let v = m.version;
        // Refusals go straight to `reports`, not through `refused`: the `failed` set below is
        // what stops the same store being fetched again.
        let refuse = |c: &mut Self, refusal: Refusal| {
            // Not fetched again this session: the same bytes would be refused again.
            c.failed.insert((ArtifactKind::Trust, v));
            c.retries.remove(&(ArtifactKind::Trust, v));
            c.reports.push(report(
                ArtifactKind::Trust,
                v,
                Outcome::Refused,
                refusal.code().into(),
            ));
            // What waited on this store is judged without it.
            c.rejudge(None, now_utc_ms);
            Event::None
        };
        let size = m.size as usize;
        // A backstop: `Manifest::open` already caps a Trust manifest's size.
        if size > MAX_TRUST_STORE_BYTES {
            return refuse(self, Refusal::TooLarge);
        }
        let mut bytes = alloc::vec![0u8; size];
        let mut at = 0;
        while at < size {
            match sink.read(ArtifactKind::Trust, at as u64, &mut bytes[at..]) {
                Ok(n) if n > 0 => at += n,
                _ => {
                    self.fail(ArtifactKind::Trust, v, Reason::Storage, now_utc_ms);
                    return Event::None;
                }
            }
        }
        // The store must be the version its manifest names, or the version the device reports
        // and the server records are not the store it holds (amended in the final review).
        // Only the version is read before the anchor checks the signatures.
        match parse_unverified(&bytes) {
            Ok(store) if store.version == u64::from(v) => {}
            Ok(_) => return refuse(self, Refusal::Malformed),
            Err(refusal) => return refuse(self, refusal),
        }
        match anchor.offer(storage, &bytes) {
            Ok(()) => {
                self.reports.push(applied(ArtifactKind::Trust, v));
                // Judge what is offered again under the new store: what it revokes is dropped,
                // what its new keys sign is taken.
                self.rejudge(Some(anchor.active()), now_utc_ms);
                Event::TrustChanged
            }
            Err(OfferError::Refused(refusal)) => refuse(self, refusal),
            Err(OfferError::Storage(_)) => {
                self.fail(ArtifactKind::Trust, v, Reason::Storage, now_utc_ms);
                Event::None
            }
        }
    }
}

/// The sha256 of the first `size` bytes of `kind`'s partial, read back 1 KiB at a time so the
/// check is of what the sink holds, not of what arrived; `None` if the sink cannot give them.
fn body_hash<K: ArtifactSink>(sink: &K, kind: ArtifactKind, size: u64) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 1024];
    let mut at = 0u64;
    while at < size {
        let want = (size - at).min(buf.len() as u64) as usize;
        let n = sink.read(kind, at, &mut buf[..want]).ok()?;
        if n == 0 {
            return None;
        }
        hasher.update(&buf[..n]);
        at += n as u64;
    }
    Some(hasher.finalize().into())
}
