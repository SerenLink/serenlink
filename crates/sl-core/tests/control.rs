mod common;

use std::collections::BTreeMap;

use common::keys::{
    self, FRESH_UNTIL_MS, HARDWARE_ID, OTHER, RELEASE, manifest, read, sign_manifest, sign_store,
    store_of, tampered,
};
use common::unreadable::Unreadable;
use sl_core::control::{Control, Event, MAX_REFUSED};
use sl_core::mem_sink::MemSink;
use sl_core::mem_storage::MemStorage;
use sl_core::sink::ArtifactSink;
use sl_core::storage::Storage as _;
use sl_core::trust::{TRUST_SLOTS, TrustAnchor};
use sl_proto::artifact::{ArtifactKind, MAX_CHUNK, Outcome, Reason};
use sl_proto::manifest::Manifest;
use sl_proto::refusal::Refusal;
use sl_proto::trust::TrustStore;
use sl_proto::wire::{Body, Chunk, Envelope, Fetch, Offer, Report};

use ArtifactKind::{Configuration, Firmware, Tables, Trust};

/// The protocol versions the server of these tests speaks.
const SPOKEN: [u32; 1] = [1];

fn control(running: [u32; 4]) -> Control {
    Control::new(HARDWARE_ID.into(), running)
}

fn said(signed: &[u8]) -> Manifest {
    read(signed).unwrap()
}

/// A device running version 1 of everything, trusting store v1.
struct Rig {
    control: Control,
    sink: MemSink,
    anchor: TrustAnchor,
    storage: MemStorage,
    bodies: BTreeMap<(u32, u32), Vec<u8>>,
    /// The device's trusted time.
    now_utc_ms: Option<u64>,
}

fn body(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

impl Rig {
    fn new() -> Self {
        let storage = MemStorage::new(1 << 16);
        let anchor = TrustAnchor::open(&storage, &keys::baseline()).unwrap();
        Self {
            control: control([1, 1, 1, 0]),
            sink: MemSink::new(),
            anchor,
            storage,
            bodies: BTreeMap::new(),
            now_utc_ms: None,
        }
    }

    /// A signed manifest for `body`, whose bytes the server side of `pump` will serve.
    fn release(&mut self, kind: ArtifactKind, version: u32, body: Vec<u8>) -> Vec<u8> {
        self.release_by(&RELEASE, kind, version, body)
    }

    fn release_by(
        &mut self,
        signer: &[u8; 32],
        kind: ArtifactKind,
        version: u32,
        body: Vec<u8>,
    ) -> Vec<u8> {
        let signed = sign_manifest(&manifest(kind, version, &body), &[*signer]);
        self.bodies.insert((kind as u32, version), body);
        signed
    }

    fn offer(&mut self, signed: Vec<Vec<u8>>) {
        let trust = self.anchor.active().clone();
        self.control
            .on_offer(Offer { signed }, &trust, &SPOKEN, self.now_utc_ms);
    }

    fn poll(&mut self) -> Vec<Envelope> {
        self.control.poll(&mut self.sink, self.now_utc_ms)
    }

    /// A poll at `now_ms` of an update-only session.
    fn poll_update_only(&mut self, now_ms: u64) -> Vec<Envelope> {
        self.control.retry_failed(now_ms, self.now_utc_ms);
        self.poll()
    }

    fn chunk(&mut self, chunk: Chunk) -> Event {
        self.control.on_chunk(
            chunk,
            &mut self.sink,
            &mut self.anchor,
            &mut self.storage,
            self.now_utc_ms,
        )
    }

    fn begin(&mut self, kind: ArtifactKind, version: u32) -> bool {
        self.control
            .begin_activation(kind, version, self.now_utc_ms)
    }

    fn finish(&mut self, kind: ArtifactKind, version: u32, result: Result<(), Reason>) -> bool {
        self.control.finish_activation(kind, version, result)
    }

    /// Both steps of a deferred apply, the shell making `signed` active in between.
    fn activate(&mut self, signed: &[u8]) {
        let m = said(signed);
        assert!(self.begin(m.kind, m.version));
        assert!(self.sink.apply_now(&m));
        assert!(self.finish(m.kind, m.version, Ok(())));
    }

    fn running(&self, kind: ArtifactKind) -> u32 {
        self.control.running(kind, self.anchor.active())
    }

    /// Tables `version` offered alone, fetched and deferred by the sink.
    fn deferred_tables(&mut self, version: u32) -> Vec<u8> {
        self.sink.set_defer(true);
        let t = self.release(Tables, version, body(100, 1));
        self.offer(vec![t.clone()]);
        assert!(reports(&self.pump()).is_empty());
        assert!(self.control.is_deferred(Tables, version));
        t
    }

    /// The server's answer to `f`.
    fn answer(&self, f: &Fetch) -> Chunk {
        let body = &self.bodies[&(f.kind, f.version)];
        let at = f.offset as usize;
        let end = (at + MAX_CHUNK).min(body.len());
        Chunk {
            kind: f.kind,
            version: f.version,
            offset: f.offset,
            bytes: body[at..end].to_vec(),
        }
    }

    /// Answer every `Fetch` until `poll` emits nothing; everything polled, in order.
    fn pump(&mut self) -> Vec<Envelope> {
        let mut seen = Vec::new();
        for _ in 0..10_000 {
            let out = self.poll();
            if out.is_empty() {
                return seen;
            }
            for e in &out {
                if let Some(Body::Fetch(f)) = &e.body {
                    let c = self.answer(f);
                    self.chunk(c);
                }
            }
            seen.extend(out);
        }
        panic!("pump did not settle");
    }
}

fn fetches(out: &[Envelope]) -> Vec<Fetch> {
    out.iter()
        .filter_map(|e| match &e.body {
            Some(Body::Fetch(f)) => Some(f.clone()),
            _ => None,
        })
        .collect()
}

fn reports(out: &[Envelope]) -> Vec<Report> {
    out.iter()
        .filter_map(|e| match &e.body {
            Some(Body::Report(r)) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

fn rep(kind: ArtifactKind, version: u32, outcome: Outcome, reason: Reason) -> Report {
    Report {
        kind: kind as u32,
        version,
        outcome: outcome as u32,
        reason: reason as u32,
    }
}

fn refused(kind: ArtifactKind, version: u32, refusal: Refusal) -> Report {
    Report {
        kind: kind as u32,
        version,
        outcome: Outcome::Refused as u32,
        reason: refusal.code().into(),
    }
}

#[test]
fn an_offer_of_what_runs_is_ignored() {
    let mut r = Rig::new();
    let t = r.release(Tables, 1, body(100, 0));
    let s = r.release(Trust, 1, sign_store(&store_of(1, &[RELEASE]), &[RELEASE]));
    r.offer(vec![t, s]);
    assert!(r.poll().is_empty());
}

#[test]
fn an_older_version_is_refused_once() {
    let mut r = Rig::new();
    r.control = control([1, 5, 1, 0]);
    let m = r.release(Tables, 4, body(100, 0));
    r.offer(vec![m.clone()]);
    assert_eq!(
        reports(&r.poll()),
        vec![refused(Tables, 4, Refusal::NotNewer)]
    );
    r.offer(vec![m]);
    assert!(r.poll().is_empty());
}

#[test]
fn a_forged_manifest_is_refused_and_never_fetched() {
    let mut r = Rig::new();
    let forged = r.release_by(&OTHER, Tables, 2, body(100, 0));
    r.offer(vec![forged.clone()]);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![refused(Tables, 2, Refusal::ThresholdNotMet)]
    );
    assert!(fetches(&out).is_empty());
    r.offer(vec![forged]);
    assert!(r.poll().is_empty());
}

#[test]
fn downloads_follow_the_fetch_order() {
    let mut r = Rig::new();
    let f = r.release(Firmware, 2, body(100, 1));
    let t = r.release(Tables, 2, body(100, 2));
    let c = r.release(Configuration, 2, body(100, 3));
    let s = r.release(Trust, 2, sign_store(&store_of(2, &[RELEASE]), &[RELEASE]));
    r.offer(vec![f, t, c, s]);
    let kinds: Vec<u32> = fetches(&r.pump()).iter().map(|f| f.kind).collect();
    assert_eq!(kinds.first(), Some(&(Trust as u32)));
    let mut order = kinds.clone();
    order.dedup();
    assert_eq!(
        order,
        vec![
            Trust as u32,
            Configuration as u32,
            Tables as u32,
            Firmware as u32
        ]
    );
}

#[test]
fn one_fetch_in_flight() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(100, 0));
    r.offer(vec![t]);
    assert_eq!(fetches(&r.poll()).len(), 1);
    assert!(r.poll().is_empty());
}

#[test]
fn a_download_completes_and_is_applied() {
    let mut r = Rig::new();
    let b = body(40 * 1024, 9);
    let t = r.release(Tables, 2, b.clone());
    r.offer(vec![t.clone()]);
    let out = r.pump();
    let offsets: Vec<u64> = fetches(&out).iter().map(|f| f.offset).collect();
    assert_eq!(offsets, vec![0, 16384, 32768]);
    assert_eq!(r.sink.applied(), &[(said(&t), b)]);
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn a_download_resumes_from_the_sink_after_a_disconnect() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![t.clone()]);
    let f = fetches(&r.poll()).remove(0);
    let c = r.answer(&f);
    r.chunk(c);
    r.control.on_disconnected();
    assert_eq!(r.sink.progress(Tables), Some((2, 16384)));

    r.offer(vec![t]);
    let f = fetches(&r.poll()).remove(0);
    assert_eq!(f.offset, 16384);
    let c = r.answer(&f);
    r.chunk(c);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn a_complete_partial_resumes_at_its_last_byte() {
    let mut r = Rig::new();
    let b = body(1000, 4);
    let t = r.release(Tables, 2, b.clone());
    r.sink.begin(&said(&t)).unwrap();
    r.sink.write(Tables, 0, &b).unwrap();
    r.offer(vec![t.clone()]);
    let out = r.pump();
    let offsets: Vec<u64> = fetches(&out).iter().map(|f| f.offset).collect();
    assert_eq!(offsets, vec![999]);
    assert_eq!(r.sink.applied(), &[(said(&t), b)]);
}

#[test]
fn a_complete_partial_deferred_before_a_reboot_is_deferred_again() {
    // The sink kept a whole, verified body across a reboot, but `deferred` was RAM: a fresh
    // `Control` fetches its last byte, checks it, and the sink defers it once more.
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let b = body(1000, 4);
    let t = r.release(Tables, 2, b.clone());
    r.sink.begin(&said(&t)).unwrap();
    r.sink.write(Tables, 0, &b).unwrap();
    r.offer(vec![t.clone()]);
    let out = r.pump();
    let offsets: Vec<u64> = fetches(&out).iter().map(|f| f.offset).collect();
    assert_eq!(offsets, vec![999]);
    assert!(reports(&out).is_empty());
    assert!(r.control.is_deferred(Tables, 2));
    assert!(r.sink.applied().is_empty());

    r.activate(&t);
    assert_eq!(
        reports(&r.poll()),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
    assert_eq!(r.sink.applied(), &[(said(&t), b)]);
}

#[test]
fn a_misplaced_or_overlong_chunk_is_dropped_and_fetched_again() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![t]);
    let f = fetches(&r.poll()).remove(0);
    let mut c = r.answer(&f);
    c.offset = 5;
    r.chunk(c);
    assert_eq!(fetches(&r.poll()), vec![f.clone()]);

    // More than one chunk's worth, though within the size.
    let mut c = r.answer(&f);
    c.bytes = vec![0; MAX_CHUNK + 1];
    r.chunk(c);
    assert_eq!(fetches(&r.poll()), vec![f.clone()]);
    assert_eq!(r.sink.progress(Tables), Some((2, 0)));

    // Bytes past the size.
    let mut c = r.answer(&f);
    c.offset = 0;
    c.bytes = vec![0; 40 * 1024 + 1];
    r.chunk(c);
    assert_eq!(fetches(&r.poll()), vec![f.clone()]);
    assert_eq!(r.sink.progress(Tables), Some((2, 0)));

    let c = r.answer(&f);
    r.chunk(c);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn an_empty_chunk_drops_the_download_until_reoffered() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(100, 0));
    r.offer(vec![t.clone()]);
    let f = fetches(&r.poll()).remove(0);
    r.chunk(Chunk {
        kind: f.kind,
        version: f.version,
        offset: f.offset,
        bytes: vec![],
    });
    assert!(r.poll().is_empty());
    r.offer(vec![t]);
    let out = r.pump();
    assert_eq!(fetches(&out)[0].offset, 0);
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn a_hash_mismatch_restarts_once_then_fails() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![t]);
    for round in 0..2 {
        // Every chunk but the last, then a bit rots in the sink before the last one lands.
        for expect in [0, 16384] {
            let f = fetches(&r.poll()).remove(0);
            assert_eq!(f.offset, expect, "round {round}");
            let c = r.answer(&f);
            r.chunk(c);
        }
        let f = fetches(&r.poll()).remove(0);
        assert_eq!(f.offset, 32768);
        r.sink.corrupt_partial(Tables, 7);
        let c = r.answer(&f);
        r.chunk(c);
    }
    let out = r.poll();
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Failed, Reason::Hash)]
    );
    assert!(fetches(&out).is_empty());
    assert!(r.poll().is_empty());
    assert!(r.sink.applied().is_empty());
}

#[test]
fn a_sink_write_error_reports_storage() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(100, 0));
    r.offer(vec![t.clone()]);
    r.sink.fail_next_write();
    let out = r.pump();
    assert_eq!(fetches(&out).len(), 1);
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Failed, Reason::Storage)]
    );
    // Failed this session: offered again, it is not fetched.
    r.offer(vec![t]);
    assert!(r.poll().is_empty());
}

#[test]
fn a_withdrawn_offer_stops_the_download() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![t]);
    let f = fetches(&r.poll()).remove(0);
    let c = r.answer(&f);
    r.chunk(c);
    let f = fetches(&r.poll()).remove(0);
    r.offer(vec![]);
    // The chunk already on its way is ignored, and nothing more is fetched.
    let c = r.answer(&f);
    r.chunk(c);
    assert!(r.poll().is_empty());
    assert_eq!(r.sink.progress(Tables), Some((2, 16384)));
    assert!(r.sink.applied().is_empty());
}

#[test]
fn a_replacement_offer_waits_for_the_chunk_in_flight() {
    let mut r = Rig::new();
    let v2 = r.release(Tables, 2, body(40 * 1024, 9));
    let v3 = r.release(Tables, 3, body(40 * 1024, 10));
    r.offer(vec![v2]);
    let f = fetches(&r.poll()).remove(0);
    r.offer(vec![v3.clone()]);
    // v2's Fetch is still unanswered: the server allows only one outstanding.
    assert!(r.poll().is_empty());
    let c = r.answer(&f);
    r.chunk(c);
    assert_eq!(r.sink.progress(Tables), Some((2, 0)));
    let out = r.pump();
    let first = &fetches(&out)[0];
    assert_eq!((first.version, first.offset), (3, 0));
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 3, Outcome::Applied, Reason::None)]
    );
    assert_eq!(r.sink.running(Tables).map(|(m, _)| m), Some(&said(&v3)));
}

#[test]
fn a_withdrawn_and_reoffered_download_keeps_one_fetch_outstanding() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![t.clone()]);
    let f = fetches(&r.poll()).remove(0);
    let c = r.answer(&f);
    r.chunk(c);
    let f = fetches(&r.poll()).remove(0);
    assert_eq!(f.offset, 16384);
    r.offer(vec![]);
    r.offer(vec![t]);
    assert!(r.poll().is_empty());

    // The answer to the withdrawn download's Fetch is not used, but frees the lane.
    let c = r.answer(&f);
    r.chunk(c);
    assert_eq!(r.sink.progress(Tables), Some((2, 16384)));
    let mut outstanding: Option<Fetch> = None;
    let mut seen = Vec::new();
    for _ in 0..100 {
        let out = r.poll();
        let fs = fetches(&out);
        assert!(fs.len() <= 1);
        if let Some(f) = fs.into_iter().next() {
            assert!(
                outstanding.is_none(),
                "a second Fetch while one is outstanding"
            );
            outstanding = Some(f);
        }
        seen.extend(out);
        let Some(f) = outstanding.take() else { break };
        // Polling again before answering sends nothing.
        assert!(fetches(&r.poll()).is_empty());
        let c = r.answer(&f);
        r.chunk(c);
    }
    let offsets: Vec<u64> = fetches(&seen).iter().map(|f| f.offset).collect();
    assert_eq!(offsets, vec![16384, 32768]);
    assert_eq!(
        reports(&seen),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn queued_reports_survive_a_disconnect() {
    let mut r = Rig::new();
    r.control = control([1, 5, 1, 0]);
    let m = r.release(Tables, 4, body(100, 0));
    r.offer(vec![m]);
    r.control.on_disconnected();
    assert_eq!(
        reports(&r.poll()),
        vec![refused(Tables, 4, Refusal::NotNewer)]
    );
}

#[test]
fn a_refusal_is_reported_again_in_the_next_session() {
    let mut r = Rig::new();
    r.control = control([1, 5, 1, 0]);
    let m = r.release(Tables, 4, body(100, 0));
    r.offer(vec![m.clone()]);
    assert_eq!(
        reports(&r.poll()),
        vec![refused(Tables, 4, Refusal::NotNewer)]
    );
    r.control.on_disconnected();
    r.offer(vec![m]);
    assert_eq!(
        reports(&r.poll()),
        vec![refused(Tables, 4, Refusal::NotNewer)]
    );
}

#[test]
fn a_trust_store_is_applied_through_the_anchor() {
    let mut r = Rig::new();
    let next = store_of(2, &[RELEASE, OTHER]);
    let t = r.release(Trust, 2, sign_store(&next, &[RELEASE]));
    r.offer(vec![t]);
    let mut events = Vec::new();
    let mut seen = Vec::new();
    for _ in 0..100 {
        let out = r.poll();
        if out.is_empty() {
            break;
        }
        for e in &out {
            if let Some(Body::Fetch(f)) = &e.body {
                let c = r.answer(f);
                events.push(r.chunk(c));
            }
        }
        seen.extend(out);
    }
    assert!(events.contains(&Event::TrustChanged));
    assert_eq!(r.anchor.active().version, 2);
    assert_eq!(
        reports(&seen),
        vec![rep(Trust, 2, Outcome::Applied, Reason::None)]
    );

    // A manifest signed by the new key now verifies and downloads.
    let b = body(100, 3);
    let m = r.release_by(&OTHER, Tables, 2, b.clone());
    r.offer(vec![m.clone()]);
    let out = r.pump();
    assert_eq!(r.sink.applied().last(), Some(&(said(&m), b)));
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn a_trust_store_the_anchor_refuses_is_reported() {
    let mut r = Rig::new();
    // The manifest verifies; the store inside is signed by a key the active store lacks.
    let t = r.release(Trust, 2, sign_store(&store_of(2, &[RELEASE]), &[OTHER]));
    r.offer(vec![t]);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![refused(Trust, 2, Refusal::ThresholdNotMet)]
    );
    assert_eq!(r.anchor.active().version, 1);
}

#[test]
fn a_trust_store_of_another_version_than_its_manifest_is_refused() {
    for inner in [1, 3] {
        let mut r = Rig::new();
        let t = r.release(
            Trust,
            2,
            sign_store(&store_of(inner, &[RELEASE]), &[RELEASE]),
        );
        r.offer(vec![t]);
        let out = r.pump();
        assert_eq!(
            reports(&out),
            vec![refused(Trust, 2, Refusal::Malformed)],
            "store {inner} in manifest 2"
        );
        assert_eq!(r.anchor.active().version, 1);
    }
}

/// Store `version` holding `keys`, signed by the factory's key and by its own first.
fn store_with(r: &mut Rig, version: u32, keys: &[[u8; 32]]) -> Vec<u8> {
    let store: TrustStore = store_of(version.into(), keys);
    let mut signers = vec![RELEASE];
    if keys[0] != RELEASE {
        signers.push(keys[0]);
    }
    r.release(Trust, version, sign_store(&store, &signers))
}

/// Tables `version`, signed by `OTHER`, which the factory store lacks.
fn tables_by_the_other_key(r: &mut Rig, version: u32) -> (Vec<u8>, Vec<u8>) {
    let b = body(100, 5);
    (r.release_by(&OTHER, Tables, version, b.clone()), b)
}

#[test]
fn a_trust_store_and_what_its_new_key_signs_land_in_one_session() {
    let mut r = Rig::new();
    let (t, b) = tables_by_the_other_key(&mut r, 2);
    let s = store_with(&mut r, 2, &[RELEASE, OTHER]);
    // The tables come first in the Offer: the store is fetched first regardless.
    r.offer(vec![t.clone(), s]);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![
            rep(Trust, 2, Outcome::Applied, Reason::None),
            rep(Tables, 2, Outcome::Applied, Reason::None),
        ]
    );
    assert_eq!(r.anchor.active().version, 2);
    assert_eq!(r.sink.applied(), &[(said(&t), b)]);
}

#[test]
fn refusals_held_for_a_trust_store_are_reported_once_it_fails() {
    // Refused by the anchor, garbled, or lost to the sink: in each case what waited on the
    // store is judged without it, and refused.
    for case in 0..3 {
        let mut r = Rig::new();
        let (t, _) = tables_by_the_other_key(&mut r, 2);
        let s = match case {
            0 => r.release(Trust, 2, sign_store(&store_of(2, &[RELEASE]), &[OTHER])),
            1 => r.release(Trust, 2, vec![1, 2, 3]),
            _ => store_with(&mut r, 2, &[RELEASE, OTHER]),
        };
        r.offer(vec![t, s]);
        if case == 2 {
            r.sink.fail_next_write();
        }
        let out = r.pump();
        let trust_outcome = match case {
            2 => rep(Trust, 2, Outcome::Failed, Reason::Storage),
            1 => refused(Trust, 2, Refusal::Malformed),
            _ => refused(Trust, 2, Refusal::ThresholdNotMet),
        };
        assert_eq!(
            reports(&out),
            vec![trust_outcome, refused(Tables, 2, Refusal::ThresholdNotMet)],
            "case {case}"
        );
        assert!(
            fetches(&out).iter().all(|f| f.kind == Trust as u32),
            "case {case}"
        );
        assert!(r.sink.applied().is_empty());
    }
}

#[test]
fn a_store_with_no_readable_slot_to_go_to_is_reported_failed() {
    let mut r = Rig::new();
    let unreadable = Unreadable::new(r.storage.clone(), &TRUST_SLOTS);
    r.anchor = TrustAnchor::open(&unreadable, &keys::baseline()).unwrap();
    let s = store_with(&mut r, 2, &[RELEASE]);
    r.offer(vec![s]);
    assert_eq!(
        reports(&r.pump()),
        vec![rep(Trust, 2, Outcome::Failed, Reason::Storage)]
    );
    assert_eq!(r.anchor.active().version, 1);
    for slot in TRUST_SLOTS {
        assert_eq!(r.storage.read_meta(slot), Ok(None));
    }
}

#[test]
fn a_store_that_revokes_a_signer_drops_its_download_and_its_deferred_apply() {
    // A download under way when the store is offered yields to it, and is not resumed once
    // the store drops the key that signed it.
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![t.clone()]);
    let f = fetches(&r.poll()).remove(0);
    let c = r.answer(&f);
    r.chunk(c);
    let s = store_with(&mut r, 2, &[OTHER]);
    r.offer(vec![t.clone(), s]);
    let out = r.pump();
    assert!(fetches(&out).iter().all(|f| f.kind == Trust as u32));
    assert_eq!(
        reports(&out),
        vec![
            rep(Trust, 2, Outcome::Applied, Reason::None),
            refused(Tables, 2, Refusal::ThresholdNotMet),
        ]
    );
    assert!(r.sink.applied().is_empty());

    // A deferred apply is discarded, so the shell makes nothing active.
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let t = r.release(Firmware, 2, body(100, 2));
    r.offer(vec![t.clone()]);
    assert!(reports(&r.pump()).is_empty());
    assert!(r.control.is_deferred(Firmware, 2));
    let s = store_with(&mut r, 2, &[OTHER]);
    r.offer(vec![t, s]);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![
            rep(Trust, 2, Outcome::Applied, Reason::None),
            refused(Firmware, 2, Refusal::ThresholdNotMet),
        ]
    );
    assert!(!r.control.is_deferred(Firmware, 2));
    assert!(!r.begin(Firmware, 2));
    assert_eq!(r.control.running(Firmware, r.anchor.active()), 1);
    assert!(r.poll().is_empty());
}

#[test]
fn a_download_paused_for_a_trust_store_resumes_after_it() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![t.clone()]);
    let f = fetches(&r.poll()).remove(0);
    let c = r.answer(&f);
    r.chunk(c);
    let s = store_with(&mut r, 2, &[RELEASE, OTHER]);
    r.offer(vec![t, s]);
    let out = r.pump();
    let order: Vec<(u32, u64)> = fetches(&out).iter().map(|f| (f.kind, f.offset)).collect();
    assert_eq!(
        order,
        vec![
            (Trust as u32, 0),
            (Tables as u32, 16384),
            (Tables as u32, 32768)
        ]
    );
    assert_eq!(
        reports(&out),
        vec![
            rep(Trust, 2, Outcome::Applied, Reason::None),
            rep(Tables, 2, Outcome::Applied, Reason::None),
        ]
    );
}

#[test]
fn a_fetch_in_flight_when_a_trust_store_is_offered_is_swallowed_then_resumed() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![t.clone()]);
    let f = fetches(&r.poll()).remove(0);
    assert_eq!((f.kind, f.offset), (Tables as u32, 0));
    let s = store_with(&mut r, 2, &[RELEASE, OTHER]);
    r.offer(vec![t, s]);
    // The tables' Fetch is still unanswered: nothing more is sent until it is.
    assert!(r.poll().is_empty());
    let c = r.answer(&f);
    assert_eq!(r.chunk(c), Event::None);
    assert_eq!(
        r.sink.progress(Tables),
        Some((2, 0)),
        "the answer was not written"
    );
    let out = r.pump();
    let order: Vec<(u32, u64)> = fetches(&out).iter().map(|f| (f.kind, f.offset)).collect();
    assert_eq!(
        order,
        vec![
            (Trust as u32, 0),
            (Tables as u32, 0),
            (Tables as u32, 16384),
            (Tables as u32, 32768)
        ]
    );
    assert_eq!(
        reports(&out),
        vec![
            rep(Trust, 2, Outcome::Applied, Reason::None),
            rep(Tables, 2, Outcome::Applied, Reason::None),
        ]
    );
}

#[test]
fn a_withdrawn_trust_store_frees_the_refusals_it_held() {
    let mut r = Rig::new();
    let (t, _) = tables_by_the_other_key(&mut r, 2);
    let s = store_with(&mut r, 2, &[RELEASE, OTHER]);
    r.offer(vec![t, s]);
    let out = r.poll();
    assert!(reports(&out).is_empty());
    let f = fetches(&out).remove(0);
    assert_eq!(f.kind, Trust as u32);
    r.chunk(Chunk {
        kind: f.kind,
        version: f.version,
        offset: f.offset,
        bytes: vec![],
    });
    let out = r.poll();
    assert_eq!(
        reports(&out),
        vec![refused(Tables, 2, Refusal::ThresholdNotMet)]
    );
    assert!(fetches(&out).is_empty());
}

/// `n` tables manifests, each of a version of its own, under signatures that are not theirs.
fn forgeries(n: usize) -> Vec<Vec<u8>> {
    let signed = sign_manifest(&manifest(Tables, 100, &body(10, 0)), &[RELEASE]);
    (0..n as u32)
        .map(|v| tampered(&signed, &manifest(Tables, 101 + v, &body(10, 0))))
        .collect()
}

#[test]
fn a_deferred_apply_dropped_by_a_new_store_is_reported_past_the_cap() {
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let fw = r.release(Firmware, 2, body(100, 2));
    r.offer(vec![fw.clone()]);
    assert!(reports(&r.pump()).is_empty());
    // Fill the refusals remembered, with forgeries no store will ever verify.
    r.offer(forgeries(MAX_REFUSED));
    assert_eq!(reports(&r.pump()).len(), MAX_REFUSED);
    let s = store_with(&mut r, 2, &[OTHER]);
    r.offer(vec![fw, s]);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![
            rep(Trust, 2, Outcome::Applied, Reason::None),
            refused(Firmware, 2, Refusal::ThresholdNotMet),
        ]
    );
    assert!(!r.control.is_deferred(Firmware, 2));
}

#[test]
fn what_cannot_be_read_is_counted_and_skipped_without_a_report() {
    let mut r = Rig::new();
    let good = r.release(Tables, 2, body(100, 0));
    // The kind is the payload's first value: 9 is one a newer server may know.
    let mut unknown_kind = good.clone();
    let payload = said(&good).to_payload();
    let at = good.windows(payload.len()).position(|w| w == payload);
    let kind = at.unwrap() + 2;
    assert_eq!(unknown_kind[kind], Tables as u8);
    unknown_kind[kind] = 9;
    let store = keys::baseline();
    r.offer(vec![unknown_kind, vec![], vec![0xff; 40], store, good]);
    assert_eq!(r.control.skipped(), 4);
    // What can be read is taken all the same.
    assert_eq!(
        reports(&r.pump()),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn refusals_remembered_are_capped() {
    let mut r = Rig::new();
    let forged = forgeries(MAX_REFUSED + 8);
    r.offer(forged.clone());
    let out = r.pump();
    assert_eq!(reports(&out).len(), MAX_REFUSED);
    assert!(fetches(&out).is_empty());
    // Past the cap, nothing more is reported, and nothing is fetched.
    r.offer(forged);
    assert!(r.pump().is_empty());
}

#[test]
fn a_garbled_trust_store_is_refused_as_malformed() {
    let mut r = Rig::new();
    let t = r.release(Trust, 2, vec![1, 2, 3]);
    r.offer(vec![t]);
    let out = r.pump();
    assert_eq!(reports(&out), vec![refused(Trust, 2, Refusal::Malformed)]);
}

#[test]
fn a_deferred_apply_reports_once_it_is_active() {
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let t = r.release(Tables, 2, body(100, 1));
    r.offer(vec![t.clone()]);
    let out = r.pump();
    assert!(reports(&out).is_empty());
    assert_eq!(r.control.running(Tables, r.anchor.active()), 1);
    // Offered again while deferred: not downloaded again.
    r.offer(vec![t.clone()]);
    assert!(r.poll().is_empty());

    r.activate(&t);
    assert_eq!(r.control.running(Tables, r.anchor.active()), 2);
    assert_eq!(
        reports(&r.poll()),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
    // Only once.
    assert!(!r.finish(Tables, 2, Ok(())));
    assert!(r.poll().is_empty());
}

#[test]
fn neither_step_takes_what_is_not_deferred() {
    let mut r = Rig::new();
    assert!(!r.begin(Tables, 9));
    assert!(!r.finish(Tables, 9, Ok(())));
    assert!(!r.finish(Tables, 9, Err(Reason::Apply)));
    assert!(r.poll().is_empty());
    assert_eq!(r.control.running(Tables, r.anchor.active()), 1);
}

#[test]
fn a_deferred_apply_survives_a_disconnect() {
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let t = r.release(Tables, 2, body(100, 1));
    r.offer(vec![t.clone()]);
    r.pump();
    r.control.on_disconnected();
    // Offered again while still deferred: the deferral, not the version, keeps it unfetched.
    r.offer(vec![t.clone()]);
    assert!(r.poll().is_empty());
    // So does the permission: the link drops again between the two steps.
    assert!(r.begin(Tables, 2));
    assert!(r.sink.apply_now(&said(&t)));
    r.control.on_disconnected();
    assert!(r.finish(Tables, 2, Ok(())));
    r.control.on_disconnected();
    r.offer(vec![t]);
    let out = r.poll();
    assert!(fetches(&out).is_empty());
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn a_permission_reports_nothing_and_changes_nothing_that_runs() {
    let mut r = Rig::new();
    let t = r.deferred_tables(2);
    assert!(r.begin(Tables, 2));
    r.offer(vec![t]);
    assert!(r.poll().is_empty());
    assert_eq!(r.running(Tables), 1);
    assert!(r.control.is_deferred(Tables, 2));

    assert!(r.finish(Tables, 2, Ok(())));
    assert_eq!(r.running(Tables), 2);
    assert_eq!(
        reports(&r.poll()),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn a_result_without_a_permission_is_not_taken() {
    let mut r = Rig::new();
    let t = r.deferred_tables(2);
    assert!(!r.finish(Tables, 2, Ok(())));
    assert!(!r.finish(Tables, 2, Err(Reason::Apply)));
    assert_eq!(r.running(Tables), 1);
    assert!(r.poll().is_empty());
    // It goes on waiting.
    r.activate(&t);
    assert_eq!(r.running(Tables), 2);
}

#[test]
fn what_is_being_made_active_is_not_refused() {
    let mut r = Rig::new();
    let t = r.deferred_tables(2);
    assert!(r.begin(Tables, 2));
    // It goes stale, and a new trust store drops the key that signed it.
    r.now_utc_ms = Some(FRESH_UNTIL_MS + 1);
    let next = sign_store(&store_of(2, &[OTHER]), &[RELEASE, OTHER]);
    r.anchor.offer(&mut r.storage, &next).unwrap();
    r.offer(vec![t.clone()]);
    assert!(r.poll().is_empty());
    assert!(r.finish(Tables, 2, Ok(())));
    r.offer(vec![t]);
    assert_eq!(
        reports(&r.pump()),
        vec![rep(Tables, 2, Outcome::Applied, Reason::None)]
    );
}

#[test]
fn an_activation_put_off_is_judged_afresh_when_asked_again() {
    // Nothing changed.
    let mut r = Rig::new();
    let t = r.deferred_tables(2);
    assert!(r.begin(Tables, 2));
    r.activate(&t);

    // It went stale, with the link up and down.
    for connected in [true, false] {
        let mut r = Rig::new();
        r.deferred_tables(2);
        assert!(r.begin(Tables, 2));
        if !connected {
            r.control.on_disconnected();
        }
        r.now_utc_ms = Some(FRESH_UNTIL_MS + 1);
        assert!(!r.begin(Tables, 2));
        assert!(!r.finish(Tables, 2, Ok(())));
        assert_eq!(
            reports(&r.poll()),
            vec![refused(Tables, 2, Refusal::Stale)],
            "{connected}"
        );
    }

    // A new trust store dropped the key that signed it.
    let mut r = Rig::new();
    let t = r.deferred_tables(2);
    assert!(r.begin(Tables, 2));
    let next = sign_store(&store_of(2, &[OTHER]), &[RELEASE, OTHER]);
    r.anchor.offer(&mut r.storage, &next).unwrap();
    r.offer(vec![t]);
    assert!(!r.begin(Tables, 2));
    assert_eq!(
        reports(&r.poll()),
        vec![refused(Tables, 2, Refusal::ThresholdNotMet)]
    );
}

#[test]
fn something_newer_offered_during_an_activation_is_fetched_after_its_result() {
    for (result, runs) in [(Ok(()), 2), (Err(Reason::Apply), 1)] {
        let mut r = Rig::new();
        r.deferred_tables(2);
        assert!(r.begin(Tables, 2));
        let v3 = r.release(Tables, 3, body(100, 2));
        r.offer(vec![v3]);
        assert!(r.poll().is_empty());
        assert!(r.finish(Tables, 2, result));
        assert_eq!(r.running(Tables), runs);
        r.sink.set_defer(false);
        assert_eq!(fetches(&r.pump())[0].version, 3);
        assert_eq!(r.running(Tables), 3);
    }
}

#[test]
fn something_older_offered_during_an_activation_is_never_fetched_after_it() {
    let mut r = Rig::new();
    r.deferred_tables(3);
    assert!(r.begin(Tables, 3));
    // A pin cleared back to an older version, which is still newer than what runs.
    let v2 = r.release(Tables, 2, body(100, 2));
    r.offer(vec![v2]);
    assert!(r.finish(Tables, 3, Ok(())));
    r.sink.set_defer(false);
    assert_eq!(
        r.pump(),
        [Envelope::of(Body::Report(rep(
            Tables,
            3,
            Outcome::Applied,
            Reason::None
        )))]
    );
    assert!(r.sink.applied().is_empty());
}

#[test]
fn what_runs_stays_the_newest_reported_applied() {
    // Before the permission: what is older is refused, and what runs already is dropped.
    for (reported, refusal) in [(3, Some(refused(Tables, 2, Refusal::NotNewer))), (2, None)] {
        let mut r = Rig::new();
        r.deferred_tables(2);
        r.control.report_applied(Tables, reported);
        r.poll();
        assert!(!r.begin(Tables, 2));
        assert!(!r.control.is_deferred(Tables, 2));
        assert_eq!(reports(&r.poll()), Vec::from_iter(refusal));
        assert_eq!(r.running(Tables), reported);
    }

    // Between the permission and the result.
    let mut r = Rig::new();
    r.deferred_tables(2);
    assert!(r.begin(Tables, 2));
    r.control.report_applied(Tables, 3);
    assert!(r.finish(Tables, 2, Ok(())));
    assert_eq!(r.running(Tables), 3);

    // Nor is something older than it, offered before, fetched if the activation fails.
    let mut r = Rig::new();
    r.deferred_tables(2);
    assert!(r.begin(Tables, 2));
    let v3 = r.release(Tables, 3, body(100, 2));
    r.offer(vec![v3]);
    r.control.report_applied(Tables, 4);
    assert!(r.finish(Tables, 2, Err(Reason::Apply)));
    assert!(fetches(&r.pump()).is_empty());
    assert_eq!(r.running(Tables), 4);
}

#[test]
fn a_deferred_kind_is_not_fetched_again_until_finished() {
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let v2 = r.release(Tables, 2, body(100, 1));
    r.offer(vec![v2.clone()]);
    r.pump();
    let v3 = r.release(Tables, 3, body(100, 2));
    r.offer(vec![v3.clone()]);
    assert!(fetches(&r.poll()).is_empty());

    r.sink.set_defer(false);
    r.activate(&v2);
    let out = r.pump();
    assert_eq!(fetches(&out)[0].version, 3);
    assert_eq!(r.control.running(Tables, r.anchor.active()), 3);
    // A late word on an older version never lowers it.
    assert!(!r.finish(Tables, 2, Ok(())));
    assert_eq!(r.control.running(Tables, r.anchor.active()), 3);
}

#[test]
fn a_deferred_failure_is_not_retried_this_session() {
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let t = r.release(Tables, 2, body(100, 1));
    r.offer(vec![t.clone()]);
    r.pump();
    assert!(r.begin(Tables, 2));
    assert!(r.finish(Tables, 2, Err(Reason::Apply)));
    assert_eq!(r.running(Tables), 1);
    r.offer(vec![t]);
    let out = r.poll();
    assert!(fetches(&out).is_empty());
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Failed, Reason::Apply)]
    );
}

#[test]
fn report_applied_covers_what_finish_activation_cannot() {
    let mut r = Rig::new();
    r.control.report_applied(Firmware, 5);
    assert_eq!(r.control.running(Firmware, r.anchor.active()), 5);
    let out = r.poll();
    assert_eq!(
        reports(&out),
        vec![rep(Firmware, 5, Outcome::Applied, Reason::None)]
    );
    let f = r.release(Firmware, 5, body(100, 4));
    r.offer(vec![f]);
    assert!(r.poll().is_empty());
}

#[test]
fn what_is_offered_is_withdrawn_once_something_newer_is_reported_applied() {
    let mut r = Rig::new();
    let t = r.release(Tables, 2, body(40 * 1024, 1));
    let c = r.release(Configuration, 2, body(40 * 1024, 2));
    r.offer(vec![t, c]);
    // One is being downloaded, and the other is still to be fetched.
    let f = fetches(&r.poll()).remove(0);
    r.control.report_applied(Tables, 3);
    r.control.report_applied(Configuration, 3);
    let chunk = r.answer(&f);
    assert_eq!(r.chunk(chunk), Event::None);
    assert!(fetches(&r.pump()).is_empty());
    assert!(r.sink.applied().is_empty());
}

#[test]
fn report_failed_covers_what_finish_activation_cannot() {
    let mut r = Rig::new();
    r.control.report_failed(Firmware, 5, Reason::Apply, None);
    assert_eq!(r.control.running(Firmware, r.anchor.active()), 1);
    assert_eq!(
        reports(&r.poll()),
        vec![rep(Firmware, 5, Outcome::Failed, Reason::Apply)]
    );
    // Failed for this session: offered, it is not fetched.
    let f = r.release(Firmware, 5, body(100, 4));
    r.offer(vec![f.clone()]);
    assert!(r.poll().is_empty());
    // The next session tries it again.
    r.control.on_disconnected();
    r.offer(vec![f]);
    assert_eq!(fetches(&r.poll()).len(), 1);
}

#[test]
fn a_failed_apply_is_reported() {
    let mut r = Rig::new();
    r.sink.fail_next_apply();
    let t = r.release(Tables, 2, body(100, 1));
    r.offer(vec![t]);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![rep(Tables, 2, Outcome::Failed, Reason::Apply)]
    );
    assert_eq!(r.control.running(Tables, r.anchor.active()), 1);
}

#[test]
fn each_refusal_reports_its_code() {
    let good = manifest(Tables, 2, &body(100, 0));
    let signed = sign_manifest(&good, &[RELEASE]);
    // Signed as they are: `Manifest::sign` would not make the last one.
    let by_release = |m: Manifest| sign_manifest(&m, &[RELEASE]);
    let cases = [
        (
            tampered(&signed, &manifest(Tables, 2, &body(100, 1))),
            Refusal::BadSignature,
        ),
        (sign_manifest(&good, &[OTHER]), Refusal::ThresholdNotMet),
        (
            by_release(Manifest {
                hardware_id: "sl-other".into(),
                ..good.clone()
            }),
            Refusal::WrongHardware,
        ),
        (
            by_release(Manifest {
                version: 0,
                ..good.clone()
            }),
            Refusal::NotNewer,
        ),
        (
            by_release(Manifest {
                size: Tables.max_size() + 1,
                ..good.clone()
            }),
            Refusal::TooLarge,
        ),
        (
            by_release(Manifest {
                fresh_until_ms: Some(999),
                ..good.clone()
            }),
            Refusal::Stale,
        ),
    ];
    for (signed, refusal) in cases {
        let mut r = Rig::new();
        r.now_utc_ms = Some(1_000);
        let version = said(&signed).version;
        r.offer(vec![signed]);
        let out = r.pump();
        assert_eq!(reports(&out), vec![refused(Tables, version, refusal)]);
        assert!(fetches(&out).is_empty(), "{refusal:?}");
    }
}

#[test]
fn firmware_that_shares_no_protocol_with_the_server_is_never_fetched() {
    for (kind, versions, taken) in [
        (Firmware, vec![2, 3], false),
        (Firmware, vec![1, 2], true),
        // Only firmware decides what the device can speak.
        (Tables, vec![2, 3], true),
    ] {
        let mut r = Rig::new();
        let b = body(100, 0);
        let m = Manifest {
            protocol_versions: versions,
            ..manifest(kind, 2, &b)
        };
        r.bodies.insert((kind as u32, 2), b);
        r.offer(vec![sign_manifest(&m, &[RELEASE])]);
        let out = r.pump();
        assert_eq!(!fetches(&out).is_empty(), taken, "{m:?}");
        let report = if taken {
            rep(kind, 2, Outcome::Applied, Reason::None)
        } else {
            refused(kind, 2, Refusal::Unsupported)
        };
        assert_eq!(reports(&out), vec![report], "{m:?}");
    }
}

#[test]
fn a_stale_artifact_is_refused_only_when_the_time_is_known() {
    for (now, taken) in [
        (None, true),
        (Some(FRESH_UNTIL_MS), true),
        (Some(FRESH_UNTIL_MS + 1), false),
    ] {
        let mut r = Rig::new();
        r.now_utc_ms = now;
        let t = r.release(Tables, 2, body(100, 0));
        r.offer(vec![t]);
        let report = if taken {
            rep(Tables, 2, Outcome::Applied, Reason::None)
        } else {
            refused(Tables, 2, Refusal::Stale)
        };
        assert_eq!(reports(&r.pump()), vec![report], "{now:?}");
    }
}

#[test]
fn a_configuration_is_signed_by_a_release_key_for_this_hardware() {
    let mut r = Rig::new();
    let b = body(100, 0);
    let c = r.release(Configuration, 2, b.clone());
    r.offer(vec![c.clone()]);
    assert_eq!(
        reports(&r.pump()),
        vec![rep(Configuration, 2, Outcome::Applied, Reason::None)]
    );
    assert_eq!(r.sink.applied(), &[(said(&c), b.clone())]);

    let other = Manifest {
        hardware_id: "sl-other".into(),
        ..manifest(Configuration, 3, &b)
    };
    r.offer(vec![sign_manifest(&other, &[RELEASE])]);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![refused(Configuration, 3, Refusal::WrongHardware)]
    );
    assert!(fetches(&out).is_empty());
}

#[test]
fn a_trust_store_past_32_bits_is_the_newest_a_manifest_can_name() {
    let mut r = Rig::new();
    let version = u64::from(u32::MAX) + 5;
    let next = sign_store(&store_of(version, &[RELEASE]), &[RELEASE]);
    r.anchor.offer(&mut r.storage, &next).unwrap();
    assert_eq!(r.control.running(Trust, r.anchor.active()), u32::MAX);
    let named = store_of(u32::MAX.into(), &[RELEASE]);
    let s = r.release(Trust, u32::MAX, sign_store(&named, &[RELEASE]));
    r.offer(vec![s]);
    assert!(r.poll().is_empty());
}

#[test]
fn a_pending_trust_store_that_goes_stale_no_longer_holds_back_a_refusal() {
    let mut r = Rig::new();
    let t = r.release_by(&OTHER, Tables, 2, body(100, 0));
    let b = sign_store(&store_of(2, &[RELEASE, OTHER]), &[RELEASE]);
    let s = Manifest {
        fresh_until_ms: Some(1_000),
        ..manifest(Trust, 2, &b)
    };
    r.bodies.insert((Trust as u32, 2), b);
    r.offer(vec![t, sign_manifest(&s, &[RELEASE])]);
    let f = fetches(&r.poll()).remove(0);
    assert_eq!(f.kind, Trust as u32);
    r.now_utc_ms = Some(1_001);
    let c = r.answer(&f);
    assert_eq!(r.chunk(c), Event::None);
    assert_eq!(r.anchor.active().version, 1);
    let mut said = reports(&r.pump());
    said.sort_by_key(|r| r.kind);
    let mut want = vec![
        refused(Tables, 2, Refusal::ThresholdNotMet),
        refused(Trust, 2, Refusal::Stale),
    ];
    want.sort_by_key(|r| r.kind);
    assert_eq!(said, want);
}

#[test]
fn what_failed_is_not_reported_stale_as_well() {
    let mut r = Rig::new();
    let c = r.release(Configuration, 2, body(100, 0));
    let t = r.release(Tables, 2, body(100, 1));
    r.sink.fail_next_apply();
    r.offer(vec![c.clone(), t.clone()]);
    let f = fetches(&r.poll()).remove(0);
    assert_eq!(f.kind, Configuration as u32);
    let chunk = r.answer(&f);
    r.chunk(chunk);
    r.now_utc_ms = Some(FRESH_UNTIL_MS + 1);
    let out = r.pump();
    assert_eq!(
        reports(&out),
        vec![
            rep(Configuration, 2, Outcome::Failed, Reason::Apply),
            refused(Tables, 2, Refusal::Stale),
        ]
    );
    assert!(fetches(&out).is_empty());
    r.offer(vec![c, t]);
    assert!(r.poll().is_empty());
}

#[test]
fn a_deferred_apply_refused_offline_is_reported_once_in_the_next_session() {
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let t = r.release(Tables, 2, body(100, 1));
    r.offer(vec![t.clone()]);
    r.pump();
    r.control.on_disconnected();
    r.now_utc_ms = Some(FRESH_UNTIL_MS + 1);
    assert!(!r.begin(Tables, 2));
    r.offer(vec![t]);
    let out = r.pump();
    assert_eq!(reports(&out), vec![refused(Tables, 2, Refusal::Stale)]);
    assert!(fetches(&out).is_empty());
}

const MINUTE_MS: u64 = 60_000;

/// Answer the one `Fetch` of `out` with a write that fails, and see it reported at `now_ms`.
fn fail_at(r: &mut Rig, out: &[Envelope], now_ms: u64) {
    let [f] = &fetches(out)[..] else {
        panic!("not one fetch: {out:?}");
    };
    let c = r.answer(f);
    r.sink.fail_next_write();
    r.chunk(c);
    assert_eq!(
        r.poll_update_only(now_ms),
        [Envelope::of(Body::Report(rep(
            Tables,
            f.version,
            Outcome::Failed,
            Reason::Storage
        )))]
    );
}

#[test]
fn the_delay_before_a_retry_doubles_up_to_a_day() {
    let mut r = Rig::new();
    let t2 = r.release(Tables, 2, body(100, 0));
    let t3 = r.release(Tables, 3, body(100, 1));
    r.offer(vec![t2.clone()]);
    let mut now = 7;
    let mut out = r.poll_update_only(now);
    for minutes in [5, 10, 20, 40, 80, 160, 320, 640, 1280, 1440, 1440] {
        fail_at(&mut r, &out, now);
        now += minutes * MINUTE_MS;
        assert!(r.poll_update_only(now - 1).is_empty(), "{minutes}");
        out = r.poll_update_only(now);
    }
    fail_at(&mut r, &out, now);

    // Another version is fetched at once, and its delay is its own.
    r.offer(vec![t3]);
    let out = r.poll_update_only(now);
    fail_at(&mut r, &out, now);
    now += 5 * MINUTE_MS;
    assert!(r.poll_update_only(now - 1).is_empty());
    assert_eq!(fetches(&r.poll_update_only(now)).len(), 1);

    // A dropped link forgets the failures: the next session fetches at once, and a failure
    // there waits the first delay again.
    r.control.on_disconnected();
    r.offer(vec![t2]);
    let out = r.poll_update_only(now);
    fail_at(&mut r, &out, now);
    now += 5 * MINUTE_MS;
    assert!(r.poll_update_only(now - 1).is_empty());
    assert_eq!(fetches(&r.poll_update_only(now)).len(), 1);
}

#[test]
fn a_deferred_apply_that_failed_is_tried_again_in_an_update_only_session() {
    let mut r = Rig::new();
    r.sink.set_defer(true);
    let t = r.release(Tables, 2, body(100, 1));
    r.offer(vec![t]);
    r.pump();
    assert!(r.begin(Tables, 2));
    assert!(r.finish(Tables, 2, Err(Reason::Apply)));
    assert_eq!(reports(&r.poll_update_only(0)).len(), 1);
    assert!(r.poll_update_only(5 * MINUTE_MS - 1).is_empty());
    assert_eq!(fetches(&r.poll_update_only(5 * MINUTE_MS)).len(), 1);
}

#[test]
fn what_was_refused_is_never_tried_again() {
    let mut r = Rig::new();
    let forged = r.release_by(&OTHER, Tables, 2, body(100, 0));
    // Its manifest verifies. The store inside does not, and the same bytes never would.
    let store = r.release(Trust, 2, sign_store(&store_of(2, &[RELEASE]), &[OTHER]));
    r.offer(vec![forged, store]);
    // A failed write first, so that there is a retry to call off.
    let f = fetches(&r.poll_update_only(0)).remove(0);
    let c = r.answer(&f);
    r.sink.fail_next_write();
    r.chunk(c);
    assert_eq!(
        reports(&r.poll_update_only(0)),
        [
            rep(Trust, 2, Outcome::Failed, Reason::Storage),
            refused(Tables, 2, Refusal::ThresholdNotMet),
        ]
    );
    let f = fetches(&r.poll_update_only(5 * MINUTE_MS)).remove(0);
    assert_eq!(f.kind, Trust as u32);
    let c = r.answer(&f);
    r.chunk(c);
    let day = 1440 * MINUTE_MS;
    assert_eq!(
        r.poll_update_only(day),
        [Envelope::of(Body::Report(refused(
            Trust,
            2,
            Refusal::ThresholdNotMet
        )))]
    );
    for days in 2..5 {
        assert!(r.poll_update_only(days * day).is_empty());
    }
}

#[test]
fn a_trust_store_tried_again_goes_before_a_download_under_way() {
    let mut r = Rig::new();
    let s = r.release(Trust, 2, sign_store(&store_of(2, &[RELEASE]), &[RELEASE]));
    let t = r.release(Tables, 2, body(40 * 1024, 9));
    r.offer(vec![s, t]);
    let f = fetches(&r.poll_update_only(0)).remove(0);
    let c = r.answer(&f);
    r.sink.fail_next_write();
    r.chunk(c);
    let f = fetches(&r.poll_update_only(0)).remove(0);
    assert_eq!((f.kind, f.offset), (Tables as u32, 0));
    let c = r.answer(&f);
    r.chunk(c);
    let out = r.poll_update_only(5 * MINUTE_MS);
    assert_eq!(fetches(&out)[0].kind, Trust as u32);
    let c = r.answer(&fetches(&out)[0]);
    assert_eq!(r.chunk(c), Event::TrustChanged);
    // The tables go on from what the sink held.
    let f = fetches(&r.poll_update_only(5 * MINUTE_MS)).remove(0);
    assert_eq!((f.kind, f.offset), (Tables as u32, MAX_CHUNK as u64));
}
