mod common;

use common::keys;
use common::unreadable::Unreadable;
use sl_core::device::{Device, DeviceConfig, OpenDeviceError};
use sl_core::framer::Limits;
use sl_core::mem_sink::MemSink;
use sl_core::mem_storage::MemStorage;
use sl_core::recorder::{EntryError, RecorderConfig, Restart};
use sl_core::session::{Phase, SessionError};
use sl_core::storage::StorageError;
use sl_core::trust::{OfferError, TRUST_SLOTS};
use sl_proto::artifact::{ArtifactKind, MAX_CHUNK, Outcome, Reason};
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::block::{Block, Define, Entry, EntryKind, Leap, TimeAnchor};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::manifest::Manifest;
use sl_proto::record::{AnchorSource, GapReason, Kind};
use sl_proto::refusal::Refusal;
use sl_proto::trust::TrustStore;
use sl_proto::value::{Value, ValueType};
use sl_proto::wire::{
    Body, Challenge, Chunk, DeviceState, Envelope, Offer, PROTOCOL_VERSION, Report, UpdateRequired,
    Welcome,
};

fn baseline() -> Vec<u8> {
    keys::baseline()
}

fn cfg(boot_id: u32) -> DeviceConfig {
    DeviceConfig {
        device_id: [3; 16],
        seed: [4; 32],
        hostname: "ingest.sim".into(),
        hardware_id: keys::HARDWARE_ID.into(),
        boot_id,
        restart: Restart::PowerCut,
        running: [0, 1, 1, 0],
        recorder: RecorderConfig::default(),
        limits: Limits::default(),
        compression: Compression::None,
        max_frames_per_poll: 32,
        control_lane: true,
    }
}

fn opened() -> Device<MemStorage, MemSink> {
    let storage = MemStorage::new(1 << 20);
    Device::open(cfg(1), storage, MemSink::new(), &baseline(), 0)
        .unwrap()
        .0
}

fn def() -> Define {
    Define {
        local_id: 1,
        stable_key: 0,
        path: "environment.depth.belowTransducer".into(),
        source: 0,
        value_type: ValueType::F64,
        unit: String::new(),
        kind: Kind::Linear,
        scale: None,
        heartbeat_ms: 60_000,
    }
}

#[test]
fn a_fresh_device_says_hello_with_what_it_runs() {
    let mut d = opened();
    assert_eq!(d.phase(), Phase::Disconnected);
    let hello = d.connect([9; 32], 0).expect("a hello");
    let Some(Body::Hello(h)) = hello.body else {
        panic!("not a hello")
    };
    assert_eq!(
        (
            h.config_version,
            h.table_version,
            h.firmware_version,
            h.trust_version
        ),
        (0, 1, 1, 1)
    );
    assert_eq!(h.device_id, vec![3; 16]);
    assert_eq!(d.phase(), Phase::AwaitChallenge);
    assert_eq!(d.running(ArtifactKind::Configuration), 0);
}

#[test]
fn sealed_samples_survive_into_parts_and_reopen() {
    let mut d = opened();
    d.sample(Class::P1, &def(), false, 10, Value::F64(4.5));
    let mut sealed = Vec::new();
    d.flush(20, &mut sealed).unwrap();
    assert_eq!(sealed.len(), 1);
    let end = sealed[0].first_seq + u64::from(sealed[0].count);
    assert_eq!(d.log().next_seq(Class::P1), end);
    let (storage, sink) = d.into_parts();
    let (d2, recovery, sealed) = Device::open(cfg(2), storage, sink, &baseline(), 5).unwrap();
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(d2.log().next_seq(Class::P1), end);
    // Ready to record: the time it was off is declared already.
    assert_eq!(sealed.len(), 1);
    let first = &d2.log().read_all(Class::P0).unwrap()[0];
    let gap = Block::decode_bounded(&first.block, 65_536).unwrap().gaps[0];
    assert_eq!(gap.reason, GapReason::PowerOff);
    assert_eq!(
        (gap.from_boot, gap.from_mono_ms, gap.to_mono_ms),
        (1, 0, 5),
        "from 10 s before the seal, or from 0 ms"
    );
}

#[test]
fn an_update_is_declared_as_one() {
    let mut d = opened();
    d.sample(Class::P1, &def(), false, 10, Value::F64(4.5));
    d.flush(20, &mut Vec::new()).unwrap();
    let (storage, sink) = d.into_parts();
    let after = DeviceConfig {
        restart: Restart::Update,
        ..cfg(2)
    };
    let (d, ..) = Device::open(after, storage, sink, &baseline(), 5).unwrap();
    let first = &d.log().read_all(Class::P0).unwrap()[0];
    let gap = Block::decode_bounded(&first.block, 65_536).unwrap().gaps[0];
    assert_eq!(gap.reason, GapReason::UpdateReboot);
}

#[test]
fn a_boot_id_that_does_not_go_up_is_refused_and_the_newest_is_named() {
    let mut d = Device::open(
        cfg(7),
        MemStorage::new(1 << 20),
        MemSink::new(),
        &baseline(),
        0,
    )
    .unwrap()
    .0;
    d.sample(Class::P1, &def(), false, 10, Value::F64(4.5));
    d.flush(20, &mut Vec::new()).unwrap();
    let (storage, _) = d.into_parts();
    let open = |boot| Device::open(cfg(boot), storage.clone(), MemSink::new(), &baseline(), 0);
    for boot in [6, 7] {
        let refused = open(boot).err();
        assert_eq!(refused, Some(OpenDeviceError::BootId { newest: 7 }));
    }
    assert!(open(8).is_ok());
}

#[test]
fn an_entry_is_recorded_and_one_the_format_cannot_hold_is_refused() {
    let mut d = opened();
    let entry = |text: String| Entry {
        mono_ms: 1,
        utc_ms: 2,
        kind: EntryKind::Note,
        text,
        attachments: Vec::new(),
    };
    d.entry(entry("engine oil changed".into())).unwrap();
    let too_long = d.entry(entry("x".repeat(1 << 20)));
    assert_eq!(too_long, Err(EntryError::TextTooLong));
    d.flush(20, &mut Vec::new()).unwrap();
    let first = &d.log().read_all(Class::P0).unwrap()[0];
    let block = Block::decode_bounded(&first.block, 65_536).unwrap();
    assert_eq!(block.entries, [entry("engine oil changed".into())]);
}

#[test]
fn an_offer_outside_an_active_session_is_the_sessions_and_drops_the_link() {
    let mut d = opened();
    d.connect([9; 32], 0).unwrap();
    let offer = Envelope {
        body: Some(Body::Offer(Offer::default())),
    };
    assert_eq!(d.receive(offer, 1), Err(SessionError::Unexpected));
    assert_eq!(d.phase(), Phase::Disconnected);
    assert!(d.poll(0).is_empty());
}

#[test]
fn a_device_without_a_control_lane_sends_offers_to_the_session() {
    let mut c = cfg(1);
    c.control_lane = false;
    let storage = MemStorage::new(1 << 20);
    let (mut d, ..) = Device::open(c, storage, MemSink::new(), &baseline(), 0).unwrap();
    assert!(!d.config().control_lane);
    assert!(d.poll(0).is_empty());
}

#[test]
fn the_public_key_is_the_seeds() {
    let d = opened();
    assert_eq!(d.public_key(), KeySigner::from_seed([4; 32]).public_key());
}

/// `d`, whose server has proved who it is and has not answered the Auth yet.
fn awaiting_welcome(mut d: Device<MemStorage, MemSink>) -> Device<MemStorage, MemSink> {
    let (binding, nonce) = ([9; 32], [7; 32]);
    d.connect(binding, 0).unwrap();
    let id = keys::identity(1, "ingest.sim", &keys::RELEASE);
    let challenge = Challenge {
        nonce: nonce.to_vec(),
        identity_cert: id.cert().to_vec(),
        identity_sig: id
            .sign_challenge(&binding, &nonce, &[3; 16], "ingest.sim")
            .to_vec(),
    };
    d.receive(Envelope::of(Body::Challenge(challenge)), 0)
        .unwrap();
    d
}

/// A device in an update-only session with a server that speaks `protocol_versions`.
fn update_only(protocol_versions: Vec<u32>) -> Device<MemStorage, MemSink> {
    let mut d = awaiting_welcome(opened());
    let update = UpdateRequired { protocol_versions };
    d.receive(Envelope::of(Body::UpdateRequired(update)), 0)
        .unwrap();
    assert_eq!(d.phase(), Phase::UpdateOnly);
    d
}

/// A device in an active session, its store fresh until `keys::FRESH_UNTIL_MS`.
fn active() -> Device<MemStorage, MemSink> {
    activated(opened())
}

/// `d` in an active session.
fn activated(d: Device<MemStorage, MemSink>) -> Device<MemStorage, MemSink> {
    let mut d = awaiting_welcome(d);
    let welcome = Welcome {
        protocol_version: PROTOCOL_VERSION,
        state: DeviceState::Active as i32,
        // Far past every artifact's life: a server's word on the time decides nothing here.
        server_time_ms: keys::FRESH_UNTIL_MS * 2,
        epoch: vec![4; 16],
        ..Default::default()
    };
    d.receive(Envelope::of(Body::Welcome(welcome.with_check())), 0)
        .unwrap();
    assert_eq!(d.phase(), Phase::Active);
    assert_eq!(d.server_anchors(), 1);
    d
}

fn anchor(mono_ms: u64, utc_ms: u64, source: AnchorSource) -> TimeAnchor {
    TimeAnchor {
        mono_ms,
        utc_ms,
        source,
        quality: 1,
        valid: true,
        leap: Leap::None,
    }
}

/// What the device answers at `now_ms` to an offer of tables 2, which `FRESH_UNTIL_MS` ends:
/// the refusal it reports, or `None` if it fetches them.
fn offered_tables(d: &mut Device<MemStorage, MemSink>, now_ms: u64) -> Option<u32> {
    let m = keys::manifest(ArtifactKind::Tables, 2, b"tables");
    let signed = vec![keys::sign_manifest(&m, &[keys::RELEASE])];
    let offer = Envelope::of(Body::Offer(Offer { signed }));
    assert_eq!(d.receive(offer, now_ms), Ok(vec![]));
    let out = d.poll(0);
    match &out[..] {
        [
            Envelope {
                body: Some(Body::Report(r)),
            },
        ] => Some(r.reason),
        [
            Envelope {
                body: Some(Body::Fetch(_)),
            },
        ] => None,
        other => panic!("{other:?}"),
    }
}

/// What the device answers to an offer of firmware 2, which speaks protocols 1 and 2.
fn offered_firmware(d: &mut Device<MemStorage, MemSink>) -> Envelope {
    let m = keys::manifest(ArtifactKind::Firmware, 2, b"firmware");
    assert_eq!(m.protocol_versions, [1, 2]);
    let signed = vec![keys::sign_manifest(&m, &[keys::RELEASE])];
    let offer = Envelope::of(Body::Offer(Offer { signed }));
    assert_eq!(d.receive(offer, 1), Ok(vec![]));
    let mut out = d.poll(1);
    assert_eq!(out.len(), 1);
    out.remove(0)
}

#[test]
fn an_update_only_session_installs_what_its_server_speaks() {
    // The one it shares is not the one this build speaks.
    let mut d = update_only(vec![1]);
    let Some(Body::Fetch(fetch)) = offered_firmware(&mut d).body else {
        panic!("expected a Fetch");
    };
    assert_eq!((fetch.version, fetch.offset), (2, 0));
    let mut d = update_only(vec![3]);
    let Some(Body::Report(report)) = offered_firmware(&mut d).body else {
        panic!("expected a Report");
    };
    assert_eq!(report.reason, u32::from(Refusal::Unsupported.code()));
    // It goes on recording.
    d.entry(Entry {
        mono_ms: 1,
        utc_ms: 2,
        kind: EntryKind::Note,
        text: "alongside".into(),
        attachments: Vec::new(),
    })
    .unwrap();
    let mut sealed = Vec::new();
    d.flush(20, &mut sealed).unwrap();
    assert!(!sealed.is_empty());
    assert!(d.poll(60_000).is_empty());
}

#[test]
fn only_gnss_time_makes_an_artifact_stale() {
    let stale = Some(u32::from(Refusal::Stale.code()));
    // No anchor but the server's.
    assert_eq!(offered_tables(&mut active(), 5_000), None);
    let mut d = active();
    for source in [
        AnchorSource::N2k,
        AnchorSource::Nmea0183,
        AnchorSource::Ntp,
        AnchorSource::Server,
        AnchorSource::Rtc,
    ] {
        d.anchor(anchor(0, keys::FRESH_UNTIL_MS * 2, source));
    }
    assert_eq!(offered_tables(&mut d, 5_000), None);

    // The anchor is carried forward by the device's own clock.
    let gnss = |d: &mut Device<_, _>| {
        d.anchor(anchor(
            1_000,
            keys::FRESH_UNTIL_MS - 4_000,
            AnchorSource::Gnss,
        ));
    };
    let mut d = active();
    gnss(&mut d);
    assert_eq!(offered_tables(&mut d, 5_000), None);
    let mut d = active();
    gnss(&mut d);
    assert_eq!(offered_tables(&mut d, 5_001), stale);
}

#[test]
fn the_latest_gnss_anchor_tells_the_time() {
    let mut d = active();
    let late = keys::FRESH_UNTIL_MS + 1;
    d.anchor(anchor(1_000, late, AnchorSource::Gnss));
    assert_eq!(d.trust_is_stale(1_000), Some(true));
    // An older one handed over late does not replace it.
    d.anchor(anchor(999, 5, AnchorSource::Gnss));
    assert_eq!(d.trust_is_stale(1_000), Some(true));
    d.anchor(anchor(1_000, 5, AnchorSource::Gnss));
    assert_eq!(d.trust_is_stale(1_000), Some(false));
}

#[test]
fn an_anchor_its_receiver_does_not_call_valid_tells_no_time() {
    let mut d = active();
    let no_fix = TimeAnchor {
        valid: false,
        ..anchor(1_000, keys::FRESH_UNTIL_MS + 1, AnchorSource::Gnss)
    };
    d.anchor(no_fix);
    assert_eq!(d.trust_is_stale(1_000), None);
    d.anchor(anchor(500, 5, AnchorSource::Gnss));
    d.anchor(no_fix);
    assert_eq!(
        d.trust_is_stale(1_000),
        Some(false),
        "the valid one is kept"
    );
    // It is recorded all the same, for whoever reads the data to judge.
    d.flush(2_000, &mut Vec::new()).unwrap();
    let first = &d.log().read_all(Class::P0).unwrap()[0];
    let block = Block::decode_bounded(&first.block, 65_536).unwrap();
    assert_eq!(block.anchors.iter().filter(|a| !a.valid).count(), 2);
}

#[test]
fn a_stale_trust_store_is_reported_and_still_used() {
    let mut d = active();
    assert_eq!(d.trust_is_stale(10), None);
    let next = TrustStore {
        fresh_until_ms: 1_000,
        ..keys::store_of(2, &[keys::RELEASE])
    };
    d.offer_trust(&keys::sign_store(&next, &[keys::RELEASE]))
        .unwrap();
    d.anchor(anchor(0, 1_000, AnchorSource::Gnss));
    assert_eq!(d.trust_is_stale(0), Some(false));
    assert_eq!(d.trust_is_stale(1), Some(true));
    // It still verifies what its keys signed.
    assert_eq!(offered_tables(&mut d, 1), None);
}

#[test]
fn an_unreadable_trust_slot_is_a_storage_fault_and_the_device_still_runs() {
    let store =
        |version| keys::sign_store(&keys::store_of(version, &[keys::RELEASE]), &[keys::RELEASE]);
    let mut d = opened();
    assert_eq!(d.take_storage_fault(), None);
    d.offer_trust(&store(2)).unwrap();
    d.offer_trust(&store(3)).unwrap();
    let (storage, sink) = d.into_parts();
    let storage = Unreadable::new(storage, &TRUST_SLOTS[1..]);
    let (mut d, ..) = Device::open(cfg(2), storage, sink, &baseline(), 0).unwrap();
    assert_eq!(d.trust().version, 2);
    assert_eq!(d.take_storage_fault(), Some(StorageError::Io));
    assert_eq!(d.take_storage_fault(), None);

    // A store it cannot keep is not used either, nor named in the Hello.
    assert_eq!(
        d.offer_trust(&store(4)),
        Err(OfferError::Storage(StorageError::Io))
    );
    let Some(Body::Hello(hello)) = d.connect([9; 32], 0).unwrap().body else {
        panic!("not a hello")
    };
    assert_eq!(hello.trust_version, 2);
    d.sample(Class::P1, &def(), false, 10, Value::F64(4.5));
    let mut sealed = Vec::new();
    d.flush(20, &mut sealed).unwrap();
    assert!(!sealed.is_empty());
}

#[test]
fn a_manifest_for_other_hardware_is_refused() {
    let mut d = active();
    let m = Manifest {
        hardware_id: "sl-other".into(),
        ..keys::manifest(ArtifactKind::Tables, 2, b"tables")
    };
    let signed = vec![keys::sign_manifest(&m, &[keys::RELEASE])];
    d.receive(Envelope::of(Body::Offer(Offer { signed })), 0)
        .unwrap();
    let out = d.poll(0);
    let Some(Body::Report(r)) = &out[0].body else {
        panic!("{out:?}");
    };
    assert_eq!(r.reason, u32::from(Refusal::WrongHardware.code()));
}

const STALE_MS: u64 = keys::FRESH_UNTIL_MS + 1;

/// Tables version `version`, fresh until `keys::FRESH_UNTIL_MS`, whose body is two chunks.
fn tables(version: u32) -> (Vec<u8>, Vec<u8>) {
    let body = vec![version as u8; MAX_CHUNK + 100];
    let m = keys::manifest(ArtifactKind::Tables, version, &body);
    (keys::sign_manifest(&m, &[keys::RELEASE]), body)
}

fn offer(d: &mut Device<MemStorage, MemSink>, signed: &[&Vec<u8>], now_ms: u64) {
    let signed = signed.iter().map(|s| s.to_vec()).collect();
    d.receive(Envelope::of(Body::Offer(Offer { signed })), now_ms)
        .unwrap();
}

/// The offset of the one `Fetch` a poll at `now_ms` sends, which must be all it sends.
fn fetched(d: &mut Device<MemStorage, MemSink>, version: u32, now_ms: u64) -> u64 {
    let out = d.poll(now_ms);
    let [
        Envelope {
            body: Some(Body::Fetch(f)),
        },
    ] = &out[..]
    else {
        panic!("not one fetch: {out:?}");
    };
    assert_eq!((f.kind, f.version), (ArtifactKind::Tables as u32, version));
    f.offset
}

fn chunk(d: &mut Device<MemStorage, MemSink>, version: u32, body: &[u8], at: u64, now_ms: u64) {
    let from = at as usize;
    let chunk = Chunk {
        kind: ArtifactKind::Tables as u32,
        version,
        offset: at,
        bytes: body[from..(from + MAX_CHUNK).min(body.len())].to_vec(),
    };
    d.receive(Envelope::of(Body::Chunk(chunk)), now_ms).unwrap();
}

/// Fetch and answer until nothing more is asked for.
fn download(d: &mut Device<MemStorage, MemSink>, version: u32, body: &[u8], now_ms: u64) {
    for at in [0, MAX_CHUNK as u64] {
        assert_eq!(fetched(d, version, now_ms), at);
        chunk(d, version, body, at, now_ms);
    }
}

fn report(version: u32, outcome: Outcome, reason: u32) -> Envelope {
    Envelope::of(Body::Report(Report {
        kind: ArtifactKind::Tables as u32,
        version,
        outcome: outcome as u32,
        reason,
    }))
}

fn stale(version: u32) -> Envelope {
    report(version, Outcome::Refused, Refusal::Stale.code().into())
}

#[test]
fn tables_found_stale_after_the_offer_are_never_fetched() {
    // The first anchor comes after the Offer.
    let (t, _) = tables(2);
    let mut d = active();
    offer(&mut d, &[&t], 0);
    d.anchor(anchor(1, STALE_MS, AnchorSource::Gnss));
    assert_eq!(d.poll(1), [stale(2)]);
    assert!(d.poll(2).is_empty());
    offer(&mut d, &[&t], 3);
    assert!(d.poll(3).is_empty(), "reported once a session");

    // Or the time passes with no new anchor.
    let mut d = active();
    d.anchor(anchor(0, keys::FRESH_UNTIL_MS, AnchorSource::Gnss));
    offer(&mut d, &[&t], 0);
    assert_eq!(d.poll(1), [stale(2)]);
}

#[test]
fn tables_that_go_stale_between_the_fetch_and_the_last_chunk_are_not_applied() {
    let (t, body) = tables(2);
    let mut d = active();
    offer(&mut d, &[&t], 0);
    assert_eq!(fetched(&mut d, 2, 0), 0);
    chunk(&mut d, 2, &body, 0, 0);
    let at = fetched(&mut d, 2, 0);
    d.anchor(anchor(1, STALE_MS, AnchorSource::Gnss));
    chunk(&mut d, 2, &body, at, 1);
    assert!(d.sink().applied().is_empty());
    assert_eq!(d.running(ArtifactKind::Tables), 1);
    assert_eq!(d.poll(1), [stale(2)]);
    assert!(d.poll(2).is_empty());
}

#[test]
fn a_fetch_in_flight_for_tables_gone_stale_still_holds_back_the_next() {
    let (t2, body2) = tables(2);
    let body3 = vec![3; MAX_CHUNK + 100];
    let m3 = Manifest {
        fresh_until_ms: Some(u64::MAX),
        ..keys::manifest(ArtifactKind::Tables, 3, &body3)
    };
    let t3 = keys::sign_manifest(&m3, &[keys::RELEASE]);
    let mut d = active();
    offer(&mut d, &[&t2], 0);
    assert_eq!(fetched(&mut d, 2, 0), 0);
    chunk(&mut d, 2, &body2, 0, 0);
    let at = fetched(&mut d, 2, 0);
    d.anchor(anchor(1, STALE_MS, AnchorSource::Gnss));
    assert_eq!(d.poll(1), [stale(2)], "reported while the Fetch is out");
    offer(&mut d, &[&t3], 1);
    assert!(d.poll(1).is_empty(), "one Fetch at a time");
    chunk(&mut d, 2, &body2, at, 1);
    // What the sink still held of version 2 is discarded.
    download(&mut d, 3, &body3, 1);
    assert_eq!(d.sink().applied(), [(m3, body3)]);
    assert_eq!(d.poll(1), [report(3, Outcome::Applied, 0)]);
}

/// A device whose sink deferred tables version 2, fresh as far as it knows.
fn deferring() -> (Device<MemStorage, MemSink>, Vec<u8>) {
    let (t, body) = tables(2);
    let mut d = active();
    d.sink_mut().set_defer(true);
    offer(&mut d, &[&t], 0);
    download(&mut d, 2, &body, 0);
    assert!(d.control().is_deferred(ArtifactKind::Tables, 2));
    assert!(d.poll(0).is_empty());
    (d, t)
}

fn begin(d: &mut Device<MemStorage, MemSink>, now_ms: u64) -> bool {
    d.begin_activation(ArtifactKind::Tables, 2, now_ms)
}

fn finish(d: &mut Device<MemStorage, MemSink>, result: Result<(), Reason>) -> bool {
    d.finish_activation(ArtifactKind::Tables, 2, result)
}

/// The version of the tables that the next Hello names.
fn said_to_run(d: &mut Device<MemStorage, MemSink>) -> u32 {
    let Some(Body::Hello(hello)) = d.connect([8; 32], 9).unwrap().body else {
        panic!("not a Hello");
    };
    hello.table_version
}

#[test]
fn nothing_is_reported_between_the_permission_and_the_result() {
    let (mut d, t) = deferring();
    assert!(begin(&mut d, 1));
    offer(&mut d, &[&t], 1);
    assert!(d.poll(1).is_empty());
    assert_eq!(d.running(ArtifactKind::Tables), 1);

    assert!(finish(&mut d, Ok(())));
    assert_eq!(d.running(ArtifactKind::Tables), 2);
    assert_eq!(d.poll(2), [report(2, Outcome::Applied, 0)]);
    d.disconnect();
    assert_eq!(said_to_run(&mut d), 2);
}

#[test]
fn an_activation_that_fails_is_reported_failed_and_changes_nothing_that_runs() {
    let (mut d, t) = deferring();
    assert!(begin(&mut d, 1));
    assert!(finish(&mut d, Err(Reason::Apply)));
    assert_eq!(d.running(ArtifactKind::Tables), 1);
    let failed = report(2, Outcome::Failed, Reason::Apply as u32);
    assert_eq!(d.poll(1), [failed]);
    // Not again in this session, but in the next.
    offer(&mut d, &[&t], 1);
    assert!(d.poll(1).is_empty());
    d.disconnect();
    assert_eq!(said_to_run(&mut d), 1);
}

#[test]
fn a_power_cut_between_the_two_steps_leaves_nothing_reported_as_applied() {
    let (mut d, _) = deferring();
    assert!(begin(&mut d, 1));
    assert!(d.poll(1).is_empty(), "what a poll sends the server has");
    let (storage, sink) = d.into_parts();
    let (mut d, ..) = Device::open(cfg(2), storage, sink, &baseline(), 0).unwrap();
    assert_eq!(d.running(ArtifactKind::Tables), 1);
    // The deferral went with the power, so a late result is not taken.
    assert!(!finish(&mut d, Ok(())));
    assert_eq!(d.running(ArtifactKind::Tables), 1);
    let mut d = activated(d);
    assert!(d.poll(1).is_empty());
}

/// A device restarted to make tables version 2 active, which opens as running `running`, and
/// the signed manifest of those tables.
fn restarted(running: u32) -> (Device<MemStorage, MemSink>, Vec<u8>) {
    let (mut d, t) = deferring();
    assert!(begin(&mut d, 1));
    let (storage, sink) = d.into_parts();
    let mut after = DeviceConfig {
        restart: Restart::Update,
        ..cfg(2)
    };
    after.running[ArtifactKind::Tables.index()] = running;
    let (d, ..) = Device::open(after, storage, sink, &baseline(), 0).unwrap();
    assert!(!d.control().is_deferred(ArtifactKind::Tables, 2));
    (d, t)
}

#[test]
fn what_a_restart_made_active_is_reported_applied_after_it() {
    // Whether or not the shell opened the device with the new version already.
    for running in [1, 2] {
        let (mut d, t) = restarted(running);
        d.report_applied(ArtifactKind::Tables, 2);
        assert_eq!(d.running(ArtifactKind::Tables), 2);
        assert_eq!(said_to_run(&mut d), 2);
        d.disconnect();

        let mut d = activated(d);
        assert_eq!(d.poll(1), [report(2, Outcome::Applied, 0)]);
        offer(&mut d, &[&t], 1);
        assert!(d.poll(1).is_empty(), "reported once, and not fetched");

        // A late word on an older version does not lower what the Hello names.
        d.report_applied(ArtifactKind::Tables, 1);
        d.disconnect();
        assert_eq!(said_to_run(&mut d), 2);
    }
}

#[test]
fn what_failed_across_a_restart_is_reported_failed_after_it() {
    let (mut d, t) = restarted(1);
    d.report_failed(ArtifactKind::Tables, 2, Reason::Apply, 0);
    assert_eq!(d.running(ArtifactKind::Tables), 1);

    let mut d = activated(d);
    let failed = report(2, Outcome::Failed, Reason::Apply as u32);
    assert_eq!(d.poll(1), [failed]);
    offer(&mut d, &[&t], 1);
    assert!(d.poll(1).is_empty(), "not fetched again in this session");
    d.disconnect();
    assert_eq!(said_to_run(&mut d), 1);
}

#[test]
fn a_deferred_apply_that_went_stale_is_refused_the_permission() {
    let (mut d, t) = deferring();
    d.anchor(anchor(1, STALE_MS, AnchorSource::Gnss));
    assert!(!begin(&mut d, 1));
    assert_eq!(d.running(ArtifactKind::Tables), 1);
    assert!(!d.control().is_deferred(ArtifactKind::Tables, 2));
    assert_eq!(d.poll(1), [stale(2)]);
    assert!(!begin(&mut d, 1));
    assert!(!finish(&mut d, Ok(())));
    offer(&mut d, &[&t], 1);
    assert!(d.poll(1).is_empty(), "reported once a session");
}

#[test]
fn a_deferred_apply_is_refused_as_soon_as_it_is_known_stale() {
    let (mut d, _) = deferring();
    d.anchor(anchor(1, STALE_MS, AnchorSource::Gnss));
    assert_eq!(d.poll(1), [stale(2)]);
    assert!(!begin(&mut d, 1));
    assert!(d.poll(1).is_empty());
}

#[test]
fn a_deferred_apply_that_failed_is_reported_failed_though_stale() {
    let (mut d, _) = deferring();
    assert!(begin(&mut d, 1));
    d.anchor(anchor(1, STALE_MS, AnchorSource::Gnss));
    assert!(finish(&mut d, Err(Reason::Apply)));
    let failed = report(2, Outcome::Failed, Reason::Apply as u32);
    assert_eq!(d.poll(1), [failed]);
}

#[test]
fn without_a_valid_anchor_freshness_is_not_checked() {
    let (mut d, _) = deferring();
    d.anchor(anchor(1, STALE_MS, AnchorSource::Server));
    d.anchor(TimeAnchor {
        valid: false,
        ..anchor(1, STALE_MS, AnchorSource::Gnss)
    });
    assert!(d.poll(1).is_empty());
    assert!(begin(&mut d, 1));
    assert!(finish(&mut d, Ok(())));
    assert_eq!(d.poll(1), [report(2, Outcome::Applied, 0)]);
}

#[test]
fn what_already_runs_is_not_reported_stale_later() {
    let (t, body) = tables(2);
    let mut d = active();
    offer(&mut d, &[&t], 0);
    download(&mut d, 2, &body, 0);
    assert_eq!(d.poll(0), [report(2, Outcome::Applied, 0)]);
    d.anchor(anchor(1, STALE_MS, AnchorSource::Gnss));
    assert!(d.poll(1).is_empty());
    offer(&mut d, &[&t], 1);
    assert!(d.poll(1).is_empty());
    assert_eq!(d.running(ArtifactKind::Tables), 2);
}

/// The first delay of spec 4.5: five minutes.
const FIRST_RETRY_MS: u64 = 300_000;

/// Tables 2 offered at 0 to `d` and served twice with a wrong body, which the device reports.
fn failed_tables(d: &mut Device<MemStorage, MemSink>) -> (Vec<u8>, Vec<u8>) {
    let (t, body) = tables(2);
    offer(d, &[&t], 0);
    let wrong = vec![0; body.len()];
    download(d, 2, &wrong, 0);
    download(d, 2, &wrong, 0);
    let failed = report(2, Outcome::Failed, Reason::Hash as u32);
    assert_eq!(d.poll(0), [failed]);
    (t, body)
}

#[test]
fn an_update_only_session_tries_a_failed_update_again_after_the_delay() {
    let mut d = update_only(vec![1]);
    let (t, body) = failed_tables(&mut d);
    assert!(d.poll(FIRST_RETRY_MS - 1).is_empty());
    offer(&mut d, &[&t], FIRST_RETRY_MS - 1);
    assert!(
        d.poll(FIRST_RETRY_MS - 1).is_empty(),
        "another Offer does not shorten the delay"
    );
    // The sink holds the whole wrong body: its last byte is asked for, its hash fails, and the
    // body is fetched once more.
    let last = body.len() as u64 - 1;
    assert_eq!(fetched(&mut d, 2, FIRST_RETRY_MS), last);
    chunk(&mut d, 2, &body, last, FIRST_RETRY_MS);
    download(&mut d, 2, &body, FIRST_RETRY_MS);
    assert_eq!(d.running(ArtifactKind::Tables), 2);
    assert_eq!(
        d.poll(FIRST_RETRY_MS),
        [report(2, Outcome::Applied, Reason::None as u32)]
    );
    assert!(d.poll(FIRST_RETRY_MS * 1_000).is_empty());
}

#[test]
fn an_active_session_never_tries_a_failed_update_again() {
    let mut d = active();
    let (t, _) = failed_tables(&mut d);
    assert!(d.poll(FIRST_RETRY_MS).is_empty());
    offer(&mut d, &[&t], FIRST_RETRY_MS * 1_000);
    assert!(d.poll(FIRST_RETRY_MS * 1_000).is_empty());
}

#[test]
fn a_failed_update_gone_stale_is_refused_when_its_delay_ends() {
    let mut d = update_only(vec![1]);
    failed_tables(&mut d);
    d.anchor(anchor(1, STALE_MS, AnchorSource::Gnss));
    assert!(d.poll(FIRST_RETRY_MS - 1).is_empty());
    assert_eq!(d.poll(FIRST_RETRY_MS), [stale(2)]);
    assert!(d.poll(FIRST_RETRY_MS * 1_000).is_empty());
}
