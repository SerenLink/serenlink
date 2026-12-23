mod common;

use common::keys;
use sl_core::device::{Device, DeviceConfig};
use sl_core::mem_sink::MemSink;
use sl_core::mem_storage::MemStorage;
use sl_core::recorder::RecorderConfig;
use sl_core::session::{Phase, SessionError};
use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::ids::Class;
use sl_proto::record::{AnchorSource, Define, Kind, TimeAnchor};
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::trust::TrustStore;
use sl_proto::value::{Value, ValueType};
use sl_proto::wire::{Body, Challenge, DeviceState, Envelope, Offer, Welcome};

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
        running: [0, 1, 1, 0],
        recorder: RecorderConfig::default(),
        max_batches_per_poll: 32,
        control_lane: true,
    }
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
    }
}

#[test]
fn a_fresh_device_says_hello_with_what_it_runs() {
    let (mut d, _) = Device::open(
        cfg(1),
        MemStorage::new(1 << 20),
        MemSink::new(),
        &baseline(),
    )
    .unwrap();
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
    let (mut d, _) = Device::open(
        cfg(1),
        MemStorage::new(1 << 20),
        MemSink::new(),
        &baseline(),
    )
    .unwrap();
    d.sample(Class::P1, &def(), 10, Value::F64(4.5));
    let mut sealed = Vec::new();
    d.flush(20, &mut sealed).unwrap();
    assert_eq!(sealed.len(), 1);
    let end = sealed[0].first_seq + u64::from(sealed[0].count);
    assert_eq!(d.log().next_seq(Class::P1), end);
    let (storage, sink) = d.into_parts();
    let (d2, recovery) = Device::open(cfg(2), storage, sink, &baseline()).unwrap();
    assert_eq!(recovery.truncated_bytes, [0; 3]);
    assert_eq!(d2.log().next_seq(Class::P1), end);
}

#[test]
fn an_offer_outside_an_active_session_is_the_sessions_and_drops_the_link() {
    let (mut d, _) = Device::open(
        cfg(1),
        MemStorage::new(1 << 20),
        MemSink::new(),
        &baseline(),
    )
    .unwrap();
    d.connect([9; 32], 0).unwrap();
    let offer = Envelope {
        body: Some(Body::Offer(Offer::default())),
    };
    assert_eq!(d.receive(offer, 1), Err(SessionError::Unexpected));
    assert_eq!(d.phase(), Phase::Disconnected);
    assert!(d.poll().is_empty());
}

#[test]
fn a_device_without_a_control_lane_sends_offers_to_the_session() {
    let mut c = cfg(1);
    c.control_lane = false;
    let (mut d, _) =
        Device::open(c, MemStorage::new(1 << 20), MemSink::new(), &baseline()).unwrap();
    assert!(!d.config().control_lane);
    assert!(d.poll().is_empty());
}

#[test]
fn the_public_key_is_the_seeds() {
    let (d, _) = Device::open(
        cfg(1),
        MemStorage::new(1 << 20),
        MemSink::new(),
        &baseline(),
    )
    .unwrap();
    assert_eq!(d.public_key(), KeySigner::from_seed([4; 32]).public_key());
}

/// A device in an active session, its store fresh until `keys::FRESH_UNTIL_MS`.
fn active() -> Device<MemStorage, MemSink> {
    let storage = MemStorage::new(1 << 20);
    let (mut d, _) = Device::open(cfg(1), storage, MemSink::new(), &baseline()).unwrap();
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
    let welcome = Welcome {
        protocol_version: 1,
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
    }
}

/// What the device answers at `now_ms` to an offer of tables 2, which `FRESH_UNTIL_MS` ends:
/// the refusal it reports, or `None` if it fetches them.
fn offered_tables(d: &mut Device<MemStorage, MemSink>, now_ms: u64) -> Option<u32> {
    let m = keys::manifest(ArtifactKind::Tables, 2, b"tables");
    let signed = vec![keys::sign_manifest(&m, &[keys::RELEASE])];
    let offer = Envelope::of(Body::Offer(Offer { signed }));
    assert_eq!(d.receive(offer, now_ms), Ok(vec![]));
    let out = d.poll();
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
fn a_manifest_for_other_hardware_is_refused() {
    let mut d = active();
    let m = Manifest {
        hardware_id: "sl-other".into(),
        ..keys::manifest(ArtifactKind::Tables, 2, b"tables")
    };
    let signed = vec![keys::sign_manifest(&m, &[keys::RELEASE])];
    d.receive(Envelope::of(Body::Offer(Offer { signed })), 0)
        .unwrap();
    let out = d.poll();
    let Some(Body::Report(r)) = &out[0].body else {
        panic!("{out:?}");
    };
    assert_eq!(r.reason, u32::from(Refusal::WrongHardware.code()));
}
