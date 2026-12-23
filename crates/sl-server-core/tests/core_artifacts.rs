//! The control lane in the core: Offers after the Welcome and on fleet
//! or device changes, Fetches answered with Chunks read from the store, Reports kept.
mod common;

use common::{DEVICE, GRANT, HOST, commit_all, record, sent, signer, with_config};
use sl_proto::artifact::{ArtifactKind, MAX_CHUNK, Manifest, Outcome, Reason};
use sl_proto::auth::{Signer, auth_message};
use sl_proto::wire::{Auth, Body, Chunk, DeviceState, Envelope, Fetch, Hello, Offer, Report};
use sl_server_core::entropy::CounterEntropy;
use sl_server_core::machine::{Config, Core, Output};
use sl_server_core::mem_store::MemStore;
use sl_server_core::store::{
    ArtifactReport, ArtifactSet, CommitRequest, CommitResult, DeviceRecord, Store, StoreError,
    TestStore,
};
use sl_server_core::sync_gateway::{SyncGateway, Witness};
use sl_server_core::test_identity::{self, RELEASE_KEY_ID, RELEASE_SEED};
use sl_server_core::types::{Alert, DeviceKey, Epoch, Reply, SessionId};

const OTHER: DeviceKey = [0xd2; 16];
const BINDING: [u8; 32] = [0xB1; 32];

type Gateway = SyncGateway<MemStore>;

fn gateway() -> Gateway {
    let mut g = SyncGateway::new(
        MemStore::new(),
        Config::reference(HOST, GRANT),
        Box::new(CounterEntropy::default()),
        Witness::Never,
    );
    g.register(DEVICE, signer().public_key(), DeviceState::Active)
        .unwrap();
    g.register(OTHER, signer().public_key(), DeviceState::Active)
        .unwrap();
    g
}

fn body(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn release(kind: ArtifactKind, version: u32, body: &[u8]) -> Manifest {
    Manifest::sign_release(kind, version, body, RELEASE_KEY_ID, &RELEASE_SEED)
}

fn config_for(device: &DeviceKey, version: u32, body: &[u8]) -> Manifest {
    Manifest::sign_config(device, version, body, &test_identity::identity(HOST))
}

/// Publish a release artifact and make it the fleet default; returns its manifest.
fn fleet(g: &mut Gateway, kind: ArtifactKind, version: u32, b: &[u8]) -> Manifest {
    let m = release(kind, version, b);
    g.publish(&m, b).unwrap();
    g.set_fleet(kind, Some(version)).unwrap();
    m
}

/// Hello versions by `ArtifactKind::index`: configuration, tables, firmware, trust.
fn hello_with(device: DeviceKey, versions: [u32; 4]) -> Envelope {
    Envelope::of(Body::Hello(Hello {
        protocol_versions: vec![1],
        device_id: device.to_vec(),
        config_version: versions[0],
        table_version: versions[1],
        firmware_version: versions[2],
        trust_version: versions[3],
        ..Hello::default()
    }))
}

fn auth_for(device: &DeviceKey, nonce: &[u8]) -> Envelope {
    let signature = signer()
        .sign(&auth_message(nonce, device, HOST, &BINDING))
        .to_vec();
    Envelope::of(Body::Auth(Auth { signature }))
}

/// Hello and Auth as `device`; returns the session and the bodies the Auth was answered with.
fn session_as<S: Store>(
    g: &mut SyncGateway<S>,
    device: DeviceKey,
    versions: [u32; 4],
) -> (SessionId, Vec<Body>) {
    let sid = g.connect(BINDING);
    let reply = g.on_message(sid, hello_with(device, versions));
    let Some(Body::Challenge(challenge)) = reply.out[0].body.clone() else {
        panic!("expected a Challenge, got {:?}", reply.out)
    };
    let reply = g.on_message(sid, auth_for(&device, &challenge.nonce));
    assert!(!reply.close, "{reply:?}");
    (sid, bodies(&reply))
}

fn session(g: &mut Gateway, versions: [u32; 4]) -> (SessionId, Vec<Body>) {
    session_as(g, DEVICE, versions)
}

fn bodies(reply: &Reply) -> Vec<Body> {
    reply.out.iter().filter_map(|e| e.body.clone()).collect()
}

fn offers(bodies: &[Body]) -> Vec<Offer> {
    bodies
        .iter()
        .filter_map(|b| match b {
            Body::Offer(o) => Some(o.clone()),
            _ => None,
        })
        .collect()
}

fn chunks(bodies: &[Body]) -> Vec<Chunk> {
    bodies
        .iter()
        .filter_map(|b| match b {
            Body::Chunk(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

/// Offers deferred for `sid` (sent outside its own exchange).
fn deferred_offers(g: &mut Gateway, sid: SessionId) -> Vec<Offer> {
    let bodies: Vec<Body> = g
        .take_deferred()
        .into_iter()
        .filter(|d| d.sid == sid)
        .flat_map(|d| d.out)
        .filter_map(|e| e.body)
        .collect();
    offers(&bodies)
}

fn fetch(kind: ArtifactKind, version: u32, offset: u64) -> Envelope {
    Envelope::of(Body::Fetch(Fetch {
        kind: kind as u32,
        version,
        offset,
    }))
}

fn report(kind: u32, version: u32, outcome: u32, reason: u32) -> Envelope {
    Envelope::of(Body::Report(Report {
        kind,
        version,
        outcome,
        reason,
    }))
}

#[test]
fn nothing_is_offered_when_nothing_is_wanted() {
    let mut g = gateway();
    let (_, out) = session(&mut g, [0; 4]);
    assert!(matches!(out[0], Body::Welcome(_)));
    assert!(offers(&out).is_empty(), "{out:?}");

    // What the device already runs is not offered either.
    fleet(&mut g, ArtifactKind::Tables, 2, &body(100, 1));
    let (_, out) = session(&mut g, [0, 2, 0, 0]);
    assert!(offers(&out).is_empty(), "{out:?}");
}

#[test]
fn the_offer_follows_the_welcome_and_skips_what_the_hello_runs() {
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Tables, 2, &body(100, 1));
    let firmware = fleet(&mut g, ArtifactKind::Firmware, 1, &body(200, 2));
    let (_, out) = session(&mut g, [0, 2, 0, 0]);
    assert!(matches!(out[0], Body::Welcome(_)));
    assert!(
        out[1..4].iter().all(|b| matches!(b, Body::Credit(_))),
        "{out:?}"
    );
    assert_eq!(
        out[4..],
        [Body::Offer(Offer {
            manifests: vec![firmware],
            ..Default::default()
        })]
    );
}

#[test]
fn a_pin_overrides_the_fleet() {
    let mut g = gateway();
    let old = release(ArtifactKind::Tables, 2, &body(100, 1));
    g.publish(&old, &body(100, 1)).unwrap();
    fleet(&mut g, ArtifactKind::Tables, 3, &body(100, 3));
    g.set_device_artifact(&DEVICE, ArtifactKind::Tables, Some(2))
        .unwrap();
    let (_, out) = session(&mut g, [0, 1, 0, 0]);
    assert_eq!(
        offers(&out),
        [Offer {
            manifests: vec![old],
            ..Default::default()
        }]
    );
    // Another device follows the fleet.
    let (_, out) = session_as(&mut g, OTHER, [0, 1, 0, 0]);
    assert_eq!(offers(&out)[0].manifests[0].version, 3);
}

#[test]
fn configuration_is_per_device() {
    let mut g = gateway();
    let cfg = config_for(&DEVICE, 1, &body(50, 4));
    g.publish(&cfg, &body(50, 4)).unwrap();
    g.set_device_artifact(&DEVICE, ArtifactKind::Configuration, Some(1))
        .unwrap();
    let (_, out) = session(&mut g, [0; 4]);
    assert_eq!(
        offers(&out),
        [Offer {
            manifests: vec![cfg],
            ..Default::default()
        }]
    );
    let (_, out) = session_as(&mut g, OTHER, [0; 4]);
    assert!(offers(&out).is_empty(), "{out:?}");
}

#[test]
fn the_offer_holds_every_kind_in_kind_order() {
    let mut g = gateway();
    let trust = fleet(&mut g, ArtifactKind::Trust, 2, &body(100, 9));
    let firmware = fleet(&mut g, ArtifactKind::Firmware, 1, &body(100, 8));
    let tables = fleet(&mut g, ArtifactKind::Tables, 1, &body(100, 7));
    let cfg = config_for(&DEVICE, 1, &body(50, 4));
    g.publish(&cfg, &body(50, 4)).unwrap();
    g.set_device_artifact(&DEVICE, ArtifactKind::Configuration, Some(1))
        .unwrap();
    let (_, out) = session(&mut g, [0, 0, 0, 1]);
    assert_eq!(
        offers(&out),
        [Offer {
            manifests: vec![cfg, tables, firmware, trust],
            ..Default::default()
        }]
    );
}

#[test]
fn a_fleet_change_reoffers_mid_session() {
    let mut g = gateway();
    let (sid, out) = session(&mut g, [0; 4]);
    assert!(offers(&out).is_empty());
    let firmware = fleet(&mut g, ArtifactKind::Firmware, 1, &body(100, 2));
    assert_eq!(
        deferred_offers(&mut g, sid),
        [Offer {
            manifests: vec![firmware],
            ..Default::default()
        }]
    );
    // The same set again is not offered again.
    g.set_fleet(ArtifactKind::Firmware, Some(1)).unwrap();
    assert!(deferred_offers(&mut g, sid).is_empty());
}

#[test]
fn a_pin_change_reoffers_mid_session() {
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Tables, 3, &body(100, 3));
    let old = release(ArtifactKind::Tables, 2, &body(100, 1));
    g.publish(&old, &body(100, 1)).unwrap();
    let (sid, out) = session(&mut g, [0; 4]);
    assert_eq!(offers(&out)[0].manifests[0].version, 3);
    g.set_device_artifact(&DEVICE, ArtifactKind::Tables, Some(2))
        .unwrap();
    assert_eq!(
        deferred_offers(&mut g, sid),
        [Offer {
            manifests: vec![old],
            ..Default::default()
        }]
    );
}

/// A version the device reports applied is what its session runs from then on: a pin cleared
/// back to an older fleet default offers nothing older, and a failed report raises nothing.
#[test]
fn an_applied_report_raises_what_the_session_runs() {
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Tables, 3, &body(100, 3));
    let pinned = release(ArtifactKind::Tables, 5, &body(100, 5));
    g.publish(&pinned, &body(100, 5)).unwrap();
    g.set_device_artifact(&DEVICE, ArtifactKind::Tables, Some(5))
        .unwrap();
    let (sid, out) = session(&mut g, [0, 1, 0, 0]);
    assert_eq!(
        offers(&out),
        [Offer {
            manifests: vec![pinned],
            ..Default::default()
        }]
    );

    // A failure raises nothing; the applied report does.
    let reply = g.on_message(
        sid,
        report(ArtifactKind::Tables as u32, 5, Outcome::Failed as u32, 6),
    );
    assert!(!reply.close);
    let reply = g.on_message(
        sid,
        report(ArtifactKind::Tables as u32, 5, Outcome::Applied as u32, 0),
    );
    assert!(!reply.close);
    assert!(
        offers(&bodies(&reply)).is_empty(),
        "a report sends no Offer"
    );

    // Back to the fleet default, version 3: older than what runs, so not offered.
    g.set_device_artifact(&DEVICE, ArtifactKind::Tables, None)
        .unwrap();
    assert_eq!(
        deferred_offers(&mut g, sid),
        [Offer {
            manifests: vec![],
            ..Default::default()
        }]
    );
}

#[test]
fn clearing_the_last_wanted_artifact_offers_nothing_explicitly() {
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Firmware, 1, &body(100, 2));
    let (sid, out) = session(&mut g, [0; 4]);
    assert_eq!(offers(&out).len(), 1);
    g.set_fleet(ArtifactKind::Firmware, None).unwrap();
    assert_eq!(
        deferred_offers(&mut g, sid),
        [Offer {
            manifests: vec![],
            ..Default::default()
        }]
    );
}

#[test]
fn a_fetch_is_answered_with_its_chunk() {
    let mut g = gateway();
    let b = body(40_000, 5);
    fleet(&mut g, ArtifactKind::Firmware, 1, &b);
    let (sid, _) = session(&mut g, [0; 4]);
    let reply = g.on_message(sid, fetch(ArtifactKind::Firmware, 1, 0));
    assert!(!reply.close);
    assert_eq!(
        chunks(&bodies(&reply)),
        [Chunk {
            kind: ArtifactKind::Firmware as u32,
            version: 1,
            offset: 0,
            bytes: b[..MAX_CHUNK].to_vec(),
        }]
    );
    let reply = g.on_message(sid, fetch(ArtifactKind::Firmware, 1, 32_768));
    let got = chunks(&bodies(&reply));
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].offset, 32_768);
    assert_eq!(got[0].bytes.len(), 7_232);
    assert_eq!(got[0].bytes, b[32_768..]);
}

#[test]
fn a_stale_fetch_gets_an_empty_chunk() {
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Firmware, 1, &body(100, 2));
    let (sid, _) = session(&mut g, [0; 4]);
    let reply = g.on_message(sid, fetch(ArtifactKind::Firmware, 2, 0));
    assert!(!reply.close);
    assert_eq!(
        chunks(&bodies(&reply)),
        [Chunk {
            kind: ArtifactKind::Firmware as u32,
            version: 2,
            offset: 0,
            bytes: vec![],
        }]
    );
    // A kind never offered, the same.
    let reply = g.on_message(sid, fetch(ArtifactKind::Tables, 1, 10));
    assert!(!reply.close);
    assert!(chunks(&bodies(&reply))[0].bytes.is_empty());
    // Withdrawn after the offer: empty as well.
    g.set_fleet(ArtifactKind::Firmware, None).unwrap();
    let reply = g.on_message(sid, fetch(ArtifactKind::Firmware, 1, 0));
    assert!(!reply.close);
    assert!(chunks(&bodies(&reply))[0].bytes.is_empty());
}

/// A core whose fleet holds a 40,000-byte firmware, with session 1 active.
fn active_core_with_firmware() -> (Core, Manifest) {
    let b = body(40_000, 5);
    let m = release(ArtifactKind::Firmware, 1, &b);
    let mut core = with_config(Config {
        fleet: ArtifactSet::from([(ArtifactKind::Firmware, m.clone())]),
        ..Config::reference(HOST, GRANT)
    });
    let out = common::handshake(&mut core, 1, &record(DeviceState::Active), &[], [0; 3]);
    let out = commit_all(&mut core, &out, 1);
    assert_eq!(
        offers(&sent(&out, 1)),
        [Offer {
            manifests: vec![m.clone()],
            ..Default::default()
        }]
    );
    (core, m)
}

fn read_chunk_in(out: &[Output]) -> Option<([u8; 32], u64, u32)> {
    out.iter().find_map(|o| match o {
        Output::ReadChunk {
            sid: 1,
            device: DEVICE,
            sha256,
            offset,
            len,
        } => Some((*sha256, *offset, *len)),
        _ => None,
    })
}

#[test]
fn a_second_fetch_in_flight_closes() {
    let (mut core, m) = active_core_with_firmware();
    core.on_message(1, fetch(ArtifactKind::Firmware, 1, 0));
    let out = core.take_outputs();
    assert_eq!(
        read_chunk_in(&out),
        Some((m.sha().unwrap(), 0, MAX_CHUNK as u32))
    );
    core.on_message(1, fetch(ArtifactKind::Firmware, 1, 16_384));
    assert_eq!(core.take_outputs(), [Output::Close(1)]);
}

#[test]
fn a_chunk_read_answers_its_fetch_and_a_failed_one_closes() {
    let (mut core, _) = active_core_with_firmware();
    core.on_message(1, fetch(ArtifactKind::Firmware, 1, 0));
    core.take_outputs();
    core.on_chunk_read(1, Ok(vec![7; 3]));
    assert_eq!(
        chunks(&sent(&core.take_outputs(), 1)),
        [Chunk {
            kind: ArtifactKind::Firmware as u32,
            version: 1,
            offset: 0,
            bytes: vec![7; 3],
        }]
    );
    // Answered: a stray answer is dropped, and the next Fetch may go.
    core.on_chunk_read(1, Ok(vec![1]));
    assert!(core.take_outputs().is_empty());
    core.on_message(1, fetch(ArtifactKind::Firmware, 1, 16_384));
    assert!(read_chunk_in(&core.take_outputs()).is_some());
    core.on_chunk_read(1, Err(StoreError("gone".into())));
    assert_eq!(core.take_outputs(), [Output::Close(1)]);
}

#[test]
fn a_chunk_read_answers_its_fetch_after_a_reoffer() {
    let (mut core, _) = active_core_with_firmware();
    core.on_message(1, fetch(ArtifactKind::Firmware, 1, 0));
    core.take_outputs();
    core.on_fleet(ArtifactKind::Firmware, None);
    assert_eq!(
        offers(&sent(&core.take_outputs(), 1)),
        [Offer {
            manifests: vec![],
            ..Default::default()
        }]
    );
    core.on_chunk_read(1, Ok(vec![7; 3]));
    assert_eq!(chunks(&sent(&core.take_outputs(), 1)).len(), 1);
}

#[test]
fn a_chunk_read_for_a_session_gone_is_dropped() {
    let (mut core, _) = active_core_with_firmware();
    core.on_message(1, fetch(ArtifactKind::Firmware, 1, 0));
    core.take_outputs();
    core.on_disconnect(1);
    core.take_outputs();
    core.on_chunk_read(1, Ok(vec![7; 3]));
    assert!(core.take_outputs().is_empty());
}

#[test]
fn a_fetch_past_the_end_closes() {
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Firmware, 1, &body(40_000, 5));
    let (sid, _) = session(&mut g, [0; 4]);
    assert!(
        g.on_message(sid, fetch(ArtifactKind::Firmware, 1, 40_000))
            .close
    );
}

#[test]
fn a_fetch_before_active_closes() {
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Firmware, 1, &body(100, 2));
    let sid = g.connect(BINDING);
    let reply = g.on_message(sid, hello_with(DEVICE, [0; 4]));
    assert!(!reply.close);
    assert!(g.on_message(sid, fetch(ArtifactKind::Firmware, 1, 0)).close);
}

#[test]
fn a_report_before_active_closes() {
    let mut g = gateway();
    let sid = g.connect(BINDING);
    g.on_message(sid, hello_with(DEVICE, [0; 4]));
    let reply = g.on_message(
        sid,
        report(ArtifactKind::Firmware as u32, 1, Outcome::Applied as u32, 0),
    );
    assert!(reply.close);
    assert!(g.store().reports(&DEVICE).is_empty());
}

#[test]
fn a_report_is_recorded_and_a_refusal_alerts() {
    let mut g = gateway();
    g.set_clock(5_000);
    let (sid, _) = session(&mut g, [0; 4]);
    let reply = g.on_message(
        sid,
        report(ArtifactKind::Firmware as u32, 1, Outcome::Applied as u32, 0),
    );
    assert!(!reply.close && reply.out.is_empty());
    assert!(g.alerts().is_empty());
    let reply = g.on_message(
        sid,
        report(
            ArtifactKind::Tables as u32,
            3,
            Outcome::Refused as u32,
            Reason::Signature as u32,
        ),
    );
    assert!(!reply.close);
    // An unknown reason is kept as none.
    g.on_message(
        sid,
        report(ArtifactKind::Trust as u32, 2, Outcome::Failed as u32, 99),
    );
    assert_eq!(
        g.store().reports(&DEVICE),
        [
            ArtifactReport {
                device: DEVICE,
                kind: ArtifactKind::Tables,
                version: 3,
                outcome: Outcome::Refused,
                reason: Reason::Signature,
                at_ms: 5_000,
            },
            ArtifactReport {
                device: DEVICE,
                kind: ArtifactKind::Firmware,
                version: 1,
                outcome: Outcome::Applied,
                reason: Reason::None,
                at_ms: 5_000,
            },
            ArtifactReport {
                device: DEVICE,
                kind: ArtifactKind::Trust,
                version: 2,
                outcome: Outcome::Failed,
                reason: Reason::None,
                at_ms: 5_000,
            },
        ]
    );
    assert_eq!(
        g.alerts(),
        [
            Alert::Artifact {
                device: DEVICE,
                kind: ArtifactKind::Tables,
                version: 3,
                outcome: Outcome::Refused,
                reason: Reason::Signature,
            },
            Alert::Artifact {
                device: DEVICE,
                kind: ArtifactKind::Trust,
                version: 2,
                outcome: Outcome::Failed,
                reason: Reason::None,
            },
        ]
    );
}

#[test]
fn a_report_of_an_unknown_kind_or_outcome_closes() {
    let mut g = gateway();
    let (sid, _) = session(&mut g, [0; 4]);
    assert!(
        g.on_message(sid, report(9, 1, Outcome::Applied as u32, 0))
            .close
    );
    let (sid, _) = session(&mut g, [0; 4]);
    assert!(
        g.on_message(sid, report(ArtifactKind::Tables as u32, 1, 0, 0))
            .close
    );
    assert!(g.store().reports(&DEVICE).is_empty());
}

#[test]
fn a_device_artifact_change_during_a_load_is_not_lost() {
    let mut core = common::reference();
    core.on_connect(1, BINDING);
    core.on_message(1, hello_with(DEVICE, [0; 4]));
    assert!(matches!(
        core.take_outputs().as_slice(),
        [Output::Load { .. }]
    ));
    let cfg = config_for(&DEVICE, 1, &body(50, 4));
    core.on_device_artifacts(
        &DEVICE,
        ArtifactSet::from([(ArtifactKind::Configuration, cfg.clone())]),
    );
    assert!(core.take_outputs().is_empty());
    // The load read the store before the change.
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let out = core.take_outputs();
    let nonce = common::challenge_in(&out, 1).expect("a Challenge");
    core.on_message(1, auth_for(&DEVICE, &nonce));
    let out = core.take_outputs();
    let out = commit_all(&mut core, &out, 1);
    assert_eq!(
        offers(&sent(&out, 1)),
        [Offer {
            manifests: vec![cfg],
            ..Default::default()
        }]
    );
}

#[test]
fn the_hello_versions_filter_the_offer_after_a_resync() {
    // A fresh epoch (AwaitEpoch) and then a Resync: the Hello's versions still filter the offer.
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Tables, 2, &body(100, 1));
    let firmware = fleet(&mut g, ArtifactKind::Firmware, 1, &body(200, 2));
    let (sid, out) = session(&mut g, [0, 2, 0, 0]);
    assert_eq!(
        offers(&out),
        [Offer {
            manifests: vec![firmware.clone()],
            ..Default::default()
        }]
    );
    let reply = g.on_message(sid, Envelope::of(Body::Resync(Default::default())));
    assert!(!reply.close);
    assert_eq!(
        offers(&bodies(&reply)),
        [Offer {
            manifests: vec![firmware],
            ..Default::default()
        }]
    );
}

#[test]
fn a_resync_after_a_fetch_or_a_report_closes() {
    // A Resync answers the Welcome and nothing else.
    let mut g = gateway();
    fleet(&mut g, ArtifactKind::Firmware, 1, &body(100, 2));
    let resync = || Envelope::of(Body::Resync(Default::default()));
    let (sid, _) = session(&mut g, [0; 4]);
    assert!(!g.on_message(sid, fetch(ArtifactKind::Firmware, 1, 0)).close);
    assert!(g.on_message(sid, resync()).close);
    let (sid, _) = session(&mut g, [0; 4]);
    assert!(
        !g.on_message(
            sid,
            report(ArtifactKind::Firmware as u32, 1, Outcome::Applied as u32, 0)
        )
        .close
    );
    assert!(g.on_message(sid, resync()).close);
}

/// `MemStore`, refusing every report.
struct NoReports(MemStore);

impl Store for NoReports {
    fn register(
        &mut self,
        device: DeviceKey,
        public_key: [u8; 32],
        state: DeviceState,
    ) -> Result<(), StoreError> {
        self.0.register(device, public_key, state)
    }
    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) -> Result<(), StoreError> {
        self.0.set_state(device, state)
    }
    fn load_device(
        &mut self,
        device: &DeviceKey,
        epochs_since_ms: u64,
    ) -> Result<Option<DeviceRecord>, StoreError> {
        self.0.load_device(device, epochs_since_ms)
    }
    fn commit(&mut self, group: &[CommitRequest]) -> Result<Vec<CommitResult>, StoreError> {
        self.0.commit(group)
    }
    fn record_backup(
        &mut self,
        device: &DeviceKey,
        epoch: &Epoch,
        backed_up_next: [u64; 3],
    ) -> Result<(), StoreError> {
        self.0.record_backup(device, epoch, backed_up_next)
    }
    fn read_chunk(
        &mut self,
        sha256: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, StoreError> {
        self.0.read_chunk(sha256, offset, len)
    }
    fn record_report(&mut self, _: &ArtifactReport) -> Result<(), StoreError> {
        Err(StoreError("reports are down".into()))
    }
    fn fleet(&mut self) -> Result<ArtifactSet, StoreError> {
        self.0.fleet()
    }
}

#[test]
fn a_report_the_store_cannot_keep_is_kept_as_an_error() {
    let mut g = SyncGateway::new(
        NoReports(MemStore::new()),
        Config::reference(HOST, GRANT),
        Box::new(CounterEntropy::default()),
        Witness::Never,
    );
    g.register(DEVICE, signer().public_key(), DeviceState::Active)
        .unwrap();
    let (sid, _) = session_as(&mut g, DEVICE, [0; 4]);
    let reply = g.on_message(
        sid,
        report(ArtifactKind::Firmware as u32, 1, Outcome::Applied as u32, 0),
    );
    assert!(!reply.close, "advisory: the session goes on");
    assert_eq!(g.report_errors(), [StoreError("reports are down".into())]);
}
