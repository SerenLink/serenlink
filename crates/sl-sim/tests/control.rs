//! The control lane on every server: Offers after the Welcome and on fleet
//! or device changes, downloads a boat applies and reports, and what a server refuses.
use std::collections::BTreeMap;

use sl_proto::artifact::{ArtifactKind, Manifest, Outcome, Reason};
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::ids::Class;
use sl_proto::trust::{ReleaseKey, SignedTrustStore, TrustStore};
use sl_proto::wire::{Body, Chunk, Envelope, Fetch, Hello, Report, Resync};
use sl_server_core::test_identity::{self, RELEASE_KEY_ID, RELEASE_SEED, ROGUE_SEED};
use sl_sim::boat::{Boat, HOSTNAME};
use sl_sim::refserver::{Alert, SessionId};
use sl_sim::server::{NewServer, ProtocolServer};
use sl_sim::world::World;

const ROOMY: u64 = 64 << 20;
/// A release key only the trust store version 2 below holds.
const NEW_KEY_ID: u32 = 2;
const NEW_SEED: [u8; 32] = [0x77; 32];

/// `len` bytes of a pattern: cheap to make at any size, and different per `seed`.
fn body(len: usize, seed: u8) -> Vec<u8> {
    let pattern: Vec<u8> = (0..251u32)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    pattern.iter().copied().cycle().take(len).collect()
}

fn release(kind: ArtifactKind, version: u32, body: &[u8]) -> Manifest {
    Manifest::sign_release(kind, version, body, RELEASE_KEY_ID, &RELEASE_SEED)
}

fn config_for(device: &[u8; 16], version: u32, body: &[u8]) -> Manifest {
    Manifest::sign_config(device, version, body, &test_identity::identity(HOSTNAME))
}

/// Publish a release artifact and make it the fleet default; returns its manifest.
fn fleet<S: ProtocolServer>(
    server: &mut S,
    kind: ArtifactKind,
    version: u32,
    b: &[u8],
) -> Manifest {
    let m = release(kind, version, b);
    server.publish(m.clone(), b.to_vec());
    server.set_fleet(kind, Some(version));
    m
}

/// What the device last reported, without the server's clock.
fn reported<S: ProtocolServer>(
    server: &S,
    device: &[u8; 16],
) -> Vec<(ArtifactKind, u32, Outcome, Reason)> {
    server
        .reports(device)
        .into_iter()
        .map(|r| (r.kind, r.version, r.outcome, r.reason))
        .collect()
}

/// The Offers among `msgs`, as their manifests.
fn offers(msgs: &[Envelope]) -> Vec<Vec<Manifest>> {
    msgs.iter()
        .filter_map(|m| match &m.body {
            Some(Body::Offer(offer)) => Some(offer.manifests.clone()),
            _ => None,
        })
        .collect()
}

/// What the server deferred, as each session's Offers in order.
fn deferred_offers<S: ProtocolServer>(server: &mut S) -> BTreeMap<SessionId, Vec<Vec<Manifest>>> {
    let mut by_sid: BTreeMap<SessionId, Vec<Vec<Manifest>>> = BTreeMap::new();
    for d in server.take_deferred() {
        assert!(!d.close, "a change of artifacts closes no session");
        by_sid.entry(d.sid).or_default().extend(offers(&d.out));
    }
    by_sid
}

/// Connect `boat` to `server` by hand, outside a `World`: the Hello it sent and what the server
/// answered its Auth with, which the boat has taken.
fn handshake<S: ProtocolServer>(
    server: &mut S,
    boat: &mut Boat,
) -> (SessionId, Hello, Vec<Envelope>) {
    let binding = sl_sim::TEST_BINDING;
    let hello = boat.connect(binding).expect("the boat says Hello");
    let Some(Body::Hello(said)) = hello.body.clone() else {
        panic!("a Hello first");
    };
    let sid = server.connect(binding);
    let reply = server.on_message(sid, hello);
    let auth: Vec<Envelope> = reply
        .out
        .into_iter()
        .flat_map(|m| boat.receive(m))
        .collect();
    assert_eq!(auth.len(), 1, "the Challenge is answered with an Auth");
    let reply = server.on_message(sid, auth.into_iter().next().unwrap());
    assert!(!reply.close);
    for m in &reply.out {
        boat.receive(m.clone());
    }
    (sid, said, reply.out)
}

fn the_offer_after_the_welcome_skips_what_runs<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;

    // Nothing published: no Offer at all.
    let (sid, _, out) = handshake(&mut w.server, &mut w.boats[0]);
    assert!(offers(&out).is_empty());
    w.server.disconnect(sid);
    w.boats[0].disconnect();

    // The boat runs version 1 of tables and firmware, trust store 1, and its factory
    // configuration, version 0: configuration 2 is offered, as firmware 2 is.
    fleet(&mut w.server, ArtifactKind::Tables, 1, &body(1000, 1));
    let firmware = fleet(&mut w.server, ArtifactKind::Firmware, 2, &body(2000, 2));
    fleet(
        &mut w.server,
        ArtifactKind::Trust,
        1,
        &test_identity::trust_store().to_bytes(),
    );
    let config = body(300, 3);
    let configuration = config_for(&device, 2, &config);
    w.server.publish(configuration.clone(), config.clone());
    w.server
        .set_device_artifact(&device, ArtifactKind::Configuration, Some(2));
    assert!(w.server.take_deferred().is_empty(), "no session was active");

    let (_, hello, out) = handshake(&mut w.server, &mut w.boats[0]);
    assert_eq!((hello.config_version, hello.table_version), (0, 1));
    assert_eq!((hello.firmware_version, hello.trust_version), (1, 1));
    assert!(matches!(out[0].body, Some(Body::Welcome(_))));
    assert!(
        matches!(out.last().unwrap().body, Some(Body::Offer(_))),
        "the Offer comes last"
    );
    assert_eq!(offers(&out), vec![vec![configuration, firmware]]);
}

fn a_fleet_change_and_a_pin_reoffer_mid_session<S: NewServer>() {
    let mut w = World::<S>::new(2, ROOMY);
    w.connect(0);
    w.connect(1);
    let (sid0, sid1) = (w.link(0).unwrap(), w.link(1).unwrap());
    let device = w.boats[0].device_id;
    let (b2, b3) = (body(5000, 2), body(6000, 3));
    let v2 = release(ArtifactKind::Tables, 2, &b2);
    let v3 = release(ArtifactKind::Tables, 3, &b3);
    w.server.publish(v2.clone(), b2);
    w.server.publish(v3.clone(), b3.clone());
    assert!(
        deferred_offers(&mut w.server).is_empty(),
        "publishing alone offers nothing"
    );

    w.server.set_fleet(ArtifactKind::Tables, Some(2));
    assert_eq!(
        deferred_offers(&mut w.server),
        BTreeMap::from([
            (sid0, vec![vec![v2.clone()]]),
            (sid1, vec![vec![v2.clone()]])
        ])
    );

    // A pin beats the fleet default, for its device alone.
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, Some(3));
    assert_eq!(
        deferred_offers(&mut w.server),
        BTreeMap::from([(sid0, vec![vec![v3.clone()]])])
    );

    // What does not change what a session is offered sends nothing.
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, Some(3));
    w.server.set_fleet(ArtifactKind::Tables, Some(2));
    assert!(deferred_offers(&mut w.server).is_empty());

    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, None);
    assert_eq!(
        deferred_offers(&mut w.server),
        BTreeMap::from([(sid0, vec![vec![v2.clone()]])])
    );

    // An empty Offer tells a device to stop.
    w.server.set_fleet(ArtifactKind::Tables, None);
    assert_eq!(
        deferred_offers(&mut w.server),
        BTreeMap::from([(sid0, vec![vec![]]), (sid1, vec![vec![]])])
    );

    // Delivered, a pin is downloaded and applied by its boat alone.
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, Some(3));
    let delivered = w.deliver_deferred();
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].0, 0);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(v3, b3))
    );
    assert!(w.boats[1].sink().applied().is_empty());
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 3, Outcome::Applied, Reason::None)]
    );
    assert!(w.server.reports(&w.boats[1].device_id).is_empty());
}

fn a_boat_downloads_applies_and_reports<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let tables = body(40 << 10, 4);
    let m = fleet(&mut w.server, ArtifactKind::Tables, 2, &tables);

    w.connect(0);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(m, tables))
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 2, Outcome::Applied, Reason::None)]
    );
    assert!(w.server.alerts().is_empty());

    w.disconnect(0);
    let (_, hello, out) = handshake(&mut w.server, &mut w.boats[0]);
    assert_eq!(hello.table_version, 2);
    assert!(
        offers(&out).is_empty(),
        "nothing newer than what runs is offered"
    );
}

fn a_download_survives_a_cut_at_every_chunk_boundary<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let tables = body(100 << 10, 5);
    let m = fleet(&mut w.server, ArtifactKind::Tables, 2, &tables);

    let mut delivered = 0usize;
    let mut cuts = 0;
    while w.boats[0].sink().running(ArtifactKind::Tables).is_none() {
        let cut = w.connect_until(0, |msg| match &msg.body {
            Some(Body::Chunk(chunk)) => {
                delivered += chunk.bytes.len();
                true
            }
            _ => false,
        });
        assert!(cut, "every session ends at its first chunk");
        cuts += 1;
        // Every other cut is a power cut: the sink keeps its partial across it.
        if cuts % 2 == 0 {
            w.boats[0].reboot();
        }
        assert!(
            cuts <= 7,
            "one chunk per session, and 100 KiB is seven of them"
        );
    }
    assert_eq!(cuts, 7);
    assert_eq!(delivered, tables.len(), "no byte was fetched twice");
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(m, tables))
    );

    // The report was queued when the link was cut; it goes with the next session.
    assert!(w.server.reports(&device).is_empty());
    w.connect(0);
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 2, Outcome::Applied, Reason::None)]
    );
}

fn a_trust_store_arrives_and_its_new_key_signs_the_next_artifact<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let public = |seed: &[u8; 32]| KeySigner::from_seed(*seed).public_key().to_vec();
    let next = TrustStore {
        version: 2,
        release_keys: vec![
            ReleaseKey {
                id: RELEASE_KEY_ID,
                pubkey: public(&RELEASE_SEED),
            },
            ReleaseKey {
                id: NEW_KEY_ID,
                pubkey: public(&NEW_SEED),
            },
        ],
        min_serial: 1,
        revoked_serials: vec![],
        tls_roots: vec![],
    };
    let signed = SignedTrustStore::sign(&next, RELEASE_KEY_ID, &RELEASE_SEED);
    fleet(&mut w.server, ArtifactKind::Trust, 2, &signed.to_bytes());

    w.connect(0);
    assert_eq!(w.boats[0].trust_version(), 2);
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Trust, 2, Outcome::Applied, Reason::None)]
    );

    // Signed by the key only the new store holds, offered in the same session.
    let tables = body(3000, 6);
    let m = Manifest::sign_release(ArtifactKind::Tables, 2, &tables, NEW_KEY_ID, &NEW_SEED);
    w.server.publish(m.clone(), tables.clone());
    w.server.set_fleet(ArtifactKind::Tables, Some(2));
    w.deliver_deferred();
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(m, tables))
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![
            (ArtifactKind::Tables, 2, Outcome::Applied, Reason::None),
            (ArtifactKind::Trust, 2, Outcome::Applied, Reason::None),
        ]
    );
    assert!(w.server.alerts().is_empty());

    // The store lives in the boat's storage: a reboot keeps it, and the next Hello says so.
    w.boats[0].reboot();
    assert_eq!(w.boats[0].trust_version(), 2);
    w.disconnect(0);
    let (_, hello, out) = handshake(&mut w.server, &mut w.boats[0]);
    assert_eq!((hello.trust_version, hello.table_version), (2, 2));
    assert!(offers(&out).is_empty());
}

/// Trust store version 2, holding the test release key and `NEW_KEY_ID`, signed.
fn store_with_new_key() -> SignedTrustStore {
    let public = |seed: &[u8; 32]| KeySigner::from_seed(*seed).public_key().to_vec();
    let next = TrustStore {
        version: 2,
        release_keys: vec![
            ReleaseKey {
                id: RELEASE_KEY_ID,
                pubkey: public(&RELEASE_SEED),
            },
            ReleaseKey {
                id: NEW_KEY_ID,
                pubkey: public(&NEW_SEED),
            },
        ],
        min_serial: 1,
        revoked_serials: vec![],
        tls_roots: vec![],
    };
    SignedTrustStore::sign(&next, RELEASE_KEY_ID, &RELEASE_SEED)
}

/// A boat offline through a key rotation is offered, at its next Hello, the store that adds
/// the key and the tables that key signed, together: it takes both in that one session, and
/// refuses nothing on the way.
fn a_rotation_offered_at_once_lands_in_one_session<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let tables = body(20_000, 8);
    let m = Manifest::sign_release(ArtifactKind::Tables, 2, &tables, NEW_KEY_ID, &NEW_SEED);
    w.server.publish(m.clone(), tables.clone());
    w.server.set_fleet(ArtifactKind::Tables, Some(2));
    fleet(
        &mut w.server,
        ArtifactKind::Trust,
        2,
        &store_with_new_key().to_bytes(),
    );

    let (sid, _, out) = handshake(&mut w.server, &mut w.boats[0]);
    assert_eq!(offers(&out).len(), 1);
    assert_eq!(offers(&out)[0].len(), 2, "both in the one Offer");
    w.server.disconnect(sid);
    w.boats[0].disconnect();

    w.connect(0);
    assert_eq!(w.boats[0].trust_version(), 2);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(m, tables))
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![
            (ArtifactKind::Tables, 2, Outcome::Applied, Reason::None),
            (ArtifactKind::Trust, 2, Outcome::Applied, Reason::None),
        ]
    );
    assert!(w.server.alerts().is_empty(), "{:?}", w.server.alerts());
}

fn configuration_reaches_only_its_device<S: NewServer>() {
    let mut w = World::<S>::new(2, ROOMY);
    let (mine, other) = (w.boats[0].device_id, w.boats[1].device_id);
    let config = body(900, 7);
    let m = config_for(&mine, 2, &config);
    w.server.publish(m.clone(), config.clone());
    w.server
        .set_device_artifact(&mine, ArtifactKind::Configuration, Some(2));

    w.connect(0);
    w.connect(1);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Configuration),
        Some(&(m, config))
    );
    assert!(w.boats[1].sink().applied().is_empty());
    assert_eq!(
        reported(&w.server, &mine),
        vec![(
            ArtifactKind::Configuration,
            2,
            Outcome::Applied,
            Reason::None
        )]
    );
    assert!(w.server.reports(&other).is_empty());
    assert!(w.server.alerts().is_empty());
}

fn a_stale_fetch_gets_an_empty_chunk<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let tables = body(5000, 8);
    w.server
        .publish(release(ArtifactKind::Tables, 2, &tables), tables);
    w.connect(0);
    let sid = w.link(0).unwrap();

    // Published, but never offered to this session.
    let fetch = Fetch {
        kind: ArtifactKind::Tables as u32,
        version: 2,
        offset: 0,
    };
    let reply = w.server.on_message(sid, Envelope::of(Body::Fetch(fetch)));
    assert!(!reply.close);
    let empty = Chunk {
        kind: ArtifactKind::Tables as u32,
        version: 2,
        offset: 0,
        bytes: Vec::new(),
    };
    assert_eq!(reply.out, vec![Envelope::of(Body::Chunk(empty))]);

    // The session goes on.
    w.boats[0].run(30);
    w.boats[0].flush();
    w.pump(0);
    assert_eq!(w.link(0), Some(sid));
    assert_eq!(
        w.server.committed_next(&w.boats[0].device_id, Class::P0),
        w.boats[0].log().next_seq(Class::P0)
    );
}

fn a_fetch_before_active_closes<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let tables = body(5000, 9);
    fleet(&mut w.server, ArtifactKind::Tables, 2, &tables);
    let fetch = || {
        Envelope::of(Body::Fetch(Fetch {
            kind: ArtifactKind::Tables as u32,
            version: 2,
            offset: 0,
        }))
    };
    let report = || {
        Envelope::of(Body::Report(Report {
            kind: ArtifactKind::Tables as u32,
            version: 2,
            outcome: Outcome::Applied as u32,
            reason: 0,
        }))
    };

    // Before the Hello.
    for msg in [fetch(), report()] {
        let sid = w.server.connect(sl_sim::TEST_BINDING);
        assert!(w.server.on_message(sid, msg).close);
        w.server.disconnect(sid);
    }

    // Challenged, not yet proved.
    for msg in [fetch(), report()] {
        let hello = w.boats[0].connect(sl_sim::TEST_BINDING).unwrap();
        let sid = w.server.connect(sl_sim::TEST_BINDING);
        let reply = w.server.on_message(sid, hello);
        assert!(matches!(reply.out[0].body, Some(Body::Challenge(_))));
        assert!(w.server.on_message(sid, msg).close);
        w.server.disconnect(sid);
        w.boats[0].disconnect();
    }
    assert!(w.server.reports(&w.boats[0].device_id).is_empty());
}

fn a_fetch_or_a_report_ends_the_resync_window<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let resync = || Envelope::of(Body::Resync(Resync {}));
    let fetch = Envelope::of(Body::Fetch(Fetch {
        kind: ArtifactKind::Tables as u32,
        version: 2,
        offset: 0,
    }));
    let report = Envelope::of(Body::Report(Report {
        kind: ArtifactKind::Tables as u32,
        version: 2,
        outcome: Outcome::Applied as u32,
        reason: 0,
    }));

    // Straight after the Welcome a Resync is answered with another.
    let (sid, _, _) = handshake(&mut w.server, &mut w.boats[0]);
    let reply = w.server.on_message(sid, resync());
    assert!(!reply.close);
    assert!(matches!(reply.out[0].body, Some(Body::Welcome(_))));
    w.server.disconnect(sid);
    w.boats[0].disconnect();

    // After a Fetch or a Report it closes the session, as after a Batch.
    for msg in [fetch, report] {
        let (sid, _, _) = handshake(&mut w.server, &mut w.boats[0]);
        assert!(!w.server.on_message(sid, msg).close);
        assert!(w.server.on_message(sid, resync()).close);
        w.server.disconnect(sid);
        w.boats[0].disconnect();
    }
}

fn a_refusal_is_recorded_and_alerted<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let tables = body(4000, 10);
    // Signed by a key no boat trusts; the server does not check, the boat must.
    let forged = Manifest::sign_release(
        ArtifactKind::Tables,
        2,
        &tables,
        RELEASE_KEY_ID,
        &ROGUE_SEED,
    );
    w.server.publish(forged, tables);
    w.server.set_fleet(ArtifactKind::Tables, Some(2));

    w.connect(0);
    assert!(w.boats[0].sink().applied().is_empty());
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 2, Outcome::Refused, Reason::Signature)]
    );
    assert_eq!(
        w.server.alerts(),
        &[Alert::Artifact {
            device,
            kind: ArtifactKind::Tables,
            version: 2,
            outcome: Outcome::Refused,
            reason: Reason::Signature,
        }]
    );
}

fn a_big_download_leaves_the_durable_lane_alone<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let firmware = body(16 << 20, 11);
    let m = fleet(&mut w.server, ArtifactKind::Firmware, 2, &firmware);

    // Ten minutes of recording, a session every half minute, each cut after 64 chunks.
    for s in 0..600 {
        w.boats[0].run(1);
        if s % 30 == 0 {
            let mut chunks = 0;
            w.connect_until(0, |msg| {
                chunks += usize::from(matches!(msg.body, Some(Body::Chunk(_))));
                chunks == 64
            });
        }
    }
    w.settle();
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Firmware),
        Some(&(m, firmware))
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Firmware, 2, Outcome::Applied, Reason::None)]
    );
    for class in Class::ALL {
        assert_eq!(
            w.server.stored_hashes(&device, class),
            w.boats[0].truth[class.index()],
            "{class:?}: every sealed block stored once, in order"
        );
    }
    assert!(w.boats[0].truth[Class::P0.index()].len() >= 50);
    assert!(w.server.alerts().is_empty());
}

fn a_deferred_apply_reports_later<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    w.boats[0].sink_mut().set_defer(true);
    let firmware = body(50 << 10, 12);
    let m = fleet(&mut w.server, ArtifactKind::Firmware, 2, &firmware);

    w.connect(0);
    assert!(w.boats[0].sink().running(ArtifactKind::Firmware).is_none());
    assert!(
        w.server.reports(&device).is_empty(),
        "a deferred apply reports nothing yet"
    );

    // The gates open while the boat is offline; the report waits for the next session.
    w.disconnect(0);
    w.boats[0].finish_deferred(ArtifactKind::Firmware, 2, true);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Firmware),
        Some(&(m, firmware))
    );
    w.connect(0);
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Firmware, 2, Outcome::Applied, Reason::None)]
    );

    w.disconnect(0);
    let (_, hello, out) = handshake(&mut w.server, &mut w.boats[0]);
    assert_eq!(hello.firmware_version, 2);
    assert!(offers(&out).is_empty());
}

/// A deferral lives in RAM: a reboot forgets it, and the shell's late word on it makes nothing
/// active. The sink kept the body, so the next session fetches its last byte, checks it, and
/// the sink defers it again.
fn a_reboot_forgets_a_deferral<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    w.boats[0].sink_mut().set_defer(true);
    let firmware = body(30 << 10, 13);
    let m = fleet(&mut w.server, ArtifactKind::Firmware, 2, &firmware);
    w.connect(0);
    w.disconnect(0);
    w.boats[0].reboot();
    w.boats[0].finish_deferred(ArtifactKind::Firmware, 2, true);
    assert!(w.boats[0].sink().running(ArtifactKind::Firmware).is_none());

    w.connect(0);
    assert!(
        w.server.reports(&device).is_empty(),
        "deferred again, so nothing to report"
    );
    w.boats[0].finish_deferred(ArtifactKind::Firmware, 2, true);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Firmware),
        Some(&(m, firmware))
    );
    w.disconnect(0);
    w.connect(0);
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Firmware, 2, Outcome::Applied, Reason::None)]
    );
}

/// A pin cleared back to an older fleet default while the boat runs the pinned version: the
/// server filters by what the boat reported applied, so it offers nothing older, the boat
/// refuses nothing, and its status still says applied.
fn a_cleared_pin_offers_nothing_older_than_what_was_applied<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    fleet(&mut w.server, ArtifactKind::Tables, 3, &body(4000, 3));
    let v5 = body(5000, 5);
    let pinned = release(ArtifactKind::Tables, 5, &v5);
    w.server.publish(pinned.clone(), v5.clone());
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, Some(5));

    w.connect(0);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(pinned, v5))
    );
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, None);
    let sid = w.link(0).unwrap();
    let deferred = deferred_offers(&mut w.server);
    let sent: Vec<&Manifest> = deferred.get(&sid).into_iter().flatten().flatten().collect();
    assert!(
        sent.iter().all(|m| m.version != 3),
        "version 3 offered: {sent:?}"
    );
    // The boat takes the session's next Offers too, and refuses nothing.
    w.pump(0);
    assert!(w.server.alerts().is_empty(), "{:?}", w.server.alerts());
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 5, Outcome::Applied, Reason::None)]
    );
}

sl_sim::every_server! {
    a_cleared_pin_offers_nothing_older_than_what_was_applied,
    a_rotation_offered_at_once_lands_in_one_session,
    a_reboot_forgets_a_deferral,
    the_offer_after_the_welcome_skips_what_runs,
    a_fleet_change_and_a_pin_reoffer_mid_session,
    a_boat_downloads_applies_and_reports,
    a_download_survives_a_cut_at_every_chunk_boundary,
    a_trust_store_arrives_and_its_new_key_signs_the_next_artifact,
    configuration_reaches_only_its_device,
    a_stale_fetch_gets_an_empty_chunk,
    a_fetch_before_active_closes,
    a_fetch_or_a_report_ends_the_resync_window,
    a_refusal_is_recorded_and_alerted,
    a_big_download_leaves_the_durable_lane_alone,
    a_deferred_apply_reports_later,
}
