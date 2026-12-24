//! The control lane on every server: Offers after the Welcome and on fleet
//! or device changes, downloads a boat applies and reports, and what a server refuses.
use std::collections::BTreeMap;

use sl_proto::artifact::{ArtifactKind, MAX_CHUNK, Outcome, Reason};
use sl_proto::ids::Class;
use sl_proto::manifest::Manifest;
use sl_proto::refusal::Refusal;
use sl_proto::wire::{Body, Chunk, DeviceState, Envelope, Fetch, Hello, Report, Resync};
use sl_server_core::store::{Published, Registration};
use sl_server_core::test_identity::{self, HARDWARE_ID, RELEASE_SEED, ROGUE_SEED};
use sl_sim::boat::Boat;
use sl_sim::refserver::{Alert, SessionId};
use sl_sim::server::{NewServer, ProtocolServer};
use sl_sim::world::World;

const ROOMY: u64 = 64 << 20;
/// A release key only the trust store version 2 below holds.
const NEW_SEED: [u8; 32] = [0x77; 32];
/// Hardware no simulated boat is.
const OTHER_HARDWARE: &str = "sl-other";
/// The reason of a report that has none.
const NO_REASON: u32 = Reason::None as u32;

/// `len` bytes of a pattern: cheap to make at any size, and different per `seed`.
fn body(len: usize, seed: u8) -> Vec<u8> {
    let pattern: Vec<u8> = (0..251u32)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    pattern.iter().copied().cycle().take(len).collect()
}

fn release(kind: ArtifactKind, version: u32, body: &[u8]) -> Published {
    signed_by(
        test_identity::manifest_for(kind, version, body),
        RELEASE_SEED,
    )
}

fn signed_by(manifest: Manifest, signer: [u8; 32]) -> Published {
    Published {
        signed: test_identity::sign_manifest(&manifest, &[signer]),
        manifest,
    }
}

fn for_other_hardware(kind: ArtifactKind, version: u32, body: &[u8]) -> Published {
    let manifest = Manifest {
        hardware_id: OTHER_HARDWARE.into(),
        ..test_identity::manifest_for(kind, version, body)
    };
    signed_by(manifest, RELEASE_SEED)
}

/// Publish a release artifact and make it the default of the test hardware.
fn fleet<S: ProtocolServer>(
    server: &mut S,
    kind: ArtifactKind,
    version: u32,
    b: &[u8],
) -> Published {
    let p = release(kind, version, b);
    server.publish(&p.signed, b);
    server.set_fleet(kind, HARDWARE_ID, Some(version));
    p
}

/// What the device last reported, without the server's clock.
fn reported<S: ProtocolServer>(
    server: &S,
    device: &[u8; 16],
) -> Vec<(ArtifactKind, u32, Outcome, u32)> {
    server
        .reports(device)
        .into_iter()
        .map(|r| (r.kind, r.version, r.outcome, r.reason))
        .collect()
}

/// The Offers among `msgs`, as the signed manifests in each.
fn offers(msgs: &[Envelope]) -> Vec<Vec<Vec<u8>>> {
    msgs.iter()
        .filter_map(|m| match &m.body {
            Some(Body::Offer(offer)) => Some(offer.signed.clone()),
            _ => None,
        })
        .collect()
}

/// What the server deferred, as each session's Offers in order.
fn deferred_offers<S: ProtocolServer>(server: &mut S) -> BTreeMap<SessionId, Vec<Vec<Vec<u8>>>> {
    let mut by_sid: BTreeMap<SessionId, Vec<Vec<Vec<u8>>>> = BTreeMap::new();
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
        &test_identity::trust_store(),
    );
    let config = body(300, 3);
    let configuration = release(ArtifactKind::Configuration, 2, &config);
    w.server.publish(&configuration.signed, &config);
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
    assert_eq!(
        offers(&out),
        vec![vec![configuration.signed, firmware.signed]]
    );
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
    w.server.publish(&v2.signed, &b2);
    w.server.publish(&v3.signed, &b3);
    assert!(
        deferred_offers(&mut w.server).is_empty(),
        "publishing alone offers nothing"
    );

    w.server
        .set_fleet(ArtifactKind::Tables, HARDWARE_ID, Some(2));
    assert_eq!(
        deferred_offers(&mut w.server),
        BTreeMap::from([
            (sid0, vec![vec![v2.signed.clone()]]),
            (sid1, vec![vec![v2.signed.clone()]])
        ])
    );

    // A pin beats the fleet default, for its device alone.
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, Some(3));
    assert_eq!(
        deferred_offers(&mut w.server),
        BTreeMap::from([(sid0, vec![vec![v3.signed.clone()]])])
    );

    // What does not change what a session is offered sends nothing.
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, Some(3));
    w.server
        .set_fleet(ArtifactKind::Tables, HARDWARE_ID, Some(2));
    assert!(deferred_offers(&mut w.server).is_empty());

    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, None);
    assert_eq!(
        deferred_offers(&mut w.server),
        BTreeMap::from([(sid0, vec![vec![v2.signed.clone()]])])
    );

    // An empty Offer tells a device to stop.
    w.server.set_fleet(ArtifactKind::Tables, HARDWARE_ID, None);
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
        Some(&(v3.manifest, b3))
    );
    assert!(w.boats[1].sink().applied().is_empty());
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 3, Outcome::Applied, NO_REASON)]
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
        Some(&(m.manifest, tables))
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 2, Outcome::Applied, NO_REASON)]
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
        Some(&(m.manifest, tables))
    );

    // The report was queued when the link was cut; it goes with the next session.
    assert!(w.server.reports(&device).is_empty());
    w.connect(0);
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 2, Outcome::Applied, NO_REASON)]
    );
}

fn a_trust_store_arrives_and_its_new_key_signs_the_next_artifact<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    fleet(&mut w.server, ArtifactKind::Trust, 2, &store_with_new_key());

    w.connect(0);
    assert_eq!(w.boats[0].trust_version(), 2);
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Trust, 2, Outcome::Applied, NO_REASON)]
    );

    // Signed by the key only the new store holds, offered in the same session.
    let tables = body(3000, 6);
    let m = signed_by(
        test_identity::manifest_for(ArtifactKind::Tables, 2, &tables),
        NEW_SEED,
    );
    w.server.publish(&m.signed, &tables);
    w.server
        .set_fleet(ArtifactKind::Tables, HARDWARE_ID, Some(2));
    w.deliver_deferred();
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(m.manifest, tables))
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![
            (ArtifactKind::Tables, 2, Outcome::Applied, NO_REASON),
            (ArtifactKind::Trust, 2, Outcome::Applied, NO_REASON),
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

/// Trust store version 2, holding the test release key and the one of `NEW_SEED`, signed.
fn store_with_new_key() -> Vec<u8> {
    let next = test_identity::store_of(2, &[RELEASE_SEED, NEW_SEED]);
    test_identity::sign_store(&next, &[RELEASE_SEED])
}

/// A boat offline through a key rotation is offered, at its next Hello, the store that adds
/// the key and the tables that key signed, together: it takes both in that one session, and
/// refuses nothing on the way.
fn a_rotation_offered_at_once_lands_in_one_session<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let tables = body(20_000, 8);
    let m = signed_by(
        test_identity::manifest_for(ArtifactKind::Tables, 2, &tables),
        NEW_SEED,
    );
    w.server.publish(&m.signed, &tables);
    w.server
        .set_fleet(ArtifactKind::Tables, HARDWARE_ID, Some(2));
    fleet(&mut w.server, ArtifactKind::Trust, 2, &store_with_new_key());

    let (sid, _, out) = handshake(&mut w.server, &mut w.boats[0]);
    assert_eq!(offers(&out).len(), 1);
    assert_eq!(offers(&out)[0].len(), 2, "both in the one Offer");
    w.server.disconnect(sid);
    w.boats[0].disconnect();

    w.connect(0);
    assert_eq!(w.boats[0].trust_version(), 2);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(m.manifest, tables))
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![
            (ArtifactKind::Tables, 2, Outcome::Applied, NO_REASON),
            (ArtifactKind::Trust, 2, Outcome::Applied, NO_REASON),
        ]
    );
    assert!(w.server.alerts().is_empty(), "{:?}", w.server.alerts());
}

fn a_pinned_configuration_reaches_only_its_device<S: NewServer>() {
    let mut w = World::<S>::new(2, ROOMY);
    let (mine, other) = (w.boats[0].device_id, w.boats[1].device_id);
    let config = body(900, 7);
    let m = release(ArtifactKind::Configuration, 2, &config);
    w.server.publish(&m.signed, &config);
    w.server
        .set_device_artifact(&mine, ArtifactKind::Configuration, Some(2));

    w.connect(0);
    w.connect(1);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Configuration),
        Some(&(m.manifest, config))
    );
    assert!(w.boats[1].sink().applied().is_empty());
    assert_eq!(
        reported(&w.server, &mine),
        vec![(ArtifactKind::Configuration, 2, Outcome::Applied, NO_REASON)]
    );
    assert!(w.server.reports(&other).is_empty());
    assert!(w.server.alerts().is_empty());
}

fn a_stale_fetch_gets_an_empty_chunk<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let tables = body(5000, 8);
    let m = release(ArtifactKind::Tables, 2, &tables);
    w.server.publish(&m.signed, &tables);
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
    let forged = signed_by(
        test_identity::manifest_for(ArtifactKind::Tables, 2, &tables),
        ROGUE_SEED,
    );
    w.server.publish(&forged.signed, &tables);
    w.server
        .set_fleet(ArtifactKind::Tables, HARDWARE_ID, Some(2));

    let reason: u32 = Refusal::ThresholdNotMet.code().into();
    w.connect(0);
    assert!(w.boats[0].sink().applied().is_empty());
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 2, Outcome::Refused, reason)]
    );
    assert_eq!(
        w.server.alerts(),
        &[Alert::Artifact {
            device,
            kind: ArtifactKind::Tables,
            version: 2,
            outcome: Outcome::Refused,
            reason,
        }]
    );
}

/// A default is for one hardware id: a boat of other hardware is offered nothing of it, at its
/// Hello or later, even where its own hardware has none.
fn a_default_for_other_hardware_is_not_offered<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let b = body(3000, 14);
    let theirs = for_other_hardware(ArtifactKind::Tables, 3, &b);
    w.server.publish(&theirs.signed, &b);
    w.server
        .set_fleet(ArtifactKind::Tables, OTHER_HARDWARE, Some(3));
    let (sid, _, out) = handshake(&mut w.server, &mut w.boats[0]);
    assert!(offers(&out).is_empty());
    w.server.disconnect(sid);
    w.boats[0].disconnect();

    let mine = fleet(&mut w.server, ArtifactKind::Tables, 2, &b);
    w.connect(0);
    let running = Some(&(mine.manifest, b));
    assert_eq!(w.boats[0].sink().running(ArtifactKind::Tables), running);
    w.server
        .set_fleet(ArtifactKind::Tables, OTHER_HARDWARE, None);
    w.server
        .set_fleet(ArtifactKind::Tables, OTHER_HARDWARE, Some(3));
    // What the boat applied is no longer wanted, so its Offer empties; nothing else is sent.
    let sid = w.link(0).unwrap();
    assert_eq!(
        deferred_offers(&mut w.server),
        BTreeMap::from([(sid, vec![vec![]])])
    );
}

/// A configuration has a fleet default as every kind has.
fn a_default_configuration_reaches_every_boat_of_its_hardware<S: NewServer>() {
    let mut w = World::<S>::new(2, ROOMY);
    let config = body(700, 15);
    let m = fleet(&mut w.server, ArtifactKind::Configuration, 2, &config);
    let running = (m.manifest, config);
    for i in 0..2 {
        w.connect(i);
        assert_eq!(
            w.boats[i].sink().running(ArtifactKind::Configuration),
            Some(&running)
        );
    }
}

/// The registry may be wrong about a device's hardware. The device is not.
fn a_boat_refuses_what_is_for_other_hardware<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let wrong = Registration {
        hardware_id: OTHER_HARDWARE.into(),
        ..test_identity::registration(&device, w.boats[0].public_key(), DeviceState::Active)
    };
    w.server.register(device, wrong);
    let b = body(3000, 16);
    let theirs = for_other_hardware(ArtifactKind::Firmware, 2, &b);
    w.server.publish(&theirs.signed, &b);
    w.server
        .set_fleet(ArtifactKind::Firmware, OTHER_HARDWARE, Some(2));
    w.connect(0);
    assert!(w.boats[0].sink().applied().is_empty());
    let reason = Refusal::WrongHardware.code().into();
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Firmware, 2, Outcome::Refused, reason)]
    );
}

/// The servers pass a reason on as it came, one they do not know included.
fn a_reason_is_kept_as_the_device_sent_it<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let (sid, _, _) = handshake(&mut w.server, &mut w.boats[0]);
    let report = Report {
        kind: ArtifactKind::Tables as u32,
        version: 2,
        outcome: Outcome::Refused as u32,
        reason: 4_000_000_000,
    };
    assert!(
        !w.server
            .on_message(sid, Envelope::of(Body::Report(report)))
            .close
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 2, Outcome::Refused, 4_000_000_000)]
    );
}

/// A device that learns the time during a download refuses what it had begun to fetch: between
/// two chunks, or after the last. The session goes on, and a Fetch is still answered.
fn a_stale_refusal_during_a_download_is_kept_and_the_session_goes_on<S: NewServer>() {
    let reason: u32 = Refusal::Stale.code().into();
    let b = body(MAX_CHUNK + 100, 17);
    for fetched in 1..=2 {
        let mut w = World::<S>::new(1, ROOMY);
        let device = w.boats[0].device_id;
        fleet(&mut w.server, ArtifactKind::Tables, 2, &b);
        let (sid, _, _) = handshake(&mut w.server, &mut w.boats[0]);
        let at = [0, MAX_CHUNK];
        let fetch = |server: &mut S, i: usize| {
            let msg = Body::Fetch(Fetch {
                kind: ArtifactKind::Tables as u32,
                version: 2,
                offset: at[i] as u64,
            });
            let reply = server.on_message(sid, Envelope::of(msg));
            assert!(!reply.close);
            let chunk = Chunk {
                kind: ArtifactKind::Tables as u32,
                version: 2,
                offset: at[i] as u64,
                bytes: b[at[i]..(at[i] + MAX_CHUNK).min(b.len())].to_vec(),
            };
            assert_eq!(reply.out, vec![Envelope::of(Body::Chunk(chunk))]);
        };
        for i in 0..fetched {
            fetch(&mut w.server, i);
        }
        let report = Report {
            kind: ArtifactKind::Tables as u32,
            version: 2,
            outcome: Outcome::Refused as u32,
            reason,
        };
        let reply = w.server.on_message(sid, Envelope::of(Body::Report(report)));
        assert!(!reply.close && reply.out.is_empty(), "{reply:?}");
        assert_eq!(
            reported(&w.server, &device),
            vec![(ArtifactKind::Tables, 2, Outcome::Refused, reason)]
        );
        assert_eq!(
            w.server.alerts(),
            &[Alert::Artifact {
                device,
                kind: ArtifactKind::Tables,
                version: 2,
                outcome: Outcome::Refused,
                reason,
            }]
        );
        fetch(&mut w.server, 0);
    }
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
        Some(&(m.manifest, firmware))
    );
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Firmware, 2, Outcome::Applied, NO_REASON)]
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
        Some(&(m.manifest, firmware))
    );
    w.connect(0);
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Firmware, 2, Outcome::Applied, NO_REASON)]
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
        Some(&(m.manifest, firmware))
    );
    w.disconnect(0);
    w.connect(0);
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Firmware, 2, Outcome::Applied, NO_REASON)]
    );
}

/// A pin cleared back to an older fleet default while the boat runs the pinned version: the
/// server filters by what the boat reported applied, so it offers nothing older, the boat
/// refuses nothing, and its status still says applied.
fn a_cleared_pin_offers_nothing_older_than_what_was_applied<S: NewServer>() {
    let mut w = World::<S>::new(1, ROOMY);
    let device = w.boats[0].device_id;
    let v3 = fleet(&mut w.server, ArtifactKind::Tables, 3, &body(4000, 3));
    let v5 = body(5000, 5);
    let pinned = release(ArtifactKind::Tables, 5, &v5);
    w.server.publish(&pinned.signed, &v5);
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, Some(5));

    w.connect(0);
    assert_eq!(
        w.boats[0].sink().running(ArtifactKind::Tables),
        Some(&(pinned.manifest, v5))
    );
    w.server
        .set_device_artifact(&device, ArtifactKind::Tables, None);
    let sid = w.link(0).unwrap();
    let deferred = deferred_offers(&mut w.server);
    let sent: Vec<&Vec<u8>> = deferred.get(&sid).into_iter().flatten().flatten().collect();
    assert!(!sent.contains(&&v3.signed), "version 3 offered");
    // The boat takes the session's next Offers too, and refuses nothing.
    w.pump(0);
    assert!(w.server.alerts().is_empty(), "{:?}", w.server.alerts());
    assert_eq!(
        reported(&w.server, &device),
        vec![(ArtifactKind::Tables, 5, Outcome::Applied, NO_REASON)]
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
    a_pinned_configuration_reaches_only_its_device,
    a_stale_fetch_gets_an_empty_chunk,
    a_fetch_before_active_closes,
    a_fetch_or_a_report_ends_the_resync_window,
    a_refusal_is_recorded_and_alerted,
    a_default_for_other_hardware_is_not_offered,
    a_default_configuration_reaches_every_boat_of_its_hardware,
    a_boat_refuses_what_is_for_other_hardware,
    a_reason_is_kept_as_the_device_sent_it,
    a_stale_refusal_during_a_download_is_kept_and_the_session_goes_on,
    a_big_download_leaves_the_durable_lane_alone,
    a_deferred_apply_reports_later,
}
