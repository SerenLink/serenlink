//! The server's identity and clock, as the boats see them, on every server.
use sl_proto::ids::Class;
use sl_proto::record::AnchorSource;
use sl_sim::every_server;
use sl_sim::server::NewServer;
use sl_sim::world::World;

/// A boat's first session leaves a Server anchor in its next sealed P0 block.
fn the_welcome_anchors_the_boat<S: NewServer>() {
    let mut w = World::<S>::new(1, 1 << 20);
    w.boats[0].run(5);
    let connected_at = w.boats[0].mono_ms;
    w.connect(0);
    w.pump(0);
    w.boats[0].run(60);
    w.boats[0].flush();
    w.settle();
    let blocks = w.server.stored(&w.boats[0].device_id, Class::P0);
    let anchors: Vec<_> = blocks
        .iter()
        .flat_map(|b| b.block.anchors.iter())
        .filter(|a| a.source == AnchorSource::Server)
        .collect();
    assert!(!anchors.is_empty(), "no server anchor stored");
    if S::settable_clock() {
        // The World's clock is `SIM_EPOCH_MS` plus boat 0's, and the round trip takes no time.
        assert_eq!(anchors[0].mono_ms, connected_at);
        assert_eq!(anchors[0].utc_ms, sl_sim::SIM_EPOCH_MS + connected_at);
        for a in &anchors {
            assert_eq!(a.utc_ms, sl_sim::SIM_EPOCH_MS + a.mono_ms, "{a:?}");
            assert_eq!(a.quality, 0, "{a:?}");
        }
    } else {
        // The server keeps its own clock, so the exact time is not known here.
        assert!(anchors.iter().all(|a| a.utc_ms >= sl_sim::SIM_EPOCH_MS));
    }
}

every_server!(the_welcome_anchors_the_boat);

// The impostor scenarios: a boat that checks the server's proof refuses these.
use sl_core::session::SessionError;
use sl_core::trust::OfferError;
use sl_proto::trust::{SignedTrustStore, TrustError, TrustStore};
use sl_proto::wire::{Body, DeviceState, Envelope};
use sl_server_core::test_identity::{self, ROGUE_SEED};
use sl_sim::boat::{Boat, HOSTNAME};
use sl_sim::refserver::RefServer;

/// A boat registered on `server`, and the Challenge the server answers its Hello with, the two
/// on the same channel.
fn challenge_for(server: &mut RefServer, boat: &mut Boat) -> Envelope {
    server.register(boat.device_id, boat.public_key(), DeviceState::Active);
    let hello = boat.connect([0xB1; 32]).unwrap();
    let sid = server.connect([0xB1; 32]);
    server
        .on_message(sid, hello)
        .out
        .into_iter()
        .next()
        .expect("a Challenge")
}

/// Connect `boat` to `server` over two different channels, as a relay does, and hand the boat
/// the server's Challenge.
fn relay(server: &mut RefServer, boat: &mut Boat) -> Result<Vec<Envelope>, SessionError> {
    server.register(boat.device_id, boat.public_key(), DeviceState::Active);
    let hello = boat.connect([0xB1; 32]).unwrap();
    let sid = server.connect([0xB2; 32]);
    let challenge = server
        .on_message(sid, hello)
        .out
        .into_iter()
        .next()
        .expect("a Challenge");
    boat.receive_raw(challenge)
}

#[test]
fn a_relay_is_refused_before_the_device_signs() {
    let mut server = RefServer::new(HOSTNAME, [1 << 20; 3]);
    let mut boat = Boat::new(0, 1 << 20);
    assert_eq!(
        relay(&mut server, &mut boat),
        Err(SessionError::BadIdentity)
    );
}

#[test]
fn a_rogue_server_is_refused() {
    let rogue = test_identity::identity_with(1, &[HOSTNAME], &ROGUE_SEED);
    let mut server = RefServer::with_identity(HOSTNAME, [1 << 20; 3], rogue);
    let mut boat = Boat::new(0, 1 << 20);
    let challenge = challenge_for(&mut server, &mut boat);
    assert_eq!(boat.receive_raw(challenge), Err(SessionError::BadIdentity));
}

#[test]
fn a_server_for_another_host_is_refused() {
    let other = test_identity::identity_with(1, &["elsewhere.sim"], &test_identity::RELEASE_SEED);
    let mut server = RefServer::with_identity(HOSTNAME, [1 << 20; 3], other);
    let mut boat = Boat::new(0, 1 << 20);
    let challenge = challenge_for(&mut server, &mut boat);
    assert_eq!(boat.receive_raw(challenge), Err(SessionError::BadIdentity));
}

#[test]
fn a_store_that_revokes_the_server_takes_effect() {
    let baseline = test_identity::trust_store();
    let mut boat = Boat::with_trust(0, 1 << 20, &baseline);
    let mut next: TrustStore = baseline.open_baseline().unwrap();
    next.version = 2;
    next.min_serial = 2;
    boat.offer_trust(&SignedTrustStore::sign(
        &next,
        test_identity::RELEASE_KEY_ID,
        &test_identity::RELEASE_SEED,
    ))
    .unwrap();
    let mut server = RefServer::new(HOSTNAME, [1 << 20; 3]); // serial 1
    server.register(boat.device_id, boat.public_key(), DeviceState::Active);
    let hello = boat.connect([0xB1; 32]).unwrap();
    let Some(Body::Hello(h)) = &hello.body else {
        panic!()
    };
    assert_eq!(h.trust_version, 2);
    let sid = server.connect([0xB1; 32]);
    let challenge = server
        .on_message(sid, hello)
        .out
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(boat.receive_raw(challenge), Err(SessionError::BadIdentity));
    // Survives a reboot: the store is in the boat's storage.
    boat.reboot();
    let hello = boat.connect([0xB1; 32]).unwrap();
    let Some(Body::Hello(h)) = &hello.body else {
        panic!()
    };
    assert_eq!(h.trust_version, 2);
}

fn hello_trust_version(boat: &mut Boat) -> u32 {
    let hello = boat.connect([0xB1; 32]).unwrap();
    let Some(Body::Hello(h)) = &hello.body else {
        panic!()
    };
    h.trust_version
}

#[test]
fn a_rogue_store_is_refused() {
    let baseline = test_identity::trust_store();
    let mut boat = Boat::with_trust(0, 1 << 20, &baseline);
    let mut next = baseline.open_baseline().unwrap();
    next.version = 2;
    let result = boat.offer_trust(&SignedTrustStore::sign(
        &next,
        test_identity::RELEASE_KEY_ID,
        &ROGUE_SEED,
    ));
    assert!(matches!(result, Err(OfferError::Refused(_))), "{result:?}");
    assert_eq!(hello_trust_version(&mut boat), 1);
}

#[test]
fn a_store_that_is_not_newer_is_refused() {
    let baseline = test_identity::trust_store();
    let mut boat = Boat::with_trust(0, 1 << 20, &baseline);
    assert_eq!(
        boat.offer_trust(&baseline),
        Err(OfferError::Refused(TrustError::NotNewer))
    );
    assert_eq!(hello_trust_version(&mut boat), 1);
}

#[test]
fn a_clone_keeps_the_trust_store_in_the_image() {
    let baseline = test_identity::trust_store();
    let mut boat = Boat::with_trust(0, 1 << 20, &baseline);
    let mut next = baseline.open_baseline().unwrap();
    next.version = 2;
    boat.offer_trust(&SignedTrustStore::sign(
        &next,
        test_identity::RELEASE_KEY_ID,
        &test_identity::RELEASE_SEED,
    ))
    .unwrap();
    let mut clone = boat.clone_device();
    assert_eq!(hello_trust_version(&mut clone), 2);
}
