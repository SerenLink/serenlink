//! The tables of spec 5.2 on every server: what opens a session, which kind of session it is,
//! and what a session skips because only a later protocol knows it.
mod common;

use common::{DEVICE, HOST, first_epoch, junk, seal, signer};
use prost::Message as _;
use sl_proto::artifact::{ArtifactKind, Outcome};
use sl_proto::auth::{KeySigner, Signer as _, auth_message};
use sl_proto::ids::Class;
use sl_proto::manifest::Manifest;
use sl_proto::value::Value;
use sl_proto::wire::{
    Auth, Body, Cursor, DeviceState, Envelope, Fetch, Hello, PROTOCOL_VERSION, Report, Resync,
};
use sl_server_core::test_identity::{self, HARDWARE_ID, RELEASE_SEED, registration};
use sl_sim::refserver::{Alert, DeviceKey, Reply, SessionId};
use sl_sim::server::NewServer;

const GRANT: [u64; 3] = [1 << 20; 3];
const BINDING: [u8; 32] = sl_sim::TEST_BINDING;

/// One device, written out by hand, and one connection of it to a server.
struct Opening<S> {
    server: S,
    sid: SessionId,
    /// What the device says of itself; a test changes it before `hello`.
    said: Hello,
    nonce: Vec<u8>,
}

impl<S: NewServer> Opening<S> {
    fn over(mut server: S, state: Option<DeviceState>) -> Self {
        if let Some(state) = state {
            server.register(DEVICE, registration(&DEVICE, signer().public_key(), state));
        }
        let sid = server.connect(BINDING);
        let said = Hello {
            protocol_versions: vec![PROTOCOL_VERSION],
            device_id: DEVICE.to_vec(),
            hardware_id: HARDWARE_ID.into(),
            ..Hello::default()
        };
        Self {
            server,
            sid,
            said,
            nonce: Vec::new(),
        }
    }

    fn with_unknown_device() -> Self {
        Self::over(S::with_grant(HOST, GRANT), None)
    }

    fn in_state(state: DeviceState) -> Self {
        Self::over(S::with_grant(HOST, GRANT), Some(state))
    }

    /// An active device that speaks `versions`.
    fn speaking(versions: &[u32]) -> Self {
        let mut r = Self::in_state(DeviceState::Active);
        r.said.protocol_versions = versions.to_vec();
        r
    }

    /// The same, of a server that speaks `server` and has retired what is below `min_full`.
    fn between(versions: &[u32], server: &[u32], min_full: u32) -> Self {
        let server = S::with_versions(HOST, GRANT, server.to_vec(), min_full);
        let mut r = Self::over(server, Some(DeviceState::Active));
        r.said.protocol_versions = versions.to_vec();
        r
    }

    fn id(&self) -> DeviceKey {
        DEVICE
    }

    fn alerts(&self) -> &[Alert] {
        self.server.alerts()
    }

    /// Another connection of the device, which every later message is sent on.
    fn reconnect(&mut self) -> SessionId {
        std::mem::replace(&mut self.sid, self.server.connect(BINDING))
    }

    fn send(&mut self, body: Body) -> Reply {
        self.server.on_message(self.sid, Envelope::of(body))
    }

    fn hello(&mut self) -> Reply {
        let reply = self.send(Body::Hello(self.said.clone()));
        if let Some(Body::Challenge(c)) = reply.out.first().and_then(|m| m.body.as_ref()) {
            self.nonce = c.nonce.clone();
        }
        reply
    }

    fn auth(&mut self) -> Reply {
        self.auth_by(&signer())
    }

    fn auth_signed_by_another_key(&mut self) -> Reply {
        self.auth_by(&KeySigner::from_seed([0x66; 32]))
    }

    fn auth_by(&mut self, key: &KeySigner) -> Reply {
        let message = auth_message(&self.nonce, &DEVICE, HOST, &BINDING);
        self.send(Body::Auth(Auth {
            signature: key.sign(&message).to_vec(),
        }))
    }

    /// Hello and Auth; what the server sent after the Auth.
    fn open(&mut self) -> Reply {
        self.hello();
        self.auth()
    }

    /// The device's first frame, as good as it can be made: a server that takes data takes it.
    fn frame(&mut self) -> Reply {
        let block = common::block_of(Value::F64(1.0), 1);
        let frame = seal(first_epoch(), common::START, Class::P0, 0, &[block]);
        self.send(Body::Frame(frame))
    }

    /// A message this protocol does not have, as its bytes decode: field 99, two bytes long.
    fn message_from_a_later_protocol(&mut self) -> Reply {
        let bytes = [0x9a, 0x06, 0x02, 0x01, 0x02];
        let msg = Envelope::decode(&bytes[..]).expect("an unknown field is no error");
        assert_eq!(msg.body, None);
        self.server.on_message(self.sid, msg)
    }

    fn firmware_body(&self, version: u32) -> Vec<u8> {
        (0..40_000u32).map(|i| (i * 7 + version) as u8).collect()
    }

    /// Publish a firmware that speaks `protocols` and make it the default.
    fn publish_firmware_default(&mut self, version: u32, protocols: &[u32]) {
        let body = self.firmware_body(version);
        let manifest = Manifest {
            protocol_versions: protocols.to_vec(),
            ..test_identity::manifest_for(ArtifactKind::Firmware, version, &body)
        };
        let signed = test_identity::sign_manifest(&manifest, &[RELEASE_SEED]);
        self.server.publish(&signed, &body);
        self.server
            .set_fleet(ArtifactKind::Firmware, HARDWARE_ID, Some(version));
    }

    /// The whole body, chunk by chunk.
    fn fetch(&mut self, kind: ArtifactKind, version: u32) -> Vec<u8> {
        let size = self.firmware_body(version).len();
        let mut got = Vec::new();
        while got.len() < size {
            let reply = self.send(Body::Fetch(Fetch {
                kind: kind as u32,
                version,
                offset: got.len() as u64,
            }));
            let [
                Envelope {
                    body: Some(Body::Chunk(chunk)),
                },
            ] = &reply.out[..]
            else {
                panic!("expected one Chunk, got {reply:?}");
            };
            assert!(!chunk.bytes.is_empty(), "it is on offer");
            got.extend_from_slice(&chunk.bytes);
        }
        got
    }

    fn report(&mut self, kind: u32, version: u32, outcome: u32) -> Reply {
        self.send(Body::Report(Report {
            kind,
            version,
            outcome,
            reason: 0,
        }))
    }

    fn report_applied(&mut self, kind: ArtifactKind, version: u32) -> Reply {
        self.report(kind as u32, version, Outcome::Applied as u32)
    }
}

/// The messages of `reply` by name.
fn kinds(reply: &Reply) -> Vec<&'static str> {
    reply.out.iter().map(kind).collect()
}

fn kind(msg: &Envelope) -> &'static str {
    match msg.body.as_ref() {
        Some(Body::Challenge(_)) => "Challenge",
        Some(Body::Welcome(_)) => "Welcome",
        Some(Body::UpdateRequired(_)) => "UpdateRequired",
        Some(Body::Credit(_)) => "Credit",
        Some(Body::Offer(_)) => "Offer",
        Some(Body::Ack(_)) => "Ack",
        other => panic!("not a server's message here: {other:?}"),
    }
}

const FULL: [&str; 4] = ["Welcome", "Credit", "Credit", "Credit"];

fn an_unknown_device_is_challenged_and_refused_only_at_auth<S: NewServer>() {
    let mut r = Opening::<S>::with_unknown_device();
    assert_eq!(kinds(&r.hello()), ["Challenge"]);
    assert!(r.auth().close);
    assert!(
        r.alerts().is_empty(),
        "nothing says whether the device exists"
    );
}

fn a_revoked_device_is_named_only_after_its_signature_holds<S: NewServer>() {
    let mut r = Opening::<S>::in_state(DeviceState::Revoked);
    r.hello();
    assert!(r.auth_signed_by_another_key().close);
    assert_eq!(r.alerts(), [Alert::BadSignature(r.id())]);

    let mut r = Opening::<S>::in_state(DeviceState::Revoked);
    r.hello();
    let reply = r.auth();
    assert!(reply.close && reply.out.is_empty());
    assert_eq!(r.alerts(), [Alert::RevokedDevice(r.id())]);
}

fn other_hardware_than_the_certificates_is_alerted_and_refused<S: NewServer>() {
    let mut r = Opening::<S>::in_state(DeviceState::Active);
    r.said.hardware_id = "sl-other".into();
    assert_eq!(kinds(&r.hello()), ["Challenge"], "said only after the Auth");
    assert!(r.auth_signed_by_another_key().close);
    assert_eq!(r.alerts(), [Alert::BadSignature(r.id())]);

    let mut r = Opening::<S>::in_state(DeviceState::Active);
    r.said.hardware_id = "sl-other".into();
    r.hello();
    let reply = r.auth();
    assert!(reply.close && reply.out.is_empty());
    assert_eq!(r.alerts(), [Alert::WrongHardware(r.id())]);
    assert_eq!(r.server.epoch(&DEVICE), None, "no epoch was settled");
}

/// The certificate is what is signed: the registry's own field is not what the check reads.
fn the_hardware_is_the_certificates_and_not_the_registrys<S: NewServer>() {
    let said_by_the_registry = |certificate: Option<Vec<u8>>| {
        let mut r = Opening::<S>::over(S::with_grant(HOST, GRANT), None);
        let mut reg = registration(&DEVICE, signer().public_key(), DeviceState::Active);
        reg.hardware_id = "sl-other".into();
        reg.certificate = certificate.unwrap_or(reg.certificate);
        r.server.register(DEVICE, reg);
        r
    };
    let mut r = said_by_the_registry(None);
    assert_eq!(kinds(&r.open()), FULL);

    let mut r = said_by_the_registry(None);
    r.said.hardware_id = "sl-other".into();
    assert!(r.open().close);
    assert_eq!(r.alerts(), [Alert::WrongHardware(r.id())]);

    // One that cannot be read names no hardware, so nothing agrees with it.
    let mut r = said_by_the_registry(Some(vec![0xff; 8]));
    assert!(r.open().close);
    assert_eq!(r.alerts(), [Alert::WrongHardware(r.id())]);
}

/// The table is worked in order: the first line that applies answers.
fn the_first_finding_of_an_auth_decides<S: NewServer>() {
    let mut r = Opening::<S>::in_state(DeviceState::Revoked);
    r.said.hardware_id = "sl-other".into();
    r.said.protocol_versions = vec![1];
    assert!(r.open().close);
    assert_eq!(r.alerts(), [Alert::RevokedDevice(r.id())]);

    let mut r = Opening::<S>::speaking(&[1]);
    r.said.hardware_id = "sl-other".into();
    let reply = r.open();
    assert!(reply.close && reply.out.is_empty());
    assert_eq!(r.alerts(), [Alert::WrongHardware(r.id())]);
}

fn a_malformed_hello_closes<S: NewServer>() {
    let answer = |change: &dyn Fn(&mut Hello)| {
        let mut r = Opening::<S>::in_state(DeviceState::Active);
        change(&mut r.said);
        let reply = r.hello();
        assert!(r.alerts().is_empty());
        assert_eq!(reply.close, reply.out.is_empty());
        !reply.close
    };
    let cursors = |n: u32| -> Vec<Cursor> {
        let of = |class| Cursor {
            class,
            ..Cursor::default()
        };
        (0..n).map(of).collect()
    };
    assert!(answer(&|_| {}));
    assert!(!answer(&|h| h.device_id = vec![0xd1; 15]));
    assert!(!answer(&|h| h.device_id = vec![0xd1; 17]));
    assert!(!answer(&|h| h.hardware_id = String::new()));
    assert!(answer(&|h| h.hardware_id = "h".into()));
    assert!(answer(&|h| h.hardware_id = "h".repeat(64)));
    assert!(!answer(&|h| h.hardware_id = "h".repeat(65)));
    // Bytes, not characters: 33 of two bytes each.
    assert!(!answer(&|h| h.hardware_id = "é".repeat(33)));
    assert!(answer(&|h| h.cursors = cursors(3)));
    assert!(!answer(&|h| h.cursors = cursors(4)));
    assert!(answer(&|h| h.protocol_versions = vec![1; 8]));
    assert!(!answer(&|h| h.protocol_versions = vec![1; 9]));
    assert!(answer(&|h| h.protocol_versions = vec![]));
}

fn a_device_with_no_version_in_common_can_still_update<S: NewServer>() {
    let mut r = Opening::<S>::speaking(&[1]);
    r.publish_firmware_default(9, &[2]);
    r.hello();
    assert_eq!(kinds(&r.auth()), ["UpdateRequired", "Offer"]);
    assert_eq!(r.fetch(ArtifactKind::Firmware, 9), r.firmware_body(9));
    assert!(!r.report_applied(ArtifactKind::Firmware, 9).close);
    let reports = r.server.reports(&DEVICE);
    assert_eq!((reports.len(), reports[0].version), (1, 9));
    assert!(
        r.frame().close,
        "nothing is uploaded in an update-only session"
    );
}

fn a_version_below_the_oldest_still_served_can_only_update<S: NewServer>() {
    // The highest version both speak decides, wherever it stands in either list.
    for (device, server, min_full, full) in [
        (&[2][..], &[2, 3][..], 3, false),
        (&[2], &[2, 3], 2, true),
        (&[3, 2], &[2, 3], 3, true),
        (&[2, 3], &[3, 2], 3, true),
        (&[4, 2], &[2, 3], 3, false),
        (&[4], &[2, 3], 0, false),
        (&[], &[2, 3], 0, false),
    ] {
        let mut r = Opening::<S>::between(device, server, min_full);
        let reply = r.open();
        assert!(!reply.close);
        let expected: &[&str] = if full {
            &FULL
        } else {
            &["UpdateRequired", "Offer"]
        };
        assert_eq!(kinds(&reply), expected, "{device:?} {server:?} {min_full}");
        assert!(r.alerts().is_empty());
    }
}

/// The device tries a failed update again (spec 4.5): the server serves it as it did before.
fn an_update_only_session_is_served_a_failed_update_again<S: NewServer>() {
    let mut r = Opening::<S>::speaking(&[1]);
    r.publish_firmware_default(9, &[2]);
    assert_eq!(kinds(&r.open()), ["UpdateRequired", "Offer"]);
    let (firmware, failed) = (ArtifactKind::Firmware as u32, Outcome::Failed as u32);
    for _ in 0..12 {
        assert_eq!(r.fetch(ArtifactKind::Firmware, 9), r.firmware_body(9));
        assert!(!r.report(firmware, 9, failed).close);
    }
    assert_eq!(r.fetch(ArtifactKind::Firmware, 9), r.firmware_body(9));
    assert!(!r.report_applied(ArtifactKind::Firmware, 9).close);
}

/// A device with nothing to update to is told so: it waits, or tries another server.
fn an_update_only_session_is_always_sent_an_offer<S: NewServer>() {
    let mut r = Opening::<S>::between(&[1], &[2, 5], 0);
    let reply = r.open();
    assert_eq!(kinds(&reply), ["UpdateRequired", "Offer"]);
    let Some(Body::UpdateRequired(u)) = &reply.out[0].body else {
        panic!("checked above");
    };
    assert_eq!(u.protocol_versions, [2, 5]);
    let Some(Body::Offer(offer)) = &reply.out[1].body else {
        panic!("checked above");
    };
    assert!(offer.signed.is_empty());

    // What becomes available while it is connected is offered then.
    r.publish_firmware_default(9, &[2]);
    let deferred = r.server.take_deferred();
    assert_eq!(deferred.len(), 1);
    assert_eq!((deferred[0].sid, deferred[0].close), (r.sid, false));
    assert_eq!(kind(&deferred[0].out[0]), "Offer");
    assert_eq!(r.fetch(ArtifactKind::Firmware, 9), r.firmware_body(9));
}

fn an_update_only_session_settles_no_epoch_and_takes_no_data<S: NewServer>() {
    // A device with an epoch and a frame committed under it.
    let start = || {
        let mut r = Opening::<S>::in_state(DeviceState::Active);
        assert_eq!(kinds(&r.open()), FULL);
        assert!(!r.frame().close);
        assert_eq!(r.server.epoch(&DEVICE), Some(first_epoch()));
        let old = r.reconnect();
        r.said.protocol_versions = vec![1];
        // An epoch that is not the server's: a full session would alert and start another.
        r.said.epoch = vec![0x77; 16];
        assert_eq!(kinds(&r.open()), ["UpdateRequired", "Offer"]);
        assert!(
            r.server.on_message(old, Envelope::default()).close,
            "it is the device's session now"
        );
        r
    };
    let mut r = start();
    assert_eq!(r.server.epoch(&DEVICE), Some(first_epoch()));
    assert_eq!(r.server.committed_next(&DEVICE, Class::P0), 1);
    assert!(r.alerts().is_empty());
    assert_eq!(r.server.advance_backup(), [], "no Acks: it sent nothing");

    // Nothing else of a full session is taken either.
    assert!(r.send(Body::Resync(Resync::default())).close);
    let mut r = start();
    assert!(r.send(Body::Frame(junk(Class::P0, 1, 64))).close);
    assert!(r.alerts().is_empty(), "it is not looked at");
    let mut r = start();
    assert!(r.hello().close);

    // A change of state ends it, as it ends a full one.
    let mut r = start();
    r.server.set_state(&DEVICE, DeviceState::Hold);
    assert!(r.report_applied(ArtifactKind::Firmware, 9).close);
}

fn a_welcome_names_the_highest_shared_version_and_lists_the_servers<S: NewServer>() {
    let welcome = |device: &[u32], server: &[u32]| {
        let mut r = Opening::<S>::between(device, server, 0);
        common::welcome_of(&r.open().out)
    };
    let w = welcome(&[2], &[2, 3]);
    assert_eq!((w.protocol_version, w.protocol_versions), (2, vec![2, 3]));
    let w = welcome(&[2, 3, 4], &[2, 3]);
    assert_eq!((w.protocol_version, w.protocol_versions), (3, vec![2, 3]));

    let mut r = Opening::<S>::in_state(DeviceState::Active);
    let w = common::welcome_of(&r.open().out);
    assert!(w.is_intact());
    assert_eq!((w.protocol_version, w.protocol_versions), (2, vec![2]));

    // The Welcome that answers a Resync says the same.
    let mut r = Opening::<S>::between(&[2], &[2, 3], 0);
    r.open();
    let w = common::welcome_of(&r.send(Body::Resync(Resync::default())).out);
    assert_eq!((w.protocol_version, w.protocol_versions), (2, vec![2, 3]));
}

fn on_hold_nothing_is_uploaded_and_the_control_lane_works<S: NewServer>() {
    let mut r = Opening::<S>::in_state(DeviceState::Hold);
    r.publish_firmware_default(9, &[2]);
    r.hello();
    assert_eq!(
        kinds(&r.auth()),
        ["Welcome", "Offer"],
        "no Credit for any class"
    );
    assert_eq!(r.fetch(ArtifactKind::Firmware, 9), r.firmware_body(9));
    assert!(!r.report_applied(ArtifactKind::Firmware, 9).close);
    assert!(r.frame().close);
    assert_eq!(r.server.committed_next(&DEVICE, Class::P0), 0);
}

fn an_unclaimed_device_has_the_control_lane_alone<S: NewServer>() {
    let mut r = Opening::<S>::in_state(DeviceState::Unclaimed);
    r.publish_firmware_default(9, &[2]);
    assert_eq!(kinds(&r.open()), ["Welcome", "Offer"]);
    assert_eq!(r.fetch(ArtifactKind::Firmware, 9), r.firmware_body(9));
    assert!(r.frame().close);
}

fn active_and_stolen_devices_upload<S: NewServer>() {
    for state in [DeviceState::Active, DeviceState::Stolen] {
        let mut r = Opening::<S>::in_state(state);
        assert_eq!(kinds(&r.open()), FULL);
        assert_eq!(kinds(&r.frame()), ["Ack", "Credit"]);
    }
}

fn a_message_from_a_later_protocol_is_skipped_once_a_session_is_open<S: NewServer>() {
    let mut r = Opening::<S>::in_state(DeviceState::Active);
    assert!(r.message_from_a_later_protocol().close, "before the Hello");
    r.reconnect();
    r.hello();
    assert!(r.message_from_a_later_protocol().close, "before the Auth");
    assert_eq!(r.server.skipped(), 0);

    r.reconnect();
    assert_eq!(kinds(&r.open()), FULL);
    for n in 1..=2 {
        assert_eq!(r.message_from_a_later_protocol(), Reply::default());
        assert_eq!(r.server.skipped(), n);
    }
    // It changed nothing: the Welcome can still be answered with a Resync.
    let reply = r.send(Body::Resync(Resync::default()));
    assert_eq!(kinds(&reply), FULL);

    let mut r = Opening::<S>::speaking(&[1]);
    r.open();
    assert_eq!(r.message_from_a_later_protocol(), Reply::default());
    assert_eq!(r.server.skipped(), 1);
    assert!(!r.report_applied(ArtifactKind::Firmware, 1).close);
}

fn a_report_from_a_later_protocol_is_skipped<S: NewServer>() {
    let (applied, firmware) = (Outcome::Applied as u32, ArtifactKind::Firmware as u32);
    for versions in [&[PROTOCOL_VERSION], &[1]] {
        let mut r = Opening::<S>::speaking(versions);
        r.open();
        assert_eq!(r.report(99, 1, applied), Reply::default());
        assert_eq!(r.report(firmware, 1, 99), Reply::default());
        assert_eq!(r.server.skipped(), 2);
        assert!(r.server.reports(&DEVICE).is_empty());
        assert!(r.alerts().is_empty());
        assert!(!r.report(firmware, 1, applied).close);
        assert_eq!(r.server.reports(&DEVICE).len(), 1);
        assert_eq!(r.server.skipped(), 2);
    }
}

sl_sim::every_server!(
    an_unknown_device_is_challenged_and_refused_only_at_auth,
    a_revoked_device_is_named_only_after_its_signature_holds,
    other_hardware_than_the_certificates_is_alerted_and_refused,
    the_hardware_is_the_certificates_and_not_the_registrys,
    the_first_finding_of_an_auth_decides,
    a_malformed_hello_closes,
    a_device_with_no_version_in_common_can_still_update,
    a_version_below_the_oldest_still_served_can_only_update,
    an_update_only_session_is_served_a_failed_update_again,
    an_update_only_session_is_always_sent_an_offer,
    an_update_only_session_settles_no_epoch_and_takes_no_data,
    a_welcome_names_the_highest_shared_version_and_lists_the_servers,
    on_hold_nothing_is_uploaded_and_the_control_lane_works,
    an_unclaimed_device_has_the_control_lane_alone,
    active_and_stolen_devices_upload,
    a_message_from_a_later_protocol_is_skipped_once_a_session_is_open,
    a_report_from_a_later_protocol_is_skipped,
);
