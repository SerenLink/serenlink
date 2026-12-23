//! The channel binding, on every server: an Auth signed on one TLS channel is
//! worthless on any other, so a relay cannot pass a genuine device's Auth along. Nor, since
//! the Challenge proves the server's identity for the channel, can a relay get the
//! device to sign at all without the identity key.
use sl_proto::wire::{Body, DeviceState, Envelope};
use sl_server_core::test_identity;
use sl_sim::boat::{Boat, HOSTNAME};
use sl_sim::refserver::{Alert, SessionId};
use sl_sim::server::NewServer;

const A: [u8; 32] = [0xA1; 32];
const B: [u8; 32] = [0xB2; 32];

/// How a handshake ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    Welcomed,
    Closed,
    /// The device refused what it was sent and dropped the connection.
    DeviceHungUp,
}

/// What the relay does to each message on its way from the server to the boat.
type Relay<'a> = &'a dyn Fn(Envelope) -> Envelope;

fn untouched(e: Envelope) -> Envelope {
    e
}

/// Connect `boat` on a channel whose binding it sees as `device_side` and the server sees as
/// `server_side`, then carry messages both ways (replies and deferred ones alike) until the
/// server welcomes the boat or closes the session.
fn handshake<S: NewServer>(
    server: &mut S,
    boat: &mut Boat,
    device_side: [u8; 32],
    server_side: [u8; 32],
    relay: Relay<'_>,
) -> (SessionId, End) {
    let hello = boat.connect(device_side).expect("a Hello");
    let sid: SessionId = server.connect(server_side);
    let mut up = vec![hello];
    for _ in 0..100 {
        let mut down = Vec::new();
        let mut closed = false;
        for msg in up.drain(..) {
            let reply = server.on_message(sid, msg);
            down.extend(reply.out);
            closed |= reply.close;
        }
        for d in server.take_deferred() {
            if d.sid == sid {
                down.extend(d.out);
                closed |= d.close;
            }
        }
        if down
            .iter()
            .any(|e| matches!(e.body, Some(Body::Welcome(_))))
        {
            assert!(!closed, "a Welcome and a close together");
            return (sid, End::Welcomed);
        }
        if closed {
            return (sid, End::Closed);
        }
        for msg in down {
            up.extend(boat.receive(relay(msg)));
        }
        if !boat.connected() {
            return (sid, End::DeviceHungUp);
        }
        if up.is_empty() {
            panic!("the handshake stalled");
        }
    }
    panic!("the handshake never ended");
}

fn an_auth_for_another_channel_is_refused<S: NewServer>() {
    let mut server = S::with_grant(HOSTNAME, [1_000; 3]);
    let mut boat = Boat::new(0, 1 << 20);
    let reg = test_identity::registration(&boat.device_id, boat.public_key(), DeviceState::Active);
    server.register(boat.device_id, reg);

    // A relay: the boat's TLS channel ends at the relay (binding A), the relay's own channel
    // to the server is another (binding B). The server's Challenge proves its identity for B,
    // so the boat refuses it and signs nothing; the server sees no Auth and alerts nothing.
    let (sid, end) = handshake(&mut server, &mut boat, A, B, &untouched);
    assert_eq!(end, End::DeviceHungUp);
    assert_eq!(server.alerts(), []);
    // The relay drops its own connection to the server once the boat has hung up.
    server.disconnect(sid);

    // A relay holding a stolen identity key proves the Challenge again for A. The boat's
    // genuine Auth, passed along, still names A, and the server on B refuses it.
    let device = boat.device_id;
    let reprove = |e: Envelope| match e.body {
        Some(Body::Challenge(c)) => {
            let nonce: [u8; 32] = c.nonce.as_slice().try_into().expect("a 32-byte nonce");
            Envelope::of(Body::Challenge(test_identity::challenge(
                HOSTNAME, &A, nonce, &device,
            )))
        }
        _ => e,
    };
    assert_eq!(
        handshake(&mut server, &mut boat, A, B, &reprove).1,
        End::Closed
    );
    assert_eq!(server.alerts(), [Alert::BadSignature(boat.device_id)]);
    boat.disconnect();

    // The same boat on one channel, both ends seeing the same binding, is welcomed.
    assert_eq!(
        handshake(&mut server, &mut boat, A, A, &untouched).1,
        End::Welcomed
    );
    assert_eq!(
        server.alerts(),
        [Alert::BadSignature(boat.device_id)],
        "no new alert"
    );
}

sl_sim::every_server! {
    an_auth_for_another_channel_is_refused,
}
