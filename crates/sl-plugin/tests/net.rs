//! The connection against a real TLS server (AWS-LC, as the gateway's) that splits, delays, drops
//! and goes silent, seen through the whole plugin.
mod world;

use sl_core::session::Phase;
use sl_plugin::identity::Home;
use sl_plugin::settings::Settings;
use sl_plugin::shell::Shell;
use sl_proto::ids::Class;
use tungstenite::Message;
use world::*;

struct Boat {
    world: World,
    shell: Shell,
    _dir: tempfile::TempDir,
}

fn boat(seed: u64) -> Boat {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(seed);
    let settings = Settings {
        server: Some((HOSTNAME.into(), 443)),
        device_id: Some(DEVICE),
        log_bytes: 64 << 20,
    };
    let home = Home::new(dir.path());
    let shell = Shell::open(&mut world, build(), home, &settings, 0).unwrap();
    let key = shell.engine().public_key();
    world.server.register(DEVICE, registration(key));
    Boat {
        world,
        shell,
        _dir: dir,
    }
}

impl Boat {
    /// Polls, and `deltas` between two; the seconds until the session is active.
    fn until_active(&mut self, seconds: u64, deltas: u64) -> Option<u64> {
        let from = self.world.now_ms;
        for _ in 0..seconds {
            self.second(deltas);
            if self.shell.engine().phase() == Phase::Active {
                return Some((self.world.now_ms - from) / 1_000);
            }
        }
        None
    }

    fn second(&mut self, deltas: u64) {
        let end = self.world.now_ms + 1_000;
        for i in 0..deltas {
            self.world.advance(1_000 / (deltas + 1));
            let now = self.world.now_ms;
            let text = delta("s", &format!("environment.n{i}"), &now.to_string());
            self.shell.delta(&mut self.world, &text, now, UTC_MS + now);
        }
        let left = end - self.world.now_ms;
        self.world.advance(left);
        self.shell.poll(&mut self.world, end);
    }
}

#[test]
fn a_session_opens_within_the_servers_ten_seconds() {
    // The gateway gives 10 s from accepting the connection to its Welcome.
    // Between two polls, each delta moves it on.
    for (delay_ms, split, deltas) in [
        (0, 0, 0),
        (50, 0, 0),
        (450, 0, 0),
        (50, 700, 10),
        (300, 1_400, 10),
        (900, 0, 10),
    ] {
        let mut b = boat(3);
        (b.world.delay_ms, b.world.split) = (delay_ms, split);
        assert!(b.until_active(60, deltas).is_some());
        let took = b.world.openings[0];
        println!("{delay_ms} ms one way, {deltas} deltas a second: {took} ms");
        let limit = if (delay_ms, deltas) == (50, 10) {
            2_000
        } else {
            9_000
        };
        assert!(took < limit, "{delay_ms} {deltas} {took}");
        assert_eq!(b.world.attempts.len(), 1);
    }
}

#[test]
fn single_bytes_and_a_slow_link_are_the_same_session() {
    let mut b = boat(4);
    (b.world.delay_ms, b.world.split) = (200, 1);
    assert!(b.until_active(60, 5).is_some());
    for _ in 0..60 {
        b.second(5);
    }
    assert!(b.world.ends.is_empty(), "{:?}", b.world.ends);
    assert!(!b.world.server.stored(&DEVICE, Class::P1).is_empty());
}

#[test]
fn it_answers_pings_and_leaves_a_silent_server() {
    let mut b = boat(5);
    b.until_active(20, 0).unwrap();
    for i in 0..300 {
        if i % 30 == 0 {
            b.world.ping();
        }
        b.second(0);
    }
    assert_eq!(b.world.attempts.len(), 1, "a quiet connection stays");
    assert_eq!(b.world.pongs, 10);
    b.world.silent = true;
    let from = b.world.now_ms;
    while b.world.attempts.len() == 1 {
        b.second(0);
        assert!(b.world.now_ms < from + 100_000);
    }
    assert!(b.world.now_ms >= from + 60_000);
    assert!(
        b.world
            .debugs
            .iter()
            .any(|d| d.contains("nothing heard for 90 s"))
    );
}

#[test]
fn the_wait_between_attempts_grows_to_five_minutes_and_starts_again() {
    let mut b = boat(6);
    b.world.down = true;
    for _ in 0..4_000 {
        b.second(0);
    }
    let waits: Vec<u64> = b.world.attempts.windows(2).map(|w| w[1] - w[0]).collect();
    println!("waits {waits:?}");
    assert!(waits[0] <= 3_000);
    assert!(waits.iter().all(|w| *w <= 304_000));
    assert!(waits.iter().rev().take(3).all(|w| *w >= 150_000));
    b.world.down = false;
    b.until_active(310, 0).unwrap();
    for _ in 0..61 {
        b.second(0);
    }
    b.world.cut();
    assert!(b.until_active(12, 0).is_some());
}

#[test]
fn a_server_that_lets_in_and_closes_is_not_asked_every_second() {
    let mut b = boat(8);
    for _ in 0..3_600 {
        b.second(0);
        if b.shell.engine().phase() == Phase::Active {
            b.world.cut();
        }
    }
    let waits: Vec<u64> = b.world.attempts.windows(2).map(|w| w[1] - w[0]).collect();
    println!("waits {waits:?}");
    assert!(waits.len() <= 30, "{}", waits.len());
    assert!(waits.iter().rev().take(3).all(|w| *w >= 150_000));
}

#[test]
fn a_server_that_answers_pings_and_nothing_else_is_left() {
    let mut b = boat(9);
    b.world.mute = true;
    for i in 0..70 {
        if i % 10 == 0 {
            b.world.ping();
        }
        b.second(0);
    }
    assert!(b.world.pongs >= 5, "{}", b.world.pongs);
    assert!(b.world.attempts.len() >= 2);
    let status = b.world.status();
    assert!(
        status.contains("last: the server does not answer"),
        "{status}"
    );
}

#[test]
fn a_certificate_must_fit_the_name_and_the_time() {
    for (shown, why) in [
        (Shown::OtherNames, "not valid for name"),
        (Shown::Expired, "expired"),
        (Shown::NotYetValid, "not valid yet"),
    ] {
        let mut b = boat(10);
        b.world.shown = shown;
        assert!(b.until_active(60, 0).is_none());
        let status = b.world.status().to_string();
        assert!(
            status.contains("last: TLS: ") && status.contains(why),
            "{status}"
        );
        // The names in a certificate are the other side's words.
        assert!(status.len() < 400, "{} bytes: {status}", status.len());
        assert!(b.world.debugs.iter().all(|d| d.len() < 400));
        assert!(b.world.groups().is_empty());
        // The next connection may find it put right.
        b.world.shown = Shown::Good;
        assert!(b.until_active(310, 0).is_some());
    }
}

#[test]
fn every_connection_checks_the_certificate() {
    let mut b = boat(11);
    for _ in 0..3 {
        b.until_active(60, 0).unwrap();
        b.second(0);
        b.world.cut();
        b.second(0);
    }
    assert_eq!(b.world.handshakes.len(), 3);
    // A resumed session shows none.
    let resumed = |k: &rustls::HandshakeKind| *k == rustls::HandshakeKind::Resumed;
    assert!(!b.world.handshakes.iter().any(resumed));
}

#[test]
fn what_the_protocol_has_not_ends_the_connection() {
    let long = vec![0; sl_plugin::net::MESSAGE_MAX + 1];
    for (message, why) in [
        (Message::text("hello"), "the server sent text"),
        (Message::binary(long), "Message too long"),
        (Message::binary(vec![0xff; 9]), "cannot be read"),
        (Message::Close(None), "the server closed the connection"),
    ] {
        for split in [0, 1_400] {
            let mut b = boat(12);
            b.until_active(60, 0).unwrap();
            b.world.split = split;
            b.world.say(&message);
            for _ in 0..5 {
                b.second(0);
            }
            let left = |d: &String| d.starts_with("disconnected: ") && d.contains(why);
            assert!(
                b.world.debugs.iter().any(left),
                "{why}: {:?}",
                b.world.debugs
            );
            assert!(b.until_active(60, 0).is_some());
        }
    }
}

#[test]
fn a_server_whose_certificate_no_root_signed_gets_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(7);
    let settings = Settings {
        server: Some((HOSTNAME.into(), 443)),
        device_id: Some(DEVICE),
        log_bytes: 64 << 20,
    };
    let mut build = build();
    build.dev_root = &[];
    let home = Home::new(dir.path());
    let mut shell = Shell::open(&mut world, build, home, &settings, 0).unwrap();
    for _ in 0..30 {
        world.advance(1_000);
        let now = world.now_ms;
        shell.poll(&mut world, now);
    }
    assert!(
        world.debugs.iter().any(|d| d.contains("TLS")),
        "{:?}",
        world.debugs
    );
    assert!(
        world.ends.iter().all(|e| e.starts_with("TLS")),
        "{:?}",
        world.ends
    );
    assert!(
        world.status().contains("Connecting; last: TLS"),
        "{}",
        world.status()
    );
}

#[test]
fn it_takes_the_hybrid_key_exchange_and_x25519_where_there_is_none() {
    for (classic, group) in [
        (false, rustls::NamedGroup::X25519MLKEM768),
        (true, rustls::NamedGroup::X25519),
    ] {
        let mut b = boat(6);
        b.world.classic = classic;
        b.until_active(20, 0).unwrap();
        assert_eq!(b.world.groups(), [group]);
    }
}
