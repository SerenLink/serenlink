//! The whole plugin but for its exports, in a world of its own.
mod world;

use sl_core::session::Phase;
use sl_plugin::identity::Home;
use sl_plugin::settings::Settings;
use sl_plugin::shell::{Shell, Slot};
use sl_proto::ids::Class;
use sl_proto::wire::DeviceState;
use world::*;

fn settings(device: bool) -> Settings {
    Settings {
        server: Some((HOSTNAME.into(), 443)),
        device_id: device.then_some(DEVICE),
        log_bytes: 64 << 20,
    }
}

/// `seconds` of polls, and `per_second` deltas between two.
fn run(world: &mut World, shell: &mut Shell, seconds: u64, per_second: u64) {
    for _ in 0..seconds {
        for i in 0..per_second {
            world.advance(1_000 / (per_second + 1));
            let value = format!("{}.5", world.now_ms);
            let text = delta("engine.1", &format!("propulsion.p{i}.revolutions"), &value);
            let now = world.now_ms;
            shell.delta(world, &text, now, UTC_MS + now);
        }
        world.advance(1_000 - per_second * (1_000 / (per_second + 1)));
        let now = world.now_ms;
        shell.poll(world, now);
    }
}

/// One value of `path`, from the source `source`.
fn value(world: &mut World, shell: &mut Shell, source: &str, path: &str, value: &str) {
    let now = world.now_ms;
    shell.delta(world, &delta(source, path, value), now, UTC_MS + now);
}

/// Whether a call of the slot ended. `None`: there was none to make.
fn enter(
    slot: &Slot,
    world: &mut World,
    call: impl FnOnce(&mut Shell, &mut World),
) -> Option<bool> {
    let now = world.now_ms;
    let mut made = false;
    let entered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        slot.enter(world, now, |shell, world| {
            made = true;
            call(shell, world);
        })
    }));
    match entered {
        Ok(true) => Some(true),
        Ok(false) => None,
        Err(_) => made.then_some(false),
    }
}

/// `seconds` of polls through the slot, with the server's pings.
fn poll(slot: &Slot, world: &mut World, seconds: u64) {
    for i in 0..seconds {
        if i % 30 == 0 {
            world.ping();
        }
        world.advance(1_000);
        let now = world.now_ms;
        enter(slot, world, |shell, world| shell.poll(world, now));
    }
}

fn started(world: &mut World, dir: &std::path::Path) -> Slot {
    let slot = Slot::new();
    let now = world.now_ms;
    let started = slot.start(world, build(), Home::new(dir), settings(true), now);
    started.unwrap();
    enter(&slot, world, |shell, world| {
        let key = shell.engine().public_key();
        world.server.register(DEVICE, registration(key));
    });
    slot
}

fn opened(world: &mut World, dir: &std::path::Path, device: bool) -> Shell {
    let now = world.now_ms;
    Shell::open(world, build(), Home::new(dir), &settings(device), now).unwrap()
}

#[test]
fn it_waits_for_registration_and_then_uploads_what_it_recorded_before() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(1);
    let mut shell = opened(&mut world, dir.path(), false);
    run(&mut world, &mut shell, 120, 5);
    assert!(world.status().contains("public key"), "{}", world.status());
    assert!(world.attempts.is_empty());
    let key = shell.engine().public_key();
    shell.stop(&mut world, 120_000);
    drop(shell);

    world.server.register(DEVICE, registration(key));
    let mut shell = opened(&mut world, dir.path(), true);
    assert_eq!(shell.engine().public_key(), key);
    run(&mut world, &mut shell, 300, 5);
    assert_eq!(shell.engine().phase(), Phase::Active);
    let blocks = world.server.stored(&DEVICE, Class::P1);
    let boots: std::collections::BTreeSet<u32> = blocks.iter().map(|b| b.block.boot_id).collect();
    assert_eq!(boots.len(), 2);
}

#[test]
fn the_status_says_how_it_goes() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(2);
    let mut shell = opened(&mut world, dir.path(), true);
    let key = shell.engine().public_key();
    world.server.register(DEVICE, registration(key));
    run(&mut world, &mut shell, 30, 5);
    assert_eq!(world.status(), "Up to date · development build");
    world.down = true;
    world.cut();
    run(&mut world, &mut shell, 600, 5);
    assert!(
        world
            .status()
            .starts_with("Recording. Connecting; last: cannot connect")
    );
    assert!(
        world.status().contains("oldest not uploaded: 10 min"),
        "{}",
        world.status()
    );
    world.down = false;
    run(&mut world, &mut shell, 400, 5);
    assert_eq!(world.status(), "Up to date · development build");
    world.server.set_state(&DEVICE, DeviceState::Hold);
    world.cut();
    run(&mut world, &mut shell, 60, 5);
    assert!(
        world.status().contains("paused by the server: Hold"),
        "{}",
        world.status()
    );
}

#[test]
fn data_of_another_device_is_not_uploaded_under_a_new_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(3);
    let mut shell = opened(&mut world, dir.path(), true);
    let key = shell.engine().public_key();
    world.server.register(DEVICE, registration(key));
    run(&mut world, &mut shell, 30, 1);
    drop(shell);
    let mut other = settings(true);
    other.device_id = Some([7; 16]);
    let home = Home::new(dir.path());
    let refused = Shell::open(&mut world, build(), home, &other, 40_000)
        .err()
        .unwrap();
    assert!(refused.contains(&"d1".repeat(16)), "{refused}");
}

#[test]
fn a_lost_seed_is_not_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(4);
    drop(opened(&mut world, dir.path(), true));
    std::fs::remove_file(dir.path().join("seed")).unwrap();
    let home = Home::new(dir.path());
    assert!(Shell::open(&mut world, build(), home, &settings(true), 0).is_err());
    assert!(!dir.path().join("seed").exists());
}

#[test]
fn a_lost_count_of_boots_is_found_again_in_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(5);
    for _ in 0..3 {
        let mut shell = opened(&mut world, dir.path(), true);
        run(&mut world, &mut shell, 20, 2);
    }
    std::fs::write(dir.path().join("boot"), b"xx").unwrap();
    drop(opened(&mut world, dir.path(), true));
    assert_eq!(
        std::fs::read(dir.path().join("boot")).unwrap(),
        4u32.to_le_bytes()
    );
}

#[test]
fn after_three_faults_in_an_hour_it_stops() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(6);
    let slot = Slot::new();
    let home = Home::new(dir.path());
    slot.start(&mut world, build(), home, settings(true), 0)
        .unwrap();
    let fault = |world: &mut World, now| {
        let call = || slot.enter(world, now, |_, _| panic!("planted"));
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(call)).is_err()
    };
    assert!(fault(&mut world, 0));
    for i in 1..=3 {
        assert!(fault(&mut world, i * 1_000), "fault {i}");
    }
    assert!(!slot.enter(&mut world, 5_000, |_, _| ()));
    assert_eq!(world.errors.len(), 1);
    // For good, until it is started again.
    assert!(!slot.enter(&mut world, 4_000_000, |_, _| ()));
    let home = Home::new(dir.path());
    slot.start(&mut world, build(), home, settings(true), 0)
        .unwrap();
    assert!(slot.enter(&mut world, 1, |_, _| ()));
}

#[test]
fn what_the_very_first_start_loses_is_declared() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(7);
    let mut shell = opened(&mut world, dir.path(), true);
    let text = delta("s", "environment.n", "1.5");
    shell.delta(&mut world, &text, 500, UTC_MS);
    // Before the first block is sealed.
    drop(shell);
    let mut shell = opened(&mut world, dir.path(), true);
    let key = shell.engine().public_key();
    world.server.register(DEVICE, registration(key));
    run(&mut world, &mut shell, 30, 1);
    let blocks = world.server.stored(&DEVICE, Class::P0);
    let gaps: Vec<_> = blocks.iter().flat_map(|b| &b.block.gaps).collect();
    assert!(gaps.iter().any(|g| g.from_boot == 1 && g.from_mono_ms == 0));
}

#[test]
fn a_disk_that_refuses_is_shown_and_what_it_cost_is_declared() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(8);
    let mut shell = opened(&mut world, dir.path(), true);
    let key = shell.engine().public_key();
    world.server.register(DEVICE, registration(key));
    run(&mut world, &mut shell, 30, 5);
    drop(shell);
    // The file that the next write goes to can be read, and not written.
    let lane = dir.path().join("log/p1");
    let segment = std::fs::read_dir(lane).unwrap().find_map(|e| {
        let path = e.unwrap().path();
        path.file_stem()?
            .to_str()?
            .parse::<u64>()
            .ok()
            .map(|_| path)
    });
    let segment = segment.unwrap();
    let allow = |mode| {
        let mode = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(&segment, mode).unwrap();
    };
    let mut shell = opened(&mut world, dir.path(), true);
    allow(0o444);
    let refused_from = world.now_ms;
    run(&mut world, &mut shell, 60, 5);
    assert!(world.status().contains("disk"), "{}", world.status());
    allow(0o644);
    run(&mut world, &mut shell, 700, 5);
    assert_eq!(world.status(), "Up to date · development build");
    let (mut held, mut lost) = (0, 0);
    for class in Class::ALL {
        for b in world.server.stored(&DEVICE, class) {
            let times = b.block.columns.iter().flat_map(|c| &c.samples);
            held += times
                .filter(|(at, _)| (refused_from..refused_from + 60_000).contains(at))
                .count();
            lost += b.block.gaps.iter().map(|g| g.lost_records).sum::<u64>() as usize;
        }
    }
    // Five values a second, each on a path of its own at most every 2 s.
    println!("{held} arrived, {lost} declared lost");
    assert!(held > 0 && held + lost >= 60, "{held} {lost}");
}

#[test]
fn a_start_that_fails_again_is_tried_a_minute_later_and_then_given_up() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(9);
    let slot = started(&mut world, dir.path());
    let seed = dir.path().join("seed");
    let kept = std::fs::read(&seed).unwrap();
    std::fs::write(&seed, b"short").unwrap();
    assert_eq!(
        enter(&slot, &mut world, |_, _| panic!("planted")),
        Some(false)
    );
    // Deltas come in all the time, and use up no restart.
    for _ in 0..100 {
        assert_eq!(enter(&slot, &mut world, |_, _| ()), None);
    }
    assert_eq!(world.errors.len(), 1);
    assert!(world.errors[0].contains("seed"), "{:?}", world.errors);
    world.advance(59_000);
    assert_eq!(enter(&slot, &mut world, |_, _| ()), None);
    assert_eq!(world.errors.len(), 1);
    std::fs::write(&seed, &kept).unwrap();
    world.advance(1_000);
    assert_eq!(enter(&slot, &mut world, |_, _| ()), Some(true));

    // One restart is left.
    std::fs::write(&seed, b"short").unwrap();
    assert_eq!(
        enter(&slot, &mut world, |_, _| panic!("planted")),
        Some(false)
    );
    for _ in 0..120 {
        world.advance(1_000);
        assert_eq!(enter(&slot, &mut world, |_, _| ()), None);
    }
    assert_eq!(world.errors.len(), 3, "{:?}", world.errors);
    let last = &world.errors[2];
    assert!(last.contains("stopped") && last.contains("seed"), "{last}");
}

/// Each panic leaves some of the plugin's stack behind, also when they are hours apart.
#[test]
fn after_ten_restarts_in_all_it_stays_stopped() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(9);
    let slot = started(&mut world, dir.path());
    let restart = |world: &mut World| {
        let panicked = enter(&slot, world, |_, _| panic!("planted"));
        assert_eq!(panicked, Some(false));
        world.advance(3_600_000);
        enter(&slot, world, |_, _| ())
    };
    for n in 1..=5 {
        assert_eq!(restart(&mut world), Some(true), "restart {n}");
    }
    // The owner's own restart gives nothing back.
    let start = |world: &mut World| {
        let (home, now) = (Home::new(dir.path()), world.now_ms);
        slot.start(world, build(), home, settings(true), now)
    };
    start(&mut world).unwrap();
    for n in 6..=10 {
        assert_eq!(restart(&mut world), Some(true), "restart {n}");
    }
    start(&mut world).unwrap();
    assert!(world.errors.is_empty(), "{:?}", world.errors);

    assert_eq!(restart(&mut world), None);
    assert_eq!(enter(&slot, &mut world, |_, _| ()), None);
    let end = "stopped after 10 restarts, restart SignalK";
    assert_eq!(world.errors, [end]);
    assert_eq!(start(&mut world), Err(end.into()));
    assert_eq!(enter(&slot, &mut world, |_, _| ()), None);
}

#[test]
fn a_panic_while_it_starts_again_is_not_its_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(10);
    let slot = started(&mut world, dir.path());
    assert_eq!(
        enter(&slot, &mut world, |_, _| panic!("planted")),
        Some(false)
    );
    world.panic_in = Some(1);
    assert_eq!(enter(&slot, &mut world, |_, _| ()), None);
    assert_eq!(world.panic_in, None, "the restart called the host");
    poll(&slot, &mut world, 90);
    assert_eq!(world.status(), "Up to date · development build");
}

#[test]
fn a_panic_while_it_says_that_a_restart_failed_is_not_its_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(10);
    let slot = started(&mut world, dir.path());
    let seed = dir.path().join("seed");
    let kept = std::fs::read(&seed).unwrap();
    std::fs::write(&seed, b"short").unwrap();
    assert_eq!(
        enter(&slot, &mut world, |_, _| panic!("planted")),
        Some(false)
    );
    // After the call that says it starts again.
    world.panic_in = Some(1);
    assert_eq!(enter(&slot, &mut world, |_, _| ()), None);
    assert_eq!(world.panic_in, None);
    assert_eq!(world.errors.len(), 1, "{:?}", world.errors);
    std::fs::write(&seed, &kept).unwrap();
    world.advance(60_000);
    assert_eq!(enter(&slot, &mut world, |_, _| ()), Some(true));
}

#[test]
fn it_never_has_two_connections() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(11);
    let slot = started(&mut world, dir.path());
    poll(&slot, &mut world, 20);
    assert_eq!(world.open_connections(), 1);
    enter(&slot, &mut world, |_, _| panic!("planted"));
    enter(&slot, &mut world, |_, _| ());
    assert_eq!(world.open_connections(), 0);
    poll(&slot, &mut world, 20);
    assert_eq!(world.open_connections(), 1);
    // A second start, and a stop of a shell that is gone.
    let home = Home::new(dir.path());
    let now = world.now_ms;
    slot.start(&mut world, build(), home, settings(true), now)
        .unwrap();
    assert_eq!(world.open_connections(), 0);
    poll(&slot, &mut world, 20);
    assert_eq!(world.open_connections(), 1);
    enter(&slot, &mut world, |_, _| panic!("planted"));
    slot.stop(&mut world, now);
    assert_eq!(world.open_connections(), 0);
    assert_eq!(enter(&slot, &mut world, |_, _| ()), None);
}

/// Each call that the plugin makes of the host in its first 30 s panics once, in a run of its
/// own. All that is recorded after the next start arrives, and what the fault took is declared.
#[test]
fn a_panic_at_any_call_costs_one_restart() {
    let mut n = 0;
    loop {
        let dir = tempfile::tempdir().unwrap();
        let mut world = World::new(12);
        let slot = started(&mut world, dir.path());
        world.panic_in = Some(n);
        for i in 0..30 {
            world.advance(1_000);
            let now = world.now_ms;
            let text = delta("s", "environment.n", &i.to_string());
            enter(&slot, &mut world, |shell, world| {
                shell.delta(world, &text, now, UTC_MS + now);
            });
            enter(&slot, &mut world, |shell, world| shell.poll(world, now));
        }
        let hit = world.panic_in.take().is_none();
        // The engine lets what is small wait for company.
        poll(&slot, &mut world, 150);
        assert_eq!(world.status(), "Up to date · development build", "call {n}");
        assert!(world.errors.is_empty(), "call {n}: {:?}", world.errors);
        assert!(world.ends.is_empty(), "call {n}: {:?}", world.ends);
        assert_eq!(world.open_connections(), 1, "call {n}");
        let stored = Class::ALL.map(|c| world.server.stored(&DEVICE, c));
        let blocks = || stored.iter().flat_map(|s| s.iter()).map(|b| &b.block);
        let last = blocks().flat_map(|b| &b.columns).flat_map(|c| &c.samples);
        assert!(last.map(|(at, _)| *at).max() >= Some(29_000), "call {n}");
        let boots = blocks().map(|b| b.boot_id).max().unwrap();
        assert_eq!(boots, if hit { 2 } else { 1 }, "call {n}");
        let outage = blocks().flat_map(|b| &b.gaps).any(|g| g.from_boot == 1);
        assert_eq!(outage, hit, "call {n}");
        if !hit {
            break;
        }
        n += 1;
    }
    println!("{n} calls");
    assert!(n > 60, "{n}");
}

#[test]
fn a_server_that_is_no_name_is_refused_before_anything_is_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(13);
    let mut settings = settings(true);
    settings.server = Some(("not a name".into(), 443));
    let home = Home::new(dir.path());
    let refused = Shell::open(&mut world, build(), home, &settings, 0);
    assert_eq!(refused.err().unwrap(), "Server: not a name");
    assert!(!dir.path().join("log").exists());
}

#[test]
fn the_own_vessel_is_known_by_its_mmsi_or_its_uuid() {
    let mmsi = "vessels.urn:mrn:imo:mmsi:244000000";
    let uuid = "vessels.urn:mrn:signalk:uuid:own";
    for (path, json, context) in [
        ("mmsi", "\"244000000\"", mmsi),
        ("mmsi", "244000000", mmsi),
        ("mmsi", "\"\"", uuid),
        ("mmsi", "null", uuid),
        ("mmsi", "not JSON", uuid),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut world = World::new(14);
        world.paths.insert(path.into(), json.into());
        let mut shell = opened(&mut world, dir.path(), true);
        let samples = |shell: &Shell| shell.engine().log().next_seq(Class::P1);
        for (of, recorded) in [("vessels.other", false), (context, true)] {
            let text = delta("s", "environment.n", "1.5").replace(uuid, of);
            let now = world.now_ms;
            shell.delta(&mut world, &text, now, UTC_MS + now);
            run(&mut world, &mut shell, 10, 0);
            assert_eq!(samples(&shell) > 0, recorded, "{json} {of}");
        }
    }
}

#[test]
fn the_status_names_the_paths_with_more_than_one_source() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(15);
    let mut shell = opened(&mut world, dir.path(), true);
    let mut contest = |path: &str| {
        for source in ["a", "b"] {
            value(&mut world, &mut shell, source, path, "1.5");
        }
        let now = world.now_ms;
        shell.status_text(now)
    };
    let status = contest("environment.b");
    assert!(
        status.contains(" · more than one source: environment.b · "),
        "{status}"
    );
    contest("environment.d");
    contest(&format!("environment.a\\n{}", "x".repeat(200)));
    contest("environment.c");
    let status = contest("environment.e");
    let named = format!(
        "more than one source: environment.a {}…, environment.b, environment.c and 2 more · ",
        "x".repeat(66)
    );
    assert!(status.contains(&named), "{status}");
}

#[test]
fn nothing_is_uploaded_before_the_disk_says_whose_the_log_is() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(16);
    let mut shell = opened(&mut world, dir.path(), true);
    let key = shell.engine().public_key();
    world.server.register(DEVICE, registration(key));
    // No file can be renamed to a folder.
    let in_the_way = dir.path().join("device");
    std::fs::create_dir(&in_the_way).unwrap();
    run(&mut world, &mut shell, 60, 5);
    assert_eq!(shell.engine().phase(), Phase::Active);
    for class in Class::ALL {
        assert!(world.server.stored(&DEVICE, class).is_empty());
    }
    assert!(world.status().contains("disk full or failing"));
    std::fs::remove_dir(&in_the_way).unwrap();
    run(&mut world, &mut shell, 90, 5);
    assert_eq!(world.status(), "Up to date · development build");
    assert_eq!(std::fs::read(&in_the_way).unwrap(), DEVICE);
}

#[test]
fn what_the_log_has_evicted_is_not_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let mut world = World::new(17);
    let mut small = settings(true);
    small.log_bytes = 1 << 20;
    let home = Home::new(dir.path());
    let mut shell = Shell::open(&mut world, build(), home, &small, 0).unwrap();
    let key = shell.engine().public_key();
    world.server.register(DEVICE, registration(key));
    run(&mut world, &mut shell, 90, 0);
    assert_eq!(world.status(), "Up to date · development build");
    world.down = true;
    world.cut();
    // About 2 KiB a second.
    for i in 0..600 {
        let text = format!("\"{i}{}\"", "x".repeat(4_000));
        value(&mut world, &mut shell, "s", "environment.n", &text);
        run(&mut world, &mut shell, 2, 0);
    }
    let first = shell.engine().log().first_retained_seq(Class::P1).unwrap();
    assert!(first > 100, "{first}");
    // The oldest is the declaration of the first eviction, after half the time.
    let status = world.status();
    let minutes = status.split("oldest not uploaded: ").nth(1).unwrap();
    let minutes: u64 = minutes.split(' ').next().unwrap().parse().unwrap();
    assert!((5..15).contains(&minutes), "{status}");
}
