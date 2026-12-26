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
