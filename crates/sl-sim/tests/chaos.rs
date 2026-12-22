//! Seeded random scenarios, run on the reference server and on the gateway.
use rand::rngs::SmallRng;
use rand::{Rng, SeedableRng};
use sl_proto::ids::Class;
use sl_sim::server::NewServer;
use sl_sim::world::World;

const BOATS: usize = 3;
const STEPS: usize = 400;

fn run<S: NewServer>(seed: u64) -> World<S> {
    let mut rng = SmallRng::seed_from_u64(seed);
    let mut w = World::<S>::new(BOATS, 64 << 20);
    for _ in 0..STEPS {
        let i = rng.gen_range(0..BOATS);
        match rng.gen_range(0..100) {
            0..50 => w.boats[i].run(rng.gen_range(1..30)),
            50..62 => w.connect(i),
            62..70 => w.disconnect(i),
            70..80 => w.pump(i),
            80..86 => w.boats[i].cut_power_after(rng.gen_range(0..400)),
            86..92 => w.backup(),
            92..95 => w.restore(),
            _ => w.pump_all(),
        }
    }
    w.settle();
    w
}

fn nothing_is_lost_or_duplicated_under_random_faults<S: NewServer>() {
    for seed in 0..40 {
        let w = run::<S>(seed);
        for (i, boat) in w.boats.iter().enumerate() {
            for class in Class::ALL {
                assert_eq!(
                    w.server.stored_hashes(&boat.device_id, class),
                    boat.truth[class.index()],
                    "seed {seed}, boat {i}, {class:?}"
                );
            }
        }
    }
}

fn the_faults_actually_happen<S: NewServer>() {
    let w = run::<S>(1);
    assert!(
        w.boats.iter().any(|b| b.boot_id > 1),
        "no boat ever lost power"
    );
    assert!(
        w.boats.iter().all(|b| b.truth[0].len() > 100),
        "boats recorded too little"
    );
}

sl_sim::every_server! {
    nothing_is_lost_or_duplicated_under_random_faults,
    the_faults_actually_happen,
}
