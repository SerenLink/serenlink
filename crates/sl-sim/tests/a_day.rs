//! The day of `sl_sim::suite::a_day` on both servers at once: it is stored whole on each, and they
//! send the same bytes.
use sl_sim::gateway::SimGateway;
use sl_sim::refserver::RefServer;
use sl_sim::suite::a_day::{check, day};

#[test]
fn a_day_is_stored_whole_and_both_servers_say_the_same() {
    let (a, b) = std::thread::scope(|s| {
        let core = s.spawn(day::<SimGateway>);
        (day::<RefServer>(), core.join().expect("the gateway's day"))
    });
    let (from_ref, from_core) = (a.sent(), b.sent());
    // An Ack for each frame, most of them full: the week alone is over 200.
    assert!(from_ref.len() > 200, "only {} messages", from_ref.len());
    assert!(
        from_ref == from_core,
        "first difference at message {:?} of {} and {}",
        from_ref.iter().zip(from_core).position(|(x, y)| x != y),
        from_ref.len(),
        from_core.len()
    );
    check(&a);
    check(&b);
}
