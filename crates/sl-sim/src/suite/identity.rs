//! The server's identity and clock, as the boats see them, on every server.
use crate::server::NewServer;
use crate::world::World;
use sl_proto::ids::Class;
use sl_proto::record::AnchorSource;

/// A boat's first session leaves a Server anchor in its next sealed P0 block.
pub fn the_welcome_anchors_the_boat<S: NewServer>() {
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
        assert_eq!(anchors[0].utc_ms, crate::SIM_EPOCH_MS + connected_at);
        for a in &anchors {
            assert_eq!(a.utc_ms, crate::SIM_EPOCH_MS + a.mono_ms, "{a:?}");
            assert_eq!(a.quality, 0, "{a:?}");
        }
    } else {
        // The server keeps its own clock, so the exact time is not known here.
        assert!(anchors.iter().all(|a| a.utc_ms >= crate::SIM_EPOCH_MS));
    }
}
