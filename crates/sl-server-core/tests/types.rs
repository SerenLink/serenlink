use sl_proto::ids::Class;
use sl_server_core::check::QuarantineReason;
use sl_server_core::types::{Alert, Reply};

#[test]
fn only_the_gateways_own_limits_raise_gateway_only_alerts() {
    let d = [1u8; 16];
    assert!(Alert::RepeatedDamage(d, Class::P0, 3).gateway_only());
    assert!(Alert::EpochFight(d).gateway_only());
    let shared = [
        Alert::StaleEpoch(d),
        Alert::CursorBelowMark(d),
        Alert::Diverged(d),
        Alert::HashConflict(d, Class::P0, 1),
        Alert::Quarantined(d, Class::P1, 0, QuarantineReason::OuterMismatch),
        Alert::OutOfOrder(d, Class::P2, 4),
        Alert::Damaged(d, Class::P2, 9),
        Alert::BadSignature(d),
    ];
    for alert in shared {
        assert!(!alert.gateway_only(), "{alert:?}");
    }
}

#[test]
fn a_closing_reply_says_nothing() {
    let reply = Reply::close();
    assert!(reply.close && reply.out.is_empty());
    assert!(!Reply::send(Vec::new()).close);
    assert_eq!(Reply::default(), Reply::send(Vec::new()));
}
