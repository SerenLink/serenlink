use sl_proto::ids::Class;
use sl_server_core::limits::{DamageLedger, DamageVerdict, EpochLedger, Limits};

#[test]
fn the_reference_limits_count_nothing() {
    let limits = Limits::reference();
    assert_eq!(
        (
            limits.epoch_fights,
            limits.damage_alert_after,
            limits.unbacked_max
        ),
        (None, None, None)
    );
    assert_eq!(limits.quarantine_quota, 8 << 20);
    let mut damage = DamageLedger::default();
    for _ in 0..10 {
        assert_eq!(
            damage.record(&limits, Class::P0, 4),
            DamageVerdict::default()
        );
    }
    let mut epochs = EpochLedger::default();
    assert!((0..100).all(|_| !epochs.issue(&limits, 0)));
}

#[test]
fn production_bounds_the_queue_of_commits_waiting_for_a_backup() {
    assert_eq!(Limits::production().unbacked_max, Some(1_024));
}

#[test]
fn the_third_damaged_arrival_alerts_and_each_from_it_waits_longer() {
    let limits = Limits::production();
    let mut damage = DamageLedger::default();
    let verdicts: Vec<DamageVerdict> = (0..10)
        .map(|_| damage.record(&limits, Class::P1, 7))
        .collect();
    assert_eq!(&verdicts[..2], [DamageVerdict::default(); 2]);
    let alerts: Vec<bool> = verdicts.iter().map(|v| v.alert).collect();
    assert_eq!(
        alerts,
        [
            false, false, true, false, false, false, false, false, false, false
        ]
    );
    let waits: Vec<Option<u64>> = verdicts[2..].iter().map(|v| v.wait_ms).collect();
    assert_eq!(
        waits,
        [
            60_000, 120_000, 240_000, 480_000, 960_000, 1_920_000, 3_600_000, 3_600_000
        ]
        .map(Some)
    );
}

#[test]
fn a_frame_taken_starts_its_count_again() {
    let limits = Limits::production();
    let mut damage = DamageLedger::default();
    damage.record(&limits, Class::P0, 4);
    damage.record(&limits, Class::P0, 4);
    damage.clear(Class::P0, 4);
    assert_eq!(
        damage.record(&limits, Class::P0, 4),
        DamageVerdict::default()
    );
    assert_eq!(
        damage.record(&limits, Class::P0, 4),
        DamageVerdict::default()
    );
}

#[test]
fn damage_is_remembered_for_a_bounded_number_of_frames() {
    let limits = Limits {
        damage_keys: 2,
        ..Limits::production()
    };
    let mut damage = DamageLedger::default();
    damage.record(&limits, Class::P0, 1);
    damage.record(&limits, Class::P0, 1);
    damage.record(&limits, Class::P0, 2);
    damage.record(&limits, Class::P0, 3);
    // Sequence 1 was forgotten when 3 arrived, so this is its first arrival again.
    assert_eq!(
        damage.record(&limits, Class::P0, 1),
        DamageVerdict::default()
    );
}

#[test]
fn more_fresh_epochs_than_the_limit_within_the_window_is_a_fight() {
    let limits = Limits {
        epoch_fights: Some(2),
        epoch_window_ms: 100,
        ..Limits::production()
    };
    let mut epochs = EpochLedger::default();
    assert!(!epochs.issue(&limits, 0));
    assert!(!epochs.issue(&limits, 10));
    assert!(epochs.issue(&limits, 20));

    let mut epochs = EpochLedger::default();
    assert!(!epochs.issue(&limits, 0));
    assert!(!epochs.issue(&limits, 200));
    assert!(
        !epochs.issue(&limits, 210),
        "the one at 0 has left the window"
    );

    // An issue exactly at the window's edge still counts.
    let mut epochs = EpochLedger::from_issued(vec![100, 0]);
    assert!(epochs.issue(&limits, 100));
}
