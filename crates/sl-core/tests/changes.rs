//! Record on change (spec 4.2): what is recorded is enough to rebuild every sample.
use proptest::prelude::*;
use sl_core::changes::{Changes, UNSEALED};
use sl_proto::value::Value;

#[test]
fn values_compare_bit_for_bit() {
    let mut c = Changes::default();
    assert!(
        c.wants(1, &Value::F64(0.0), 0, 60_000),
        "the first since boot"
    );
    c.recorded(1, Value::F64(0.0), 0, 10);
    assert!(!c.wants(1, &Value::F64(0.0), 5, 60_000));
    assert!(c.wants(1, &Value::F64(-0.0), 5, 60_000));
    assert!(c.wants(1, &Value::F32(0.0), 5, 60_000), "another type");
    c.recorded(1, Value::F64(f64::NAN), 6, 10);
    assert!(!c.wants(1, &Value::F64(f64::NAN), 7, 60_000));
    assert!(
        c.wants(1, &Value::F64(f64::NAN), 60_006, 60_000),
        "the heartbeat"
    );
}

#[test]
fn a_lost_block_forgets_what_it_held_and_nothing_else() {
    let mut c = Changes::default();
    c.recorded(1, Value::I64(5), 0, 10);
    c.recorded(2, Value::I64(6), 0, 20);
    c.forget(10..15);
    assert!(c.wants(1, &Value::I64(5), 1, 60_000));
    assert!(!c.wants(2, &Value::I64(6), 1, 60_000));
}

#[test]
fn a_late_sample_does_not_stand_in_for_the_newest() {
    let mut c = Changes::default();
    c.recorded(1, Value::I64(1), 10, 0);
    assert!(c.wants(1, &Value::I64(1), 5, 60_000), "before the last");
    c.recorded(1, Value::I64(2), 5, 0);
    // In time order the signal reads 2, then 1. Whatever comes next has to say so itself.
    assert!(c.wants(1, &Value::I64(2), 11, 60_000));
    c.recorded(1, Value::I64(2), 11, 0);
    assert!(!c.wants(1, &Value::I64(2), 12, 60_000));
}

#[test]
fn a_value_belongs_to_the_newest_block_that_records_its_signal() {
    let mut c = Changes::default();
    c.recorded(1, Value::I64(1), 0, UNSEALED);
    c.recorded(1, Value::I64(2), 1, UNSEALED);
    // Two blocks wait to be sealed: the older holds 1, the newer 2.
    c.sealed([1], 10);
    c.sealed([1], 20);
    c.forget(10..11);
    assert!(!c.wants(1, &Value::I64(2), 2, 60_000));
    c.forget(20..21);
    assert!(c.wants(1, &Value::I64(2), 2, 60_000));

    c.recorded(1, Value::I64(3), 3, UNSEALED);
    c.dropped([(1, 2)]);
    let again = c.wants(1, &Value::I64(3), 4, 60_000);
    assert!(!again, "the block lost was an older one");
    c.dropped([(1, 3)]);
    assert!(c.wants(1, &Value::I64(3), 4, 60_000));
}

proptest! {
    #[test]
    fn what_is_recorded_rebuilds_every_sample(values in proptest::collection::vec((0i64..3, 1u64..40_000), 1..200)) {
        let (mut c, mut now, mut last) = (Changes::default(), 0, None);
        for (v, dt) in values {
            now += dt;
            if c.wants(1, &Value::I64(v), now, 60_000) {
                c.recorded(1, Value::I64(v), now, 0);
                last = Some((v, now));
            }
            let (held, at) = last.unwrap();
            prop_assert_eq!(held, v, "the last recorded value is the current one");
            prop_assert!(now - at < 60_000);
        }
    }
}
