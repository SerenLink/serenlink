//! Findings of the identity hunter. ID-001 is fixed by declare-before-destroy, and its tests
//! now guard against it coming back; see `findings/ID-001-*.md`.
use sl_core::storage::Storage;
use sl_hunt::driver::Driver;
use sl_hunt::op::{Op, Op::*, Profile, Scenario};
use sl_proto::ids::Class;

fn scenario(ops: Vec<Op>) -> Scenario {
    Scenario {
        profile: Profile::Identity,
        devices: 1,
        capacity: 64 << 20,
        zstd: true,
        ops,
    }
}

/// Offset, from the start of the class, of the last byte device 0 holds in `class` after
/// `prefix`: the last trailer byte of its newest record.
fn newest_record_last_byte(prefix: &[Op], class: Class) -> u64 {
    let mut d = Driver::new(1, 64 << 20, true);
    for op in prefix {
        d.apply(op);
    }
    let storage = d.devices[0].log().storage();
    storage.end(class) - storage.start(class) - 1
}

/// The newest P1 record rots before upload and the device reboots. `DurableLog::open` once took
/// the rotted record as a torn write and truncated it, so no `Gap` ever declared its samples.
#[test]
fn id_001_rotted_newest_record_is_truncated_without_a_gap() {
    let mut ops = vec![
        Record {
            dev: 0,
            seconds: 20,
        },
        Flush { dev: 0 },
    ];
    let at = newest_record_last_byte(&ops, Class::P1);
    ops.push(Corrupt {
        dev: 0,
        class: 1,
        at,
    });
    ops.push(Reboot { dev: 0 });
    sl_hunt::check(&scenario(ops));
}

/// A newest record that rots after upload costs one alert and nothing else, since the server holds
/// it. Here that is followed by a restore from a backup taken before the upload. The server loses
/// its copy, the device's copy rotted, and nothing declares the records.
#[test]
fn id_001_rotted_newest_record_after_upload_then_restore() {
    let mut ops = vec![
        Record {
            dev: 0,
            seconds: 10,
        },
        Flush { dev: 0 },
        Connect { dev: 0 },
        Pump { dev: 0 },
        Backup,
        Pump { dev: 0 },
        Record {
            dev: 0,
            seconds: 70,
        },
        Flush { dev: 0 },
        Pump { dev: 0 },
        Cut { dev: 0 },
    ];
    let at = newest_record_last_byte(&ops, Class::P1);
    ops.push(Corrupt {
        dev: 0,
        class: 1,
        at,
    });
    ops.push(Reboot { dev: 0 });
    ops.push(Connect { dev: 0 });
    ops.push(Pump { dev: 0 });
    ops.push(Restore);
    sl_hunt::check(&scenario(ops));
}
