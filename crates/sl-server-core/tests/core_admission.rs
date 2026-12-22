//! Admission runs after the Auth verifies: a refused device has
//! nothing committed, and a bad signature never reaches it.
mod common;

use std::sync::{Arc, Mutex};

use common::*;
use sl_proto::wire::{Auth, Body, DeviceState, Envelope};
use sl_server_core::admission::Admission;
use sl_server_core::machine::Output;
use sl_server_core::types::DeviceKey;

/// Admits nothing and remembers whom it was asked about.
struct Shut(Arc<Mutex<Vec<DeviceKey>>>);

impl Admission for Shut {
    fn admit(&mut self, device: &DeviceKey, _now_ms: u64) -> bool {
        self.0.lock().unwrap().push(*device);
        false
    }
}

#[test]
fn a_refused_device_is_refused_after_its_auth_with_nothing_committed() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let mut core = reference().with_admission(Box::new(Shut(asked.clone())));
    let out = handshake(&mut core, 1, &record(DeviceState::Active), &[], [0; 3]);
    assert!(out.contains(&Output::Refuse(1)), "{out:?}");
    assert!(
        commits(&out).is_empty(),
        "no epoch is issued for a refused device"
    );
    assert!(welcome_in(&out, 1).is_none());
    assert_eq!(*asked.lock().unwrap(), vec![DEVICE]);
}

#[test]
fn a_bad_signature_is_never_put_to_admission() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let mut core = reference().with_admission(Box::new(Shut(asked.clone())));
    core.on_connect(1, [0xB1; 32]);
    core.on_message(1, hello(&[], [0; 3]));
    let _ = core.take_outputs();
    core.on_loaded(DEVICE, Ok(Some(record(DeviceState::Active))));
    let _ = core.take_outputs();
    core.on_message(
        1,
        Envelope::of(Body::Auth(Auth {
            signature: vec![0; 64],
        })),
    );
    let out = core.take_outputs();
    assert!(closed(&out, 1));
    assert!(!out.contains(&Output::Refuse(1)), "{out:?}");
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn by_default_every_proved_device_is_admitted() {
    let mut core = reference();
    let w = connect(&mut core, 1, &record(DeviceState::Active), &[], [0; 3], 10);
    assert!(!w.epoch.is_empty());
}

/// Admits the first device it is asked about and refuses every later one.
struct OnlyFirst(bool);

impl Admission for OnlyFirst {
    fn admit(&mut self, _device: &DeviceKey, _now_ms: u64) -> bool {
        std::mem::replace(&mut self.0, false)
    }
}

#[test]
fn a_refused_second_attempt_leaves_the_live_session_alone() {
    let mut core = reference().with_admission(Box::new(OnlyFirst(true)));
    let rec = record(DeviceState::Active);
    let w = connect(&mut core, 1, &rec, &[], [0; 3], 10);
    assert!(!w.epoch.is_empty());
    let out = handshake(&mut core, 2, &rec, &[], [0; 3]);
    assert!(out.contains(&Output::Refuse(2)), "{out:?}");
    assert!(
        !evicted(&out, 1),
        "the welcomed session must survive: {out:?}"
    );
    assert!(!closed(&out, 1));
}
