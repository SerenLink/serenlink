//! One scenario on the reference server and on the gateway, side by side: the first op after
//! which they disagree about what is committed, what is stored, or what was alerted.
//! Differential testing finds drift between the two statements of the protocol without new
//! oracles.
use std::collections::BTreeMap;
use std::fmt;

use sl_sim::gateway::SimGateway;
use sl_sim::refserver::{Alert, RefServer};
use sl_sim::server::{NewServer, ProtocolServer};

use crate::device::HOSTNAME;
use crate::driver::{Driver, Sent, quiet};
use crate::op::{Op, Scenario};
use crate::oracle::{Failure, Snapshot};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Divergence {
    pub op_index: usize,
    pub op_kind: &'static str,
    pub detail: String,
}

impl Divergence {
    /// What `hunt run --skip` matches.
    pub fn signature(&self) -> String {
        format!("Diverged:{}", self.op_kind)
    }
}

impl fmt::Display for Divergence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "after op {} ({}): {}",
            self.op_index, self.op_kind, self.detail
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Comparison {
    Agree,
    /// The scenario holds an op only the gateway has.
    Skipped,
    Diverged(Divergence),
}

pub fn differential(s: &Scenario) -> Comparison {
    let gateway = SimGateway::with_grant(HOSTNAME, s.profile.grant());
    differential_against(
        s,
        Driver::with_server(gateway, s.devices, s.capacity, s.zstd),
    )
}

/// The differential with the gateway side supplied: what lets a test run it against a
/// deliberately wrong server and see the divergence reported.
pub fn differential_against<S: ProtocolServer>(s: &Scenario, mut gateway: Driver<S>) -> Comparison {
    if s.ops.iter().any(Op::is_gateway_only) {
        return Comparison::Skipped;
    }
    let mut reference = Driver::with_server(
        RefServer::new(HOSTNAME, s.profile.grant()),
        s.devices,
        s.capacity,
        s.zstd,
    );
    reference.expect(s);
    gateway.expect(s);
    for (i, op) in s.ops.iter().enumerate() {
        // A forged Offer or Chunk is the driver's, made from the state of the device it is sent to,
        // not the server's: skipped on both.
        if op.is_forged_control() {
            continue;
        }
        let a = reference.op_step(i, op);
        let b = gateway.op_step(i, op);
        if let Some(d) = compare(i, op.kind(), &reference, &gateway, &a, &b) {
            return Comparison::Diverged(d);
        }
        if a.is_err() {
            return Comparison::Agree;
        }
    }
    let n = s.ops.len();
    let a = reference.heal_step(n);
    let b = gateway.heal_step(n);
    if let Some(d) = compare(n, "Heal", &reference, &gateway, &a, &b) {
        return Comparison::Diverged(d);
    }
    if a.is_err() {
        return Comparison::Agree;
    }
    let snap_a = reference.snapshot();
    let snap_b = gateway.snapshot();
    if let Some(d) = compare_snapshots(n, "Heal", &snap_a, &snap_b) {
        return Comparison::Diverged(d);
    }
    let quiet = quiet(s);
    let fa = reference.finish(n, &snap_a, quiet);
    let fb = gateway.finish(n, &snap_b, quiet);
    match compare_failures(n, "Heal", fa.err().as_ref(), fb.err().as_ref()) {
        Some(d) => Comparison::Diverged(d),
        None => Comparison::Agree,
    }
}

/// Both servers after one op: first what they sent, then what the oracle made of them, then
/// what they hold.
fn compare<S: ProtocolServer>(
    op_index: usize,
    op_kind: &'static str,
    reference_driver: &Driver<RefServer>,
    gateway_driver: &Driver<S>,
    reference: &Result<Snapshot, Failure>,
    gateway: &Result<Snapshot, Failure>,
) -> Option<Divergence> {
    if let Some(d) = compare_transcripts(
        op_index,
        op_kind,
        reference_driver.transcripts(),
        gateway_driver.transcripts(),
    ) {
        return Some(d);
    }
    match (reference, gateway) {
        (Ok(a), Ok(b)) => compare_snapshots(op_index, op_kind, a, b),
        (a, b) => compare_failures(op_index, op_kind, a.as_ref().err(), b.as_ref().err()),
    }
}

/// The first message or close one server sent a device that the other did not send at the
/// same place in that device's traffic.
pub fn compare_transcripts(
    op_index: usize,
    op_kind: &'static str,
    reference: &[Vec<Sent>],
    gateway: &[Vec<Sent>],
) -> Option<Divergence> {
    let devices = reference.len().max(gateway.len());
    for dev in 0..devices {
        let empty = Vec::new();
        let a = reference.get(dev).unwrap_or(&empty);
        let b = gateway.get(dev).unwrap_or(&empty);
        let len = a.len().max(b.len());
        if let Some(k) = (0..len).find(|&k| a.get(k) != b.get(k)) {
            let show = |x: Option<&Sent>| x.map_or_else(|| "nothing".to_string(), Sent::describe);
            return Some(Divergence {
                op_index,
                op_kind,
                detail: format!(
                    "device {dev}, server message {k}: reference sent {}, gateway sent {}",
                    show(a.get(k)),
                    show(b.get(k))
                ),
            });
        }
    }
    None
}

fn compare_failures(
    op_index: usize,
    op_kind: &'static str,
    reference: Option<&Failure>,
    gateway: Option<&Failure>,
) -> Option<Divergence> {
    // The whole failure: the same invariant after the same op for the same block.
    if reference == gateway {
        return None;
    }
    let show = |f: Option<&Failure>| f.map_or_else(|| "pass".to_string(), |f| f.to_string());
    Some(Divergence {
        op_index,
        op_kind,
        detail: format!("reference: {}; gateway: {}", show(reference), show(gateway)),
    })
}

/// Where two snapshots of the same moment disagree: marks, the epoch each device's marks
/// belong to, stored blocks, or the alerts both servers raise.
pub fn compare_snapshots(
    op_index: usize,
    op_kind: &'static str,
    reference: &Snapshot,
    gateway: &Snapshot,
) -> Option<Divergence> {
    let diverged = |detail: String| {
        Some(Divergence {
            op_index,
            op_kind,
            detail,
        })
    };
    if let Some(detail) =
        first_difference("committed_next", &reference.committed, &gateway.committed)
    {
        return diverged(detail);
    }
    if let Some(detail) = first_difference("epoch", &reference.epochs, &gateway.epochs) {
        return diverged(detail);
    }
    if let Some(detail) = first_difference("stored blocks", &reference.stored, &gateway.stored) {
        return diverged(detail);
    }
    let shared = |s: &Snapshot| -> Vec<Alert> {
        s.alert_log
            .iter()
            .filter(|a| !a.gateway_only())
            .cloned()
            .collect()
    };
    let (a, b) = (shared(reference), shared(gateway));
    if a != b {
        return diverged(format!("alerts: reference {a:?}, gateway {b:?}"));
    }
    None
}

/// The first device on which two maps differ, described.
fn first_difference<V: PartialEq + fmt::Debug>(
    what: &str,
    a: &BTreeMap<[u8; 16], V>,
    b: &BTreeMap<[u8; 16], V>,
) -> Option<String> {
    let keys: Vec<&[u8; 16]> = a.keys().chain(b.keys()).collect();
    keys.into_iter().find_map(|k| {
        let (x, y) = (a.get(k), b.get(k));
        (x != y).then(|| {
            format!(
                "{what} of device {:02x?}: reference {x:?}, gateway {y:?}",
                &k[..4]
            )
        })
    })
}
