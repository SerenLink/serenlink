use std::borrow::Cow;

use prost::Message;
use sl_hunt::device::HOSTNAME;
use sl_hunt::differential::{
    Comparison, compare_snapshots, compare_transcripts, differential, differential_against,
};
use sl_hunt::driver::{Driver, GRANT, Sent};
use sl_hunt::op::{GenOptions, Op, Profile, generate};
use sl_hunt::oracle::Snapshot;
use sl_proto::artifact::ArtifactKind;
use sl_proto::ids::Class;
use sl_proto::wire::{Ack, Body, Credit, DeviceState, Envelope};
use sl_server_core::store::{ArtifactReport, FrameRow, Registration};
use sl_server_core::types::Deferred;
use sl_sim::gateway::SimGateway;
use sl_sim::refserver::{Alert, DeviceKey, Reply, SessionId, StoredBlock};
use sl_sim::server::{Fault, NewServer, ProtocolServer};

#[test]
fn the_two_servers_agree_on_a_few_seeds_of_every_shared_profile() {
    let opts = GenOptions {
        steps: Some(150),
        ..GenOptions::default()
    };
    for profile in Profile::ALL.into_iter().filter(|p| !p.has_gateway_ops()) {
        for seed in 0..5 {
            let s = generate(profile, seed, &opts);
            assert_eq!(
                differential(&s),
                Comparison::Agree,
                "{profile:?} seed {seed}"
            );
        }
    }
}

#[test]
fn a_scenario_with_the_gateways_own_ops_is_not_compared() {
    let mut s = generate(Profile::Baseline, 0, &GenOptions::default());
    s.ops.push(Op::GatewayCrash { keep: true });
    assert_eq!(differential(&s), Comparison::Skipped);
}

#[test]
fn snapshots_differ_on_marks_blocks_and_shared_alerts_only() {
    let id = [1u8; 16];
    let base = Snapshot::default();
    assert_eq!(compare_snapshots(0, "Pump", &base, &base), None);

    let mut marks = Snapshot::default();
    marks.committed.insert(id, [1, 0, 0]);
    assert!(
        compare_snapshots(3, "Pump", &base, &marks)
            .is_some_and(|d| d.op_index == 3 && d.op_kind == "Pump")
    );

    let mut blocks = Snapshot::default();
    blocks
        .stored
        .insert(id, [vec![(0, [7; 32])], Vec::new(), Vec::new()]);
    assert!(compare_snapshots(0, "Pump", &base, &blocks).is_some());

    let own = Snapshot {
        alert_log: vec![
            Alert::RepeatedDamage(id, sl_proto::ids::Class::P0, 0),
            Alert::EpochFight(id),
        ],
        ..Snapshot::default()
    };
    assert_eq!(
        compare_snapshots(0, "Pump", &base, &own),
        None,
        "the gateway's own alerts"
    );

    let shared = Snapshot {
        alert_log: vec![Alert::StaleEpoch(id)],
        ..Snapshot::default()
    };
    assert!(compare_snapshots(0, "Pump", &base, &shared).is_some());
}

#[test]
fn snapshots_differ_on_epochs() {
    let id = [1u8; 16];
    let a = Snapshot {
        epochs: [(id, Some([2; 16]))].into(),
        ..Snapshot::default()
    };
    let b = Snapshot {
        epochs: [(id, None)].into(),
        ..Snapshot::default()
    };
    assert_eq!(compare_snapshots(0, "Connect", &a, &a), None);
    let d = compare_snapshots(4, "Connect", &a, &b).expect("an epoch differs");
    assert!(d.detail.starts_with("epoch of device"), "{d}");
}

#[test]
fn transcripts_differ_on_any_message_or_close() {
    let ack = |committed_next| {
        Sent::Msg(
            Envelope {
                body: Some(Body::Ack(Ack {
                    class: 0,
                    committed_next,
                    backed_up_next: 0,
                    ..Ack::default()
                })),
            }
            .encode_to_vec(),
        )
    };
    let base = vec![vec![ack(1)], vec![ack(1), ack(2)]];
    assert_eq!(compare_transcripts(0, "Pump", &base, &base), None);

    let mut other = base.clone();
    other[1][1] = ack(3);
    let d = compare_transcripts(5, "Pump", &base, &other).expect("a message differs");
    assert_eq!((d.op_index, d.op_kind), (5, "Pump"));
    assert!(d.detail.contains("device 1, server message 1"), "{d}");
    assert!(
        d.detail.contains("committed 2") && d.detail.contains("committed 3"),
        "{d}"
    );

    let mut extra = base.clone();
    extra[0].push(Sent::Close);
    let d = compare_transcripts(0, "Pump", &base, &extra).expect("a close differs");
    assert!(
        d.detail
            .contains("reference sent nothing, gateway sent Close"),
        "{d}"
    );

    let mut more_devices = base.clone();
    more_devices.push(vec![ack(0)]);
    assert!(compare_transcripts(0, "CloneDevice", &base, &more_devices).is_some());
}

/// How a mutant gateway departs from the real one, once.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mutation {
    /// Every reply that holds an Ack carries a second copy of it.
    ExtraAck,
    /// The first Credit grants one byte more.
    CreditPlusOne,
}

/// The gateway with one deliberate fault in what it sends. It lives only in this test, so it
/// can never ship: what it proves is that the differential sees what a server sends.
struct Mutant {
    inner: SimGateway,
    mutation: Mutation,
    fired: bool,
}

impl ProtocolServer for Mutant {
    fn register(&mut self, device: DeviceKey, reg: Registration) {
        ProtocolServer::register(&mut self.inner, device, reg)
    }
    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) {
        ProtocolServer::set_state(&mut self.inner, device, state)
    }
    fn set_clock(&mut self, now_ms: u64) {
        ProtocolServer::set_clock(&mut self.inner, now_ms)
    }
    fn connect(&mut self, binding: [u8; 32]) -> SessionId {
        ProtocolServer::connect(&mut self.inner, binding)
    }
    fn disconnect(&mut self, sid: SessionId) {
        ProtocolServer::disconnect(&mut self.inner, sid)
    }
    fn on_message(&mut self, sid: SessionId, msg: Envelope) -> Reply {
        let mut reply = ProtocolServer::on_message(&mut self.inner, sid, msg);
        if !self.fired {
            match self.mutation {
                Mutation::ExtraAck => {
                    if let Some(ack) = reply
                        .out
                        .iter()
                        .find(|m| matches!(m.body, Some(Body::Ack(_))))
                        .cloned()
                    {
                        reply.out.push(ack);
                        self.fired = true;
                    }
                }
                Mutation::CreditPlusOne => {
                    for m in &mut reply.out {
                        if let Some(Body::Credit(Credit { bytes, .. })) = &mut m.body {
                            *bytes += 1;
                            self.fired = true;
                            break;
                        }
                    }
                }
            }
        }
        reply
    }
    fn advance_backup(&mut self) -> Vec<(SessionId, Envelope)> {
        ProtocolServer::advance_backup(&mut self.inner)
    }
    fn restore_from_backup(&mut self) {
        ProtocolServer::restore_from_backup(&mut self.inner)
    }
    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]> {
        ProtocolServer::stored(&self.inner, device, class)
    }
    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        ProtocolServer::quarantined(&self.inner, device, class)
    }
    fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow> {
        ProtocolServer::frames(&self.inner, device, class)
    }
    fn release_quarantined(
        &mut self,
        device: &DeviceKey,
        class: Class,
    ) -> Vec<(SessionId, Envelope)> {
        ProtocolServer::release_quarantined(&mut self.inner, device, class)
    }
    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        ProtocolServer::committed_next(&self.inner, device, class)
    }
    fn epoch(&self, device: &DeviceKey) -> Option<[u8; 16]> {
        ProtocolServer::epoch(&self.inner, device)
    }
    fn alerts(&self) -> &[Alert] {
        ProtocolServer::alerts(&self.inner)
    }
    fn skipped(&self) -> u64 {
        ProtocolServer::skipped(&self.inner)
    }
    fn arrivals(&self) -> &[(DeviceKey, Class)] {
        ProtocolServer::arrivals(&self.inner)
    }
    fn inject(&mut self, fault: Fault) -> bool {
        ProtocolServer::inject(&mut self.inner, fault)
    }
    fn tick(&mut self) {
        ProtocolServer::tick(&mut self.inner)
    }
    fn quiesce(&mut self) {
        ProtocolServer::quiesce(&mut self.inner)
    }
    fn take_deferred(&mut self) -> Vec<Deferred> {
        ProtocolServer::take_deferred(&mut self.inner)
    }
    fn publish(&mut self, signed: &[u8], body: &[u8]) {
        ProtocolServer::publish(&mut self.inner, signed, body)
    }
    fn set_fleet(&mut self, kind: ArtifactKind, hardware_id: &str, version: Option<u32>) {
        ProtocolServer::set_fleet(&mut self.inner, kind, hardware_id, version)
    }
    fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) {
        ProtocolServer::set_device_artifact(&mut self.inner, device, kind, version)
    }
    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
        ProtocolServer::reports(&self.inner, device)
    }
}

fn mutant_comparison(mutation: Mutation) -> Comparison {
    let s = generate(Profile::Baseline, 0, &GenOptions::default());
    let server = Mutant {
        inner: SimGateway::with_grant(HOSTNAME, GRANT),
        mutation,
        fired: false,
    };
    differential_against(
        &s,
        Driver::with_server(server, s.devices, s.capacity, s.zstd),
    )
}

#[test]
fn the_differential_sees_one_extra_ack() {
    let Comparison::Diverged(d) = mutant_comparison(Mutation::ExtraAck) else {
        panic!("an extra Ack went unnoticed");
    };
    // The copy goes out where the reference sends its next message, or nothing.
    assert!(d.detail.contains("gateway sent Ack"), "{d}");
}

#[test]
fn the_differential_sees_a_different_credit() {
    let Comparison::Diverged(d) = mutant_comparison(Mutation::CreditPlusOne) else {
        panic!("a different Credit went unnoticed");
    };
    assert!(
        d.detail.contains("reference sent Credit") && d.detail.contains("gateway sent Credit"),
        "{d}"
    );
}

#[test]
fn the_unmutated_wrapper_agrees() {
    // The wrapper itself changes nothing until its mutation fires.
    let s = generate(Profile::Baseline, 0, &GenOptions::default());
    let server = Mutant {
        inner: SimGateway::with_grant(HOSTNAME, GRANT),
        mutation: Mutation::ExtraAck,
        fired: true,
    };
    let d = Driver::with_server(server, s.devices, s.capacity, s.zstd);
    assert_eq!(differential_against(&s, d), Comparison::Agree);
}
