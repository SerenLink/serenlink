mod common;

use common::{DEVICE, GRANT, HOST, START, chain_of, frame, frame_of_device, junk, signer};
use sl_server_core::entropy::CounterEntropy;
use sl_server_core::machine::Config;
use sl_server_core::mem_store::MemStore;
use sl_server_core::test_identity;
use std::borrow::Cow;

use sl_proto::artifact::ArtifactKind;
use sl_proto::auth::{Signer, auth_message};
use sl_proto::frame::MAX_FRAME_BYTES;
use sl_proto::ids::Class;
use sl_proto::wire::{
    Auth, Body, Cursor, DeviceState, Envelope, Frame, Hello, PROTOCOL_VERSION, Welcome,
};
use sl_server_core::store::{
    Archived, ArtifactReport, CommitRequest, CommitResult, DeviceRecord, Fleet, FrameRow,
    Registration, Store, StoreError, TestStore,
};
use sl_server_core::sync_gateway::{CommitFault, SyncGateway, Witness};
use sl_server_core::types::{Alert, DeviceKey, Epoch, Lsn, Reply, SessionId, StoredBlock};

const OTHER: [u8; 16] = [0xd2; 16];

type Gateway = SyncGateway<Probe>;

/// `MemStore`, counting loads, with a switch that makes `record_backup` fail.
#[derive(Default)]
struct Probe {
    inner: MemStore,
    fail_backup: bool,
    loads: usize,
}

impl Store for Probe {
    fn register(&mut self, device: DeviceKey, reg: Registration) -> Result<(), StoreError> {
        self.inner.register(device, reg)
    }
    fn set_state(&mut self, device: &DeviceKey, state: DeviceState) -> Result<(), StoreError> {
        self.inner.set_state(device, state)
    }
    fn load_device(
        &mut self,
        device: &DeviceKey,
        epochs_since_ms: u64,
    ) -> Result<Option<DeviceRecord>, StoreError> {
        self.loads += 1;
        self.inner.load_device(device, epochs_since_ms)
    }
    fn commit(&mut self, group: &[CommitRequest]) -> Result<Vec<CommitResult>, StoreError> {
        self.inner.commit(group)
    }
    fn record_backup(
        &mut self,
        device: &DeviceKey,
        epoch: &Epoch,
        backed_up_next: [u64; 3],
    ) -> Result<(), StoreError> {
        if self.fail_backup {
            return Err(StoreError("backup marks not written".into()));
        }
        self.inner.record_backup(device, epoch, backed_up_next)
    }

    fn read_chunk(
        &mut self,
        sha256: &[u8; 32],
        offset: u64,
        len: u32,
    ) -> Result<Vec<u8>, StoreError> {
        self.inner.read_chunk(sha256, offset, len)
    }
    fn record_report(&mut self, report: &ArtifactReport) -> Result<(), StoreError> {
        self.inner.record_report(report)
    }
    fn fleet(&mut self) -> Result<Fleet, StoreError> {
        self.inner.fleet()
    }
}

impl TestStore for Probe {
    fn snapshot(&mut self) {
        self.inner.snapshot()
    }
    fn restore(&mut self) {
        self.inner.restore()
    }
    fn current_lsn(&self) -> Lsn {
        self.inner.current_lsn()
    }
    fn stored(&self, device: &DeviceKey, class: Class) -> Cow<'_, [StoredBlock]> {
        self.inner.stored(device, class)
    }
    fn quarantined(&self, device: &DeviceKey, class: Class) -> usize {
        self.inner.quarantined(device, class)
    }
    fn committed_next(&self, device: &DeviceKey, class: Class) -> u64 {
        self.inner.committed_next(device, class)
    }
    fn epoch(&self, device: &DeviceKey) -> Option<Epoch> {
        self.inner.epoch(device)
    }
    fn frames(&self, device: &DeviceKey, class: Class) -> Vec<FrameRow> {
        self.inner.frames(device, class)
    }

    fn release_quarantined(&mut self, device: &DeviceKey, class: Class) {
        self.inner.release_quarantined(device, class)
    }

    fn archive_since(&self, after: u64) -> Vec<Archived> {
        self.inner.archive_since(after)
    }

    fn publish(&mut self, signed: &[u8], body: &[u8]) -> Result<(), StoreError> {
        self.inner.publish(signed, body)
    }
    fn set_fleet(
        &mut self,
        kind: ArtifactKind,
        hardware_id: &str,
        version: Option<u32>,
    ) -> Result<(), StoreError> {
        self.inner.set_fleet(kind, hardware_id, version)
    }
    fn set_device_artifact(
        &mut self,
        device: &DeviceKey,
        kind: ArtifactKind,
        version: Option<u32>,
    ) -> Result<(), StoreError> {
        self.inner.set_device_artifact(device, kind, version)
    }
    fn reports(&self, device: &DeviceKey) -> Vec<ArtifactReport> {
        self.inner.reports(device)
    }
}

fn gateway_with(config: Config, witness: Witness) -> Gateway {
    let mut g = SyncGateway::new(
        Probe::default(),
        config,
        Box::new(CounterEntropy::default()),
        witness,
    );
    g.register(
        DEVICE,
        test_identity::registration(&DEVICE, signer().public_key(), DeviceState::Active),
    )
    .unwrap();
    g
}

fn gateway(witness: Witness) -> Gateway {
    gateway_with(Config::reference(HOST, GRANT), witness)
}

fn hello_as(device: DeviceKey, epoch: &[u8], next_seq: [u64; 3]) -> Envelope {
    let cursors = Class::ALL
        .map(|c| Cursor {
            class: c as u32,
            first_retained_seq: 0,
            next_seq: next_seq[c.index()],
        })
        .to_vec();
    Envelope::of(Body::Hello(Hello {
        protocol_versions: vec![PROTOCOL_VERSION],
        hardware_id: test_identity::HARDWARE_ID.into(),
        device_id: device.to_vec(),
        epoch: epoch.to_vec(),
        cursors,
        ..Hello::default()
    }))
}

/// Hello and Auth on `sid`; returns the reply to the Auth.
fn handshake_on(g: &mut Gateway, sid: SessionId, epoch: &[u8], next_seq: [u64; 3]) -> Reply {
    handshake_as_on(g, DEVICE, sid, epoch, next_seq)
}

fn handshake_as_on(
    g: &mut Gateway,
    device: DeviceKey,
    sid: SessionId,
    epoch: &[u8],
    next_seq: [u64; 3],
) -> Reply {
    let reply = g.on_message(sid, hello_as(device, epoch, next_seq));
    let Some(Body::Challenge(challenge)) = reply.out[0].body.clone() else {
        panic!("expected Challenge, got {:?}", reply.out)
    };
    let signature = signer()
        .sign(&auth_message(&challenge.nonce, &device, HOST, &[0xB1; 32]))
        .to_vec();
    g.on_message(sid, Envelope::of(Body::Auth(Auth { signature })))
}

fn handshake(g: &mut Gateway, epoch: &[u8], next_seq: [u64; 3]) -> (SessionId, Vec<Envelope>) {
    handshake_as(g, DEVICE, epoch, next_seq)
}

fn handshake_as(
    g: &mut Gateway,
    device: DeviceKey,
    epoch: &[u8],
    next_seq: [u64; 3],
) -> (SessionId, Vec<Envelope>) {
    let sid = g.connect([0xB1; 32]);
    let reply = handshake_as_on(g, device, sid, epoch, next_seq);
    assert!(!reply.close);
    (sid, reply.out)
}

fn welcome_of(out: &[Envelope]) -> Welcome {
    match out[0].body.clone() {
        Some(Body::Welcome(w)) => w,
        other => panic!("expected Welcome, got {other:?}"),
    }
}

fn send(g: &mut Gateway, sid: SessionId, f: Frame) -> Reply {
    g.on_message(sid, Envelope::of(Body::Frame(f)))
}

fn acks(out: &[Envelope]) -> Vec<(u32, u64, u64)> {
    out.iter()
        .filter_map(|e| match &e.body {
            Some(Body::Ack(a)) => Some((a.class, a.committed_next, a.backed_up_next)),
            _ => None,
        })
        .collect()
}

fn credit_of(out: &[Envelope]) -> Vec<(u32, u64)> {
    out.iter()
        .filter_map(|e| match &e.body {
            Some(Body::Credit(c)) => Some((c.class, c.bytes)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_frame_is_stored_committed_and_acknowledged_at_once() {
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    assert_eq!(welcome_of(&out).epoch.len(), 16);
    let reply = send(&mut g, sid, frame(START, Class::P0, 0, 1));
    assert_eq!(acks(&reply.out), [(0, 1, 0)]);
    assert_eq!(g.store().committed_next(&DEVICE, Class::P0), 1);
    assert_eq!(g.store().frames(&DEVICE, Class::P0).len(), 1);
    assert_eq!(g.arrivals(), [(DEVICE, Class::P0)]);
}

#[test]
fn the_never_witness_backs_nothing_up() {
    let mut g = gateway(Witness::Never);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    send(&mut g, sid, frame(START, Class::P0, 0, 1));
    assert!(g.advance_backup().is_empty());
    let (_, out) = handshake(&mut g, &epoch, [1, 0, 0]);
    assert_eq!(welcome_of(&out).marks[0].backed_up_next, 0);
}

#[test]
fn the_at_commit_witness_backs_up_what_commits() {
    let mut g = gateway(Witness::AtCommit);
    let (sid, _) = handshake(&mut g, &[], [0; 3]);
    let reply = send(&mut g, sid, frame(START, Class::P0, 0, 1));
    assert!(
        acks(&reply.out).contains(&(0, 1, 1)),
        "{:?}",
        acks(&reply.out)
    );
}

#[test]
fn the_snapshot_witness_is_the_reference_servers_backup() {
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let first = frame(START, Class::P0, 0, 1);
    let second = frame(chain_of(&first), Class::P0, 1, 2);
    send(&mut g, sid, first);
    let backup = g.advance_backup();
    assert_eq!(backup.len(), 3);
    assert!(backup.iter().all(|(s, _)| *s == sid));
    send(&mut g, sid, second.clone());
    g.restore_from_backup();
    assert_eq!(g.store().committed_next(&DEVICE, Class::P0), 1);
    assert!(send(&mut g, sid, frame(chain_of(&second), Class::P0, 2, 3)).close);
    let (sid, out) = handshake(&mut g, &epoch, [2, 0, 0]);
    let w = welcome_of(&out);
    assert_eq!(
        (
            w.epoch.clone(),
            w.marks[0].committed_next,
            w.marks[0].backed_up_next
        ),
        (epoch, 1, 1)
    );
    assert_eq!(acks(&send(&mut g, sid, second).out), [(0, 2, 1)]);
}

#[test]
fn held_commits_answer_only_when_released() {
    let mut g = gateway(Witness::Snapshot);
    let (sid, _) = handshake(&mut g, &[], [0; 3]);
    g.delay_commits(2);
    let reply = send(&mut g, sid, frame(START, Class::P0, 0, 1));
    assert!(reply.out.is_empty() && !reply.close);
    assert_eq!(g.store().committed_next(&DEVICE, Class::P0), 0);
    g.tick();
    assert!(g.take_deferred().is_empty());
    g.tick();
    let deferred = g.take_deferred();
    assert_eq!(deferred.len(), 1);
    assert_eq!((deferred[0].sid, deferred[0].close), (sid, false));
    assert_eq!(acks(&deferred[0].out), [(0, 1, 0)]);
    assert_eq!(g.store().committed_next(&DEVICE, Class::P0), 1);
}

#[test]
fn a_reconnect_waits_for_held_commits_before_its_welcome() {
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    g.delay_commits(1);
    send(&mut g, sid, frame(START, Class::P0, 0, 1));
    let again = g.connect([0xB1; 32]);
    let reply = handshake_on(&mut g, again, &epoch, [1, 0, 0]);
    assert!(
        reply.out.is_empty() && !reply.close,
        "no Welcome while a commit is held"
    );
    g.tick();
    let deferred = g.take_deferred();
    assert!(
        deferred.iter().all(|d| d.sid == again),
        "the evicted session hears nothing"
    );
    let welcome = welcome_of(&deferred[0].out);
    assert_eq!((welcome.epoch, welcome.marks[0].committed_next), (epoch, 1));
}

#[test]
fn a_failed_commit_closes_the_session_and_nothing_moves() {
    for fault in [CommitFault::Device(DEVICE), CommitFault::Group] {
        let mut g = gateway(Witness::Snapshot);
        let (sid, out) = handshake(&mut g, &[], [0; 3]);
        let epoch = welcome_of(&out).epoch;
        let first = frame(START, Class::P0, 0, 1);
        g.fail_next_commit(fault);
        let reply = send(&mut g, sid, first.clone());
        assert!(reply.close && reply.out.is_empty(), "{fault:?}");
        assert_eq!(g.store().committed_next(&DEVICE, Class::P0), 0);
        let (sid, out) = handshake(&mut g, &epoch, [1, 0, 0]);
        assert_eq!(welcome_of(&out).epoch, epoch);
        assert_eq!(
            acks(&send(&mut g, sid, first).out),
            [(0, 1, 0)],
            "the fault was used up"
        );
    }
}

#[test]
fn a_fault_for_another_device_waits_for_a_group_that_holds_it() {
    let mut g = gateway(Witness::Snapshot);
    g.register(
        OTHER,
        test_identity::registration(&OTHER, signer().public_key(), DeviceState::Active),
    )
    .unwrap();
    let (sid, _) = handshake(&mut g, &[], [0; 3]);
    g.fail_next_commit(CommitFault::Device(OTHER));
    assert_eq!(
        acks(&send(&mut g, sid, frame(START, Class::P0, 0, 1)).out),
        [(0, 1, 0)]
    );
    // Still armed: the next group is the other device's first epoch, and it fails.
    let other = g.connect([0xB1; 32]);
    let reply = handshake_as_on(&mut g, OTHER, other, &[], [0; 3]);
    assert!(reply.close && reply.out.is_empty(), "{reply:?}");
    assert_eq!(g.store().epoch(&OTHER), None);
    let (_, out) = handshake_as(&mut g, OTHER, &[], [0; 3]);
    assert_eq!(welcome_of(&out).epoch.len(), 16, "the fault was used up");
}

#[test]
fn a_crash_after_the_commit_and_before_the_ack_is_answered_by_the_resend() {
    // The device sends again, the frame ends at the mark with the hash stored
    // there, and it is acknowledged and not stored again.
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let first = frame(START, Class::P0, 0, 1);
    g.delay_commits(5);
    send(&mut g, sid, first.clone());
    g.crash(true);
    assert_eq!(
        g.store().committed_next(&DEVICE, Class::P0),
        1,
        "the commit was on its way and landed"
    );
    assert!(
        send(&mut g, sid, frame(chain_of(&first), Class::P0, 1, 2)).close,
        "the session died with the process"
    );
    let (sid, out) = handshake(&mut g, &epoch, [1, 0, 0]);
    assert_eq!(welcome_of(&out).marks[0].committed_next, 1);
    assert_eq!(acks(&send(&mut g, sid, first).out), [(0, 1, 0)]);
    assert_eq!(
        g.store().frames(&DEVICE, Class::P0).len(),
        1,
        "and it is not stored again"
    );
}

#[test]
fn a_crash_that_loses_the_commit_takes_the_frame_again() {
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let first = frame(START, Class::P0, 0, 1);
    g.delay_commits(5);
    send(&mut g, sid, first.clone());
    g.crash(false);
    assert_eq!(g.store().committed_next(&DEVICE, Class::P0), 0);
    let (sid, out) = handshake(&mut g, &epoch, [1, 0, 0]);
    assert_eq!(welcome_of(&out).marks[0].committed_next, 0);
    assert_eq!(acks(&send(&mut g, sid, first).out), [(0, 1, 0)]);
    assert_eq!(g.store().frames(&DEVICE, Class::P0).len(), 1);
}

#[test]
fn an_epoch_committed_and_never_announced_is_replaced_at_the_next_hello() {
    // A crash between the commit of an epoch and its Welcome.
    let mut g = gateway(Witness::Snapshot);
    let (_, out) = handshake(&mut g, &[], [0; 3]);
    let first = welcome_of(&out).epoch;
    g.delay_commits(5);
    let sid = g.connect([0xB1; 32]);
    let reply = handshake_on(&mut g, sid, &[9; 16], [0; 3]);
    assert!(reply.out.is_empty(), "the fresh epoch is held");
    g.crash(true);
    let (_, out) = handshake(&mut g, &first, [0; 3]);
    assert_ne!(welcome_of(&out).epoch, first);
    assert_eq!(
        g.alerts(),
        [Alert::StaleEpoch(DEVICE), Alert::StaleEpoch(DEVICE)]
    );
}

#[test]
fn a_state_change_reaches_the_store_and_ends_the_session() {
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    g.set_state(&DEVICE, DeviceState::Hold).unwrap();
    assert!(send(&mut g, sid, frame(START, Class::P1, 0, 1)).close);
    let (_, out) = handshake(&mut g, &epoch, [0; 3]);
    assert_eq!(welcome_of(&out).state(), DeviceState::Hold);
    let credited = out.iter().any(|e| matches!(e.body, Some(Body::Credit(_))));
    assert!(!credited);
}

#[test]
fn the_clock_reaches_the_core() {
    let mut g = gateway_with(
        Config::production(HOST, GRANT, test_identity::identity(HOST)),
        Witness::Snapshot,
    );
    g.set_clock(5_000);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let mut bad = frame(START, Class::P0, 0, 1);
    let last = bad.frame.len() - 1;
    bad.frame[last] ^= 1;
    let mut sid = sid;
    for _ in 0..3 {
        assert!(send(&mut g, sid, bad.clone()).close);
        sid = handshake(&mut g, &epoch, [1, 0, 0]).0;
    }
    assert_eq!(
        g.alerts(),
        [
            Alert::Damaged(DEVICE, Class::P0, 0),
            Alert::Damaged(DEVICE, Class::P0, 0),
            Alert::Damaged(DEVICE, Class::P0, 0),
            Alert::RepeatedDamage(DEVICE, Class::P0, 0),
        ]
    );
    assert_eq!(g.backoffs(), [(DEVICE, 65_000)]);
}

#[test]
fn a_restore_after_a_backup_keeps_the_backup_mark() {
    // The backup marks are written before the snapshot is taken, so the snapshot holds them:
    // restoring to it never lowers a mark a device may already have trimmed to.
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    send(&mut g, sid, frame(START, Class::P0, 0, 1));
    let backup = g.advance_backup();
    assert_eq!(
        acks(&backup.iter().map(|(_, e)| e.clone()).collect::<Vec<_>>())[0],
        (0, 1, 1)
    );
    g.restore_from_backup();
    let (_, out) = handshake(&mut g, &epoch, [1, 0, 0]);
    let w = welcome_of(&out);
    assert_eq!(
        (
            w.epoch,
            w.marks[0].committed_next,
            w.marks[0].backed_up_next
        ),
        (epoch, 1, 1)
    );
}

#[test]
fn epochs_drawn_after_a_restore_or_a_crash_are_new_to_the_device() {
    // The core keeps its entropy across both: an id the device has held would be answered
    // Stale and the device could never be welcomed.
    let mut g = gateway(Witness::Snapshot);
    let (_, out) = handshake(&mut g, &[], [0; 3]);
    let first = welcome_of(&out).epoch;
    g.advance_backup();
    let (_, out) = handshake(&mut g, &[7; 16], [0; 3]);
    let second = welcome_of(&out).epoch;
    assert_ne!(second, first);
    g.restore_from_backup();
    let (_, out) = handshake(&mut g, &second, [0; 3]);
    let third = welcome_of(&out).epoch;
    assert!(third != first && third != second);
    g.crash(false);
    let (_, out) = handshake(&mut g, &[7; 16], [0; 3]);
    let fourth = welcome_of(&out).epoch;
    assert!(![first, second, third].contains(&fourth));
}

#[test]
fn under_the_at_commit_witness_a_restore_loses_nothing_a_device_was_told_is_backed_up() {
    // Everything is backed up as it commits, so the newest backup is everything committed.
    let mut g = gateway(Witness::AtCommit);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    assert!(acks(&send(&mut g, sid, frame(START, Class::P0, 0, 1)).out).contains(&(0, 1, 1)));
    g.restore_from_backup();
    let (_, out) = handshake(&mut g, &epoch, [1, 0, 0]);
    let w = welcome_of(&out);
    assert_eq!(
        (
            w.epoch,
            w.marks[0].committed_next,
            w.marks[0].backed_up_next
        ),
        (epoch, 1, 1)
    );
}

#[test]
fn held_rounds_commit_as_separate_groups_in_order() {
    // Each round the core emits is a transaction of its own, held or not.
    let mut g = gateway(Witness::Snapshot);
    let (sid, _) = handshake(&mut g, &[], [0; 3]);
    let first = frame(START, Class::P0, 0, 1);
    let second = frame(chain_of(&first), Class::P0, 1, 2);
    let before = g.store().current_lsn();
    g.delay_commits(1);
    send(&mut g, sid, first);
    send(&mut g, sid, second);
    g.tick();
    assert_eq!(g.store().current_lsn().0, before.0 + 2);
    let deferred = g.take_deferred();
    assert_eq!(acks(&deferred[0].out), [(0, 1, 0), (0, 2, 0)]);
}

#[test]
fn a_crash_that_keeps_commits_in_flight_counts_their_arrivals() {
    let mut g = gateway(Witness::Snapshot);
    let (sid, _) = handshake(&mut g, &[], [0; 3]);
    g.delay_commits(5);
    send(&mut g, sid, frame(START, Class::P0, 0, 1));
    g.crash(true);
    assert_eq!(g.arrivals(), [(DEVICE, Class::P0)]);
}

#[test]
fn a_backup_whose_marks_cannot_be_recorded_announces_nothing_and_keeps_the_last_restore_point() {
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    let first = frame(START, Class::P0, 0, 1);
    let second = frame(chain_of(&first), Class::P0, 1, 2);
    send(&mut g, sid, first);
    assert_eq!(
        acks(
            &g.advance_backup()
                .into_iter()
                .map(|(_, e)| e)
                .collect::<Vec<_>>()
        )[0],
        (0, 1, 1)
    );
    send(&mut g, sid, second.clone());
    g.store_mut().fail_backup = true;
    assert!(
        g.advance_backup().is_empty(),
        "no Ack announces a mark that was not written"
    );
    assert_eq!(g.backup_errors().len(), 1);
    g.store_mut().fail_backup = false;
    // The core forgot what it believed was archived: a later Ack does not announce it either.
    let (sid, out) = handshake(&mut g, &epoch, [2, 0, 0]);
    let w = welcome_of(&out);
    assert_eq!(
        (w.marks[0].committed_next, w.marks[0].backed_up_next),
        (2, 1)
    );
    assert_eq!(acks(&send(&mut g, sid, second).out), [(0, 2, 1)]);
    // The earlier snapshot is still the restore point, and it holds the earlier mark.
    g.restore_from_backup();
    let (_, out) = handshake(&mut g, &epoch, [2, 0, 0]);
    let w = welcome_of(&out);
    assert_eq!(
        (
            w.epoch,
            w.marks[0].committed_next,
            w.marks[0].backed_up_next
        ),
        (epoch, 1, 1)
    );
}

#[test]
fn a_failed_backup_restarts_the_process_as_a_crash_that_keeps_its_commits() {
    // Held commits land, messages waiting for the dead sessions are dropped, and nothing is
    // applied again when the ticks that would have released them pass.
    let mut g = gateway(Witness::Snapshot);
    g.register(
        OTHER,
        test_identity::registration(&OTHER, signer().public_key(), DeviceState::Active),
    )
    .unwrap();
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    g.delay_commits(1);
    send(&mut g, sid, frame(START, Class::P0, 0, 1));
    g.tick();
    // The frame's Ack waits in `deferred`; the other device's fresh epoch is held.
    g.delay_commits(5);
    let other = g.connect([0xB1; 32]);
    assert!(
        handshake_as_on(&mut g, OTHER, other, &[], [0; 3])
            .out
            .is_empty()
    );
    assert_eq!(g.store().epoch(&OTHER), None);
    g.store_mut().fail_backup = true;
    assert!(g.advance_backup().is_empty());
    g.store_mut().fail_backup = false;
    assert!(
        g.take_deferred().is_empty(),
        "the Ack died with its session"
    );
    let held = g.store().epoch(&OTHER);
    assert!(held.is_some(), "the held epoch landed");
    let lsn = g.store().current_lsn();
    for _ in 0..5 {
        g.tick();
    }
    assert!(g.take_deferred().is_empty());
    assert_eq!(g.store().current_lsn(), lsn, "and was not applied again");
    assert!(
        send(&mut g, sid, frame(START, Class::P0, 0, 1)).close,
        "the session died with the process"
    );
    let (_, out) = handshake(&mut g, &epoch, [1, 0, 0]);
    let w = welcome_of(&out);
    assert_eq!(
        (
            w.epoch,
            w.marks[0].committed_next,
            w.marks[0].backed_up_next
        ),
        (epoch, 1, 0)
    );
}

#[test]
fn messages_held_for_a_session_go_out_ahead_of_its_newer_ones() {
    // A Welcome deferred while a commit was held must not be overtaken by the Acks of a
    // backup, nor by the reply to the session's next message.
    let mut g = gateway(Witness::Snapshot);
    let (sid, out) = handshake(&mut g, &[], [0; 3]);
    let epoch = welcome_of(&out).epoch;
    g.delay_commits(1);
    send(&mut g, sid, frame(START, Class::P0, 0, 1));
    g.tick();
    // The Ack and Credit for the held frame wait in `deferred`.
    let backup = g.advance_backup();
    let bodies: Vec<_> = backup.iter().map(|(s, e)| (*s, e.clone())).collect();
    assert!(bodies.iter().all(|(s, _)| *s == sid));
    let out: Vec<Envelope> = bodies.into_iter().map(|(_, e)| e).collect();
    assert_eq!(acks(&out), [(0, 1, 0), (0, 1, 1), (1, 0, 0), (2, 0, 0)]);
    assert!(g.take_deferred().is_empty());

    // The same for a reply: the reconnect's Welcome, deferred, comes before the next reply.
    g.delay_commits(1);
    let first = frame(START, Class::P0, 0, 1);
    send(&mut g, sid, frame(chain_of(&first), Class::P0, 1, 2));
    let again = g.connect([0xB1; 32]);
    handshake_as_on(&mut g, DEVICE, again, &epoch, [2, 0, 0]);
    g.tick();
    let reply = send(&mut g, again, frame(START, Class::P0, 0, 1));
    assert_eq!(welcome_of(&reply.out).marks[0].committed_next, 2);
    assert!(g.take_deferred().iter().all(|d| d.sid != again));
}

#[test]
fn a_fault_lands_on_the_held_round_it_names_and_no_other() {
    for fault in [CommitFault::Device(OTHER), CommitFault::Group] {
        let mut g = gateway(Witness::Snapshot);
        g.register(
            OTHER,
            test_identity::registration(&OTHER, signer().public_key(), DeviceState::Active),
        )
        .unwrap();
        let (a, _) = handshake_as(&mut g, DEVICE, &[], [0; 3]);
        let (b, out) = handshake_as(&mut g, OTHER, &[], [0; 3]);
        let epoch = welcome_of(&out).epoch.try_into().unwrap();
        g.delay_commits(1);
        send(&mut g, a, frame(START, Class::P0, 0, 1));
        let other = frame_of_device(OTHER, epoch, START, Class::P0, 0, 1);
        send(&mut g, b, other);
        g.fail_next_commit(fault);
        g.tick();
        let deferred = g.take_deferred();
        let (failed, kept) = match fault {
            CommitFault::Device(_) => ((OTHER, b), (DEVICE, a)),
            CommitFault::Group => ((DEVICE, a), (OTHER, b)),
        };
        assert_eq!(
            g.store().committed_next(&failed.0, Class::P0),
            0,
            "{fault:?}"
        );
        assert_eq!(g.store().committed_next(&kept.0, Class::P0), 1, "{fault:?}");
        let of = |sid| deferred.iter().filter(|d| d.sid == sid).collect::<Vec<_>>();
        assert!(
            of(failed.1).iter().any(|d| d.close) && of(failed.1).iter().all(|d| d.out.is_empty())
        );
        assert_eq!(acks(&of(kept.1)[0].out), [(0, 1, 0)], "{fault:?}");
        assert!(of(kept.1).iter().all(|d| !d.close));
    }
}

#[test]
fn a_failed_held_round_makes_the_next_one_stale_and_the_device_is_loaded_again() {
    // The second frame continues from a mark the first never moved; the store
    // answers it Stale and the core drops its record, so the next Hello loads the device.
    // Eviction is off: what is under test is which failures make the cached record go.
    for rounds in [1, 2] {
        let config = Config {
            idle_evict_ms: None,
            ..Config::reference(HOST, GRANT)
        };
        let mut g = gateway_with(config, Witness::Snapshot);
        let (sid, out) = handshake(&mut g, &[], [0; 3]);
        let epoch = welcome_of(&out).epoch;
        let first = frame(START, Class::P0, 0, 1);
        g.delay_commits(1);
        send(&mut g, sid, first.clone());
        if rounds == 2 {
            send(&mut g, sid, frame(chain_of(&first), Class::P0, 1, 2));
        }
        g.fail_next_commit(CommitFault::Device(DEVICE));
        g.tick();
        assert_eq!(g.store().committed_next(&DEVICE, Class::P0), 0);
        let loads = g.store().loads;
        let (_, out) = handshake(&mut g, &epoch, [rounds, 0, 0]);
        assert_eq!(welcome_of(&out).epoch, epoch);
        let reloaded = g.store().loads - loads;
        assert_eq!(reloaded, if rounds == 2 { 1 } else { 0 }, "rounds {rounds}");
    }
}

#[test]
fn registering_an_id_cached_as_unknown_lets_its_next_hello_load_and_be_welcomed() {
    let mut g = gateway(Witness::Never);
    let sid = g.connect([0xB1; 32]);
    g.on_message(sid, hello_as(OTHER, &[], [0; 3]));
    let loads = g.store().loads;
    // The second Hello costs no load: the id is cached as unknown.
    let sid2 = g.connect([0xB1; 32]);
    g.on_message(sid2, hello_as(OTHER, &[], [0; 3]));
    assert_eq!(g.store().loads, loads);
    g.register(
        OTHER,
        test_identity::registration(&OTHER, signer().public_key(), DeviceState::Active),
    )
    .unwrap();
    let (_, out) = handshake_as(&mut g, OTHER, &[], [0; 3]);
    assert_eq!(
        g.store().loads,
        loads + 1,
        "the registered id is loaded again"
    );
    assert_eq!(welcome_of(&out).epoch.len(), 16);
}

#[test]
fn registering_another_device_does_not_close_a_live_session() {
    let mut g = gateway(Witness::Never);
    let (sid, _) = handshake(&mut g, &[], [0; 3]);
    g.register(
        OTHER,
        test_identity::registration(&OTHER, signer().public_key(), DeviceState::Active),
    )
    .unwrap();
    let reply = send(&mut g, sid, frame(START, Class::P0, 0, 1));
    assert!(!reply.close);
    assert_eq!(acks(&reply.out), [(0, 1, 0)]);
}

#[test]
fn a_release_empties_the_quarantine_and_sends_the_withheld_credit() {
    let config = Config::reference(HOST, GRANT);
    let quota = config.limits.quarantine_quota;
    let mut g = gateway_with(config, Witness::Snapshot);
    let (sid, _) = handshake(&mut g, &[], [0; 3]);
    // Frames of the largest size that are not frames, until the class has no room for another.
    let mut seq = 0;
    let mut withheld = 0;
    while (seq + 1) * MAX_FRAME_BYTES as u64 <= quota {
        let reply = send(&mut g, sid, junk(Class::P2, seq, MAX_FRAME_BYTES));
        assert!(!reply.close, "frame {seq}");
        let given = credit_of(&reply.out);
        if given.is_empty() {
            withheld += MAX_FRAME_BYTES as u64;
        } else {
            assert_eq!(given, [(2, MAX_FRAME_BYTES as u64)]);
        }
        seq += 1;
    }
    assert_eq!(withheld, MAX_FRAME_BYTES as u64, "only the last");
    assert!(g.release_quarantined(&OTHER, Class::P2).is_empty());
    let sent = g.release_quarantined(&DEVICE, Class::P2);
    assert!(sent.iter().all(|(to, _)| *to == sid));
    let sent: Vec<Envelope> = sent.into_iter().map(|(_, e)| e).collect();
    assert_eq!(credit_of(&sent), [(2, withheld)]);
    assert!(g.store().frames(&DEVICE, Class::P2).is_empty());
    assert_eq!(g.store().committed_next(&DEVICE, Class::P2), seq);
    assert!(g.release_quarantined(&DEVICE, Class::P2).is_empty());
}
