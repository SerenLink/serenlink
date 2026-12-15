mod common;

use common::{World, secret, signed_frame, world};
use sl_proto::v2::alg::Alg;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame;
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::merkle::{MemTree, verify_consistency};
use sl_proto::v2::receipt::{
    Checkpoint, KeyProtection, LogEntry, anchor, attach, receipt, verify_evidence,
};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseSecret, Roles};

const T0: u64 = 1_796_000_000_000;
const CERT_MS: u64 = T0 + 500;
const BOTH: [Alg; 2] = [Alg::Ed25519, Alg::SlhDsaSha2_128s];

fn registered(i: usize) -> u64 {
    T0 + 1_000 * (i as u64 + 1)
}

fn cert_entry(w: &World) -> LogEntry {
    let identity = IdentityCert::open(&w.identity_cert, &w.store, None, None).unwrap();
    let cert = DeviceCert::open(&w.device_cert, &identity.public_key).unwrap();
    LogEntry::for_device_cert(&w.device_cert, &cert, CERT_MS)
}

fn frame_entry(w: &World, f: &[u8], ms: u64) -> LogEntry {
    use sl_proto::auth::Signer as _;
    let header = frame::open(f, &w.device.public_key()).unwrap().header;
    LogEntry::for_frame(f, &header, ms)
}

/// A log holding the genesis entry, the device certificate (index 1) and five frames
/// (indices 2 to 6), each registered at `ms(i)`.
fn log_of_frames(w: &World, ms: impl Fn(usize) -> u64) -> (Vec<Vec<u8>>, MemTree) {
    let mut tree = MemTree::new();
    tree.push(&LogEntry::genesis(T0).to_bytes());
    tree.push(&cert_entry(w).to_bytes());
    let frames: Vec<Vec<u8>> = (0..5).map(|i| signed_frame(w, 100 + i * 100, 2)).collect();
    for (i, f) in frames.iter().enumerate() {
        tree.push(&frame_entry(w, f, ms(i)).to_bytes());
    }
    (frames, tree)
}

fn receipts(
    log: &ReleaseSecret,
    cp: &Checkpoint,
    tree: &MemTree,
    index: u64,
    algs: &[Alg],
) -> Vec<Vec<u8>> {
    let path = tree.inclusion_proof(index, cp.tree_size).unwrap();
    algs.iter()
        .map(|a| receipt(&cp.sign(log, *a), index, &path).unwrap())
        .collect()
}

fn checkpoint(tree: &MemTree) -> Checkpoint {
    Checkpoint {
        tree_size: tree.size(),
        checkpoint_ms: T0 + 60_000,
        root: tree.root(),
    }
}

/// Frame `i` and the device certificate as transparent statements.
fn bundle(
    w: &World,
    log: &ReleaseSecret,
    frames: &[Vec<u8>],
    tree: &MemTree,
    i: usize,
    ms: u64,
    algs: &[Alg],
) -> (Vec<u8>, Vec<u8>) {
    let cp = checkpoint(tree);
    let frame_ev = attach(
        &frames[i],
        ms,
        &receipts(log, &cp, tree, i as u64 + 2, algs),
    )
    .unwrap();
    let cert_ev = attach(&w.device_cert, CERT_MS, &receipts(log, &cp, tree, 1, algs)).unwrap();
    (frame_ev, cert_ev)
}

#[test]
fn evidence_verifies_with_both_halves_of_the_log_key() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let v = verify_evidence(&f, &c, &w.identity_cert, None, &w.store).unwrap();
    assert_eq!(v.registered_ms, registered(2));
    assert_eq!(v.device_cert_registered_ms, CERT_MS);
    assert_eq!(v.leaf_index, 4);
    assert_eq!(v.checkpoint.tree_size, 7);
    assert_eq!(v.device.hardware_id, "signalk-wasm");
    assert_eq!(v.frame.header.first_seq, 300);
    assert_eq!(v.anchor, None);
    // Whatever the certificate's hardware id, no attestation means a software-held key.
    assert_eq!(v.key_protection, KeyProtection::Software);
    assert_eq!(v.lag_ms(), None);
}

#[test]
fn one_half_alone_is_not_evidence() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    for alg in BOTH {
        let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &[alg]);
        assert_eq!(
            verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
            Some(Refusal::ThresholdNotMet)
        );
    }
}

#[test]
fn a_log_key_the_store_does_not_list_is_refused() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &secret(8), &frames, &tree, 2, registered(2), &BOTH);
    assert_eq!(
        verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::BadSignature)
    );
}

#[test]
fn a_checkpoint_outside_its_log_keys_window_is_refused() {
    let mut w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let log = w
        .store
        .release_keys
        .iter_mut()
        .find(|k| k.roles == Roles::LOG)
        .unwrap();
    log.valid_until_ms = Some(T0 + 59_999);
    assert_eq!(
        verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::Stale)
    );
}

#[test]
fn receipts_for_another_frame_or_another_time_are_refused() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (_, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let cp = checkpoint(&tree);
    let r = receipts(&w.log, &cp, &tree, 4, &BOTH);
    // Frame 2's receipts on frame 3.
    let swapped = attach(&frames[3], registered(2), &r).unwrap();
    assert_eq!(
        verify_evidence(&swapped, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::BadSignature)
    );
    // Frame 2 claiming a later registration.
    let later = attach(&frames[2], registered(2) + 1, &r).unwrap();
    assert_eq!(
        verify_evidence(&later, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::BadSignature)
    );
}

#[test]
fn a_registration_after_its_checkpoint_is_refused() {
    let w = world();
    // The gateway claims frame 2 was registered after the checkpoint that includes it.
    let late = |i: usize| if i == 2 { T0 + 100_000 } else { registered(i) };
    let (frames, tree) = log_of_frames(&w, late);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, late(2), &BOTH);
    assert_eq!(
        verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::Malformed)
    );
}

#[test]
fn the_device_certificate_must_be_in_the_same_checkpoint() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, _) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let early = Checkpoint {
        tree_size: 2,
        checkpoint_ms: T0 + 1_000,
        root: tree.root_at(2).unwrap(),
    };
    let c = attach(
        &w.device_cert,
        CERT_MS,
        &receipts(&w.log, &early, &tree, 1, &BOTH),
    )
    .unwrap();
    assert_eq!(
        verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::Malformed)
    );
}

#[test]
fn an_anchor_must_be_a_later_consistent_checkpoint() {
    let w = world();
    let (frames, mut tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let from = checkpoint(&tree);
    tree.push(&LogEntry::genesis(T0 + 70_000).to_bytes());
    let daily = Checkpoint {
        tree_size: tree.size(),
        checkpoint_ms: T0 + 86_400_000,
        root: tree.root(),
    };
    let signed: Vec<Vec<u8>> = BOTH.iter().map(|a| daily.sign(&w.log, *a)).collect();
    let proof = tree
        .consistency_proof(from.tree_size, daily.tree_size)
        .unwrap();
    let a = anchor(&signed, &proof, &[b"token".to_vec()]);
    let v = verify_evidence(&f, &c, &w.identity_cert, Some(&a), &w.store).unwrap();
    let report = v.anchor.unwrap();
    assert_eq!(report.checkpoint, daily);
    assert_eq!(report.imprint, daily.imprint());
    // A daily checkpoint of a different history does not anchor this one.
    let mut other = MemTree::new();
    other.push(&LogEntry::genesis(T0).to_bytes());
    for _ in 0..7 {
        other.push(b"other");
    }
    let forged = Checkpoint {
        tree_size: other.size(),
        checkpoint_ms: T0 + 86_400_000,
        root: other.root(),
    };
    let signed: Vec<Vec<u8>> = BOTH.iter().map(|a| forged.sign(&w.log, *a)).collect();
    let a = anchor(
        &signed,
        &other.consistency_proof(7, 8).unwrap(),
        &[b"token".to_vec()],
    );
    assert_eq!(
        verify_evidence(&f, &c, &w.identity_cert, Some(&a), &w.store).err(),
        Some(Refusal::BrokenChain)
    );
}

#[test]
fn byte_changes_across_the_evidence_are_refused() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    // Every byte of the frame statement's first 1,500 bytes (headers, payload, Ed25519
    // receipt) and every 37th byte after, through the SLH-DSA receipt: a full sweep takes
    // minutes in a debug build.
    let positions = (0..f.len().min(1_500)).chain((1_500..f.len()).step_by(37));
    for i in positions {
        let mut m = f.clone();
        m[i] ^= 0x01;
        assert!(
            verify_evidence(&m, &c, &w.identity_cert, None, &w.store).is_err(),
            "byte {i}"
        );
    }
}

#[test]
fn a_device_keeps_a_checkpoint_and_checks_the_next_is_consistent() {
    let w = world();
    let (_, mut tree) = log_of_frames(&w, registered);
    let old = Checkpoint {
        tree_size: tree.size(),
        checkpoint_ms: T0,
        root: tree.root(),
    };
    assert_eq!(
        Checkpoint::open(&old.sign(&w.log, Alg::Ed25519), &w.store),
        Ok(old)
    );
    assert_eq!(
        Checkpoint::open(&old.sign(&secret(8), Alg::Ed25519), &w.store),
        Err(Refusal::BadSignature)
    );
    tree.push(&LogEntry::genesis(T0 + 9_000).to_bytes());
    let new = Checkpoint {
        tree_size: tree.size(),
        checkpoint_ms: T0 + 10_000,
        root: tree.root(),
    };
    let proof = tree
        .consistency_proof(old.tree_size, new.tree_size)
        .unwrap();
    assert!(verify_consistency(
        old.tree_size,
        &old.root,
        new.tree_size,
        &new.root,
        &proof
    ));
    assert!(!verify_consistency(
        old.tree_size,
        &[0; 32],
        new.tree_size,
        &new.root,
        &proof
    ));
}
