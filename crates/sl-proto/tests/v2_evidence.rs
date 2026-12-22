mod common;

use common::{World, deep, secret, signed_frame, under_1000, with_unprotected, world};
use sl_proto::v2::alg::Alg;
use sl_proto::v2::cbor::{self, MAX_DEPTH};
use sl_proto::v2::coset::cbor::value::Value;
use sl_proto::v2::coset::{
    CoseSign1, Header, Label, RegisteredLabelWithPrivate, TaggedCborSerializable,
};
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame;
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::merkle::{Hash, MemTree, node_hash, verify_consistency};
use sl_proto::v2::receipt::{
    CHECKPOINT_MS_LABEL, Checkpoint, KeyProtection, LogEntry, MAX_ANCHOR_BYTES, MAX_RECEIPT_BYTES,
    MAX_STATEMENT_BYTES, RECEIPTS_LABEL, REGISTERED_MS_LABEL, TREE_SIZE_LABEL, anchor, attach,
    receipt, verify_evidence,
};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::signed::{FORMAT_LABEL, Kind, seal_one};
use sl_proto::v2::trust::{FloorStep, IdentityRevocation, TrustStore};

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

/// A transparent statement as given: `attach`'s own checks bypassed.
fn hand_attached(object: &[u8], registered_ms: u64, receipts: &[Vec<u8>]) -> Vec<u8> {
    let mut s = CoseSign1::from_tagged_slice(object).unwrap();
    s.unprotected.rest = vec![
        (Label::Int(RECEIPTS_LABEL), byte_strings(receipts)),
        (
            Label::Int(REGISTERED_MS_LABEL),
            Value::Integer(registered_ms.into()),
        ),
    ];
    s.to_tagged_vec().unwrap()
}

/// An anchor as given: `anchor`'s own checks bypassed.
fn hand_anchor(checkpoints: &[Vec<u8>], consistency: &[Hash], tokens: &[Vec<u8>]) -> Vec<u8> {
    let path: Vec<Vec<u8>> = consistency.iter().map(|h| h.to_vec()).collect();
    cbor::encode(&cbor::map(vec![
        (1, byte_strings(checkpoints)),
        (2, byte_strings(&path)),
        (3, byte_strings(tokens)),
    ]))
}

fn byte_strings(items: &[Vec<u8>]) -> Value {
    Value::Array(items.iter().map(|i| Value::Bytes(i.clone())).collect())
}

/// Two placeholder time-stamp tokens: spec 3.5 asks for two independent authorities.
fn tokens() -> Vec<Vec<u8>> {
    vec![b"token a".to_vec(), b"token b".to_vec()]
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
fn an_identity_floor_counts_from_the_device_certificates_registration() {
    // The world's identity is serial 2; a floor step at 3 revokes it from `from_ms`. Its device
    // certificate, registered at CERT_MS, keeps its standing for later frames when the step is
    // later than CERT_MS, and loses it otherwise, whatever the frame's own time.
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let floored = |from_ms| TrustStore {
        identity_floor: vec![FloorStep { serial: 3, from_ms }],
        ..w.store.clone()
    };
    assert!(verify_evidence(&f, &c, &w.identity_cert, None, &floored(CERT_MS + 1)).is_ok());
    assert!(CERT_MS + 1 < registered(2));
    assert_eq!(
        verify_evidence(&f, &c, &w.identity_cert, None, &floored(CERT_MS)).err(),
        Some(Refusal::Revoked)
    );
}

#[test]
fn a_listed_identity_revocation_counts_from_the_device_certificates_registration() {
    // As the identity floor does: the identity, serial 2, is listed from `from_ms`.
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let listed = |from_ms| TrustStore {
        revoked_identity_serials: vec![IdentityRevocation { serial: 2, from_ms }],
        ..w.store.clone()
    };
    assert!(verify_evidence(&f, &c, &w.identity_cert, None, &listed(CERT_MS + 1)).is_ok());
    assert_eq!(
        verify_evidence(&f, &c, &w.identity_cert, None, &listed(CERT_MS)).err(),
        Some(Refusal::Revoked)
    );
}

#[test]
fn one_half_alone_is_not_evidence() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (_, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let cp = checkpoint(&tree);
    for alg in BOTH {
        let half = receipts(&w.log, &cp, &tree, 4, &[alg]);
        assert_eq!(
            attach(&frames[2], registered(2), &half),
            Err(Refusal::ThresholdNotMet)
        );
        let f = hand_attached(&frames[2], registered(2), &half);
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
    let a = anchor(&signed, &proof, &tokens()).unwrap();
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
    let a = anchor(&signed, &other.consistency_proof(7, 8).unwrap(), &tokens()).unwrap();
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

#[test]
fn lag_is_none_when_it_does_not_fit() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let mut v = verify_evidence(&f, &c, &w.identity_cert, None, &w.store).unwrap();
    v.frame.summary.data_utc_ms = Some((T0, registered(2) - 2_500));
    assert_eq!(v.lag_ms(), Some(2_500));
    v.frame.summary.data_utc_ms = Some((T0, registered(2) + 10));
    assert_eq!(v.lag_ms(), Some(-10));
    // A device-signed time anchor can carry any u64: the lag must not overflow.
    v.frame.summary.data_utc_ms = Some((0, u64::MAX));
    assert_eq!(v.lag_ms(), None);
    // 2^63 cast to i64 is i64::MIN, so the cast-and-subtract lag overflowed here; it fits.
    v.frame.summary.data_utc_ms = Some((0, 1 << 63));
    assert_eq!(
        v.lag_ms(),
        Some((i128::from(registered(2)) - (1 << 63)) as i64)
    );
}

#[test]
fn a_device_certificate_logged_after_the_frame_is_refused() {
    let w = world();
    // The gateway appends the certificate after the frame and backdates its registration.
    let mut tree = MemTree::new();
    tree.push(&LogEntry::genesis(T0).to_bytes());
    let f = signed_frame(&w, 100, 2);
    tree.push(&frame_entry(&w, &f, registered(0)).to_bytes());
    tree.push(&cert_entry(&w).to_bytes());
    let cp = checkpoint(&tree);
    let frame_ev = attach(&f, registered(0), &receipts(&w.log, &cp, &tree, 1, &BOTH)).unwrap();
    let cert_ev = attach(
        &w.device_cert,
        CERT_MS,
        &receipts(&w.log, &cp, &tree, 2, &BOTH),
    )
    .unwrap();
    assert_eq!(
        verify_evidence(&frame_ev, &cert_ev, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::Malformed)
    );
}

#[test]
fn a_device_certificate_registered_after_the_frame_is_refused() {
    let w = world();
    // The certificate is logged first (index 1) but its entry claims a later time than frame 2's.
    let late_ms = registered(2) + 1;
    let identity = IdentityCert::open(&w.identity_cert, &w.store, None, None).unwrap();
    let cert = DeviceCert::open(&w.device_cert, &identity.public_key).unwrap();
    let mut tree = MemTree::new();
    tree.push(&LogEntry::genesis(T0).to_bytes());
    tree.push(&LogEntry::for_device_cert(&w.device_cert, &cert, late_ms).to_bytes());
    let frames: Vec<Vec<u8>> = (0..5).map(|i| signed_frame(&w, 100 + i * 100, 2)).collect();
    for (i, f) in frames.iter().enumerate() {
        tree.push(&frame_entry(&w, f, registered(i)).to_bytes());
    }
    let cp = checkpoint(&tree);
    let f = attach(
        &frames[2],
        registered(2),
        &receipts(&w.log, &cp, &tree, 4, &BOTH),
    )
    .unwrap();
    let c = attach(
        &w.device_cert,
        late_ms,
        &receipts(&w.log, &cp, &tree, 1, &BOTH),
    )
    .unwrap();
    assert_eq!(
        verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::Malformed)
    );
}

#[test]
fn receipts_are_exactly_ed25519_then_slh_dsa() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (_, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let cp = checkpoint(&tree);
    let at = |algs: &[Alg]| {
        attach(
            &frames[2],
            registered(2),
            &receipts(&w.log, &cp, &tree, 4, algs),
        )
    };
    // The other order is a second encoding of the same evidence.
    let swapped = at(&[Alg::SlhDsaSha2_128s, Alg::Ed25519]).unwrap();
    assert_eq!(
        verify_evidence(&swapped, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::NonCanonical)
    );
    // One half twice is not both halves.
    let twice = at(&[Alg::Ed25519, Alg::Ed25519]).unwrap();
    assert_eq!(
        verify_evidence(&twice, &c, &w.identity_cert, None, &w.store).err(),
        Some(Refusal::ThresholdNotMet)
    );
    // Halves of two different log keys are not one key's pair.
    let path = tree.inclusion_proof(4, cp.tree_size).unwrap();
    let mixed = vec![
        receipt(&cp.sign(&w.log, Alg::Ed25519), 4, &path).unwrap(),
        receipt(&cp.sign(&secret(8), Alg::SlhDsaSha2_128s), 4, &path).unwrap(),
    ];
    let mut store = w.store.clone();
    store.release_keys.push(secret(8).public(Roles::LOG));
    let mixed = attach(&frames[2], registered(2), &mixed).unwrap();
    assert_eq!(
        verify_evidence(&mixed, &c, &w.identity_cert, None, &store).err(),
        Some(Refusal::ThresholdNotMet)
    );
    // More than the two halves is refused, and so is none.
    for algs in [&[Alg::Ed25519, Alg::SlhDsaSha2_128s, Alg::Ed25519][..], &[]] {
        assert_eq!(at(algs), Err(Refusal::Malformed));
        let r = receipts(&w.log, &cp, &tree, 4, algs);
        let f = hand_attached(&frames[2], registered(2), &r);
        assert_eq!(
            verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
            Some(Refusal::Malformed)
        );
    }
    // The two, in order, are what `attach` writes.
    let r = receipts(&w.log, &cp, &tree, 4, &BOTH);
    assert_eq!(at(&BOTH), Ok(hand_attached(&frames[2], registered(2), &r)));
}

#[test]
fn an_anchor_is_both_halves_in_order_with_two_tokens() {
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
    let proof = tree
        .consistency_proof(from.tree_size, daily.tree_size)
        .unwrap();
    let signed = |algs: &[Alg]| {
        algs.iter()
            .map(|a| daily.sign(&w.log, *a))
            .collect::<Vec<_>>()
    };
    let check = |a: &[u8]| verify_evidence(&f, &c, &w.identity_cert, Some(a), &w.store).err();
    let swapped = anchor(
        &signed(&[Alg::SlhDsaSha2_128s, Alg::Ed25519]),
        &proof,
        &tokens(),
    )
    .unwrap();
    assert_eq!(check(&swapped), Some(Refusal::NonCanonical));
    let twice = anchor(&signed(&[Alg::Ed25519, Alg::Ed25519]), &proof, &tokens()).unwrap();
    assert_eq!(check(&twice), Some(Refusal::ThresholdNotMet));
    // Fewer or more than two checkpoints, or two to four tokens: neither written nor read.
    let both = signed(&BOTH);
    let three = [&both[..], &both[..1]].concat();
    let five = vec![b"token".to_vec(); 5];
    for (name, checkpoints, tokens) in [
        ("no checkpoint", &[][..], &tokens()[..]),
        ("one checkpoint", &both[..1], &tokens()),
        ("three checkpoints", &three, &tokens()),
        ("no token", &both, &[]),
        ("one token", &both, &tokens()[..1]),
        ("five tokens", &both, &five),
    ] {
        assert_eq!(
            anchor(checkpoints, &proof, tokens),
            Err(Refusal::Malformed),
            "{name}"
        );
        let a = hand_anchor(checkpoints, &proof, tokens);
        assert_eq!(check(&a), Some(Refusal::Malformed), "{name}");
    }
    for tokens in [&tokens()[..], &five[..4]] {
        let a = anchor(&both, &proof, tokens).unwrap();
        assert_eq!(a, hand_anchor(&both, &proof, tokens));
        assert_eq!(check(&a), None);
    }
}

/// An edit to a protected header.
type Edit<'a> = &'a dyn Fn(&mut Header);

/// A checkpoint signed by `alg`, its protected header passed through `edit` afterwards (the
/// header is checked before the signature, so it need not be signed again).
fn edited_checkpoint(log: &ReleaseSecret, cp: &Checkpoint, alg: Alg, edit: Edit) -> Vec<u8> {
    let mut s = CoseSign1::from_tagged_slice(&cp.sign(log, alg)).unwrap();
    edit(&mut s.protected.header);
    s.protected.original_data = None;
    s.to_tagged_vec().unwrap()
}

#[test]
fn a_checkpoint_header_holds_only_its_labels_with_crit_in_order() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (_, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let cp = checkpoint(&tree);
    let private = RegisteredLabelWithPrivate::PrivateUse;
    let edits: [(Edit, Refusal); 3] = [
        (
            &|h| h.crit.insert(0, private(FORMAT_LABEL)),
            Refusal::NonCanonical,
        ),
        (&|h| h.crit.swap(0, 1), Refusal::NonCanonical),
        (
            &|h| h.rest.push((Label::Int(-65_600), Value::Null)),
            Refusal::Malformed,
        ),
    ];
    for (edit, refusal) in edits {
        let signed = edited_checkpoint(&w.log, &cp, Alg::Ed25519, edit);
        assert_eq!(Checkpoint::open(&signed, &w.store), Err(refusal));
        let path = tree.inclusion_proof(4, cp.tree_size).unwrap();
        let r: Vec<Vec<u8>> = BOTH
            .iter()
            .map(|a| receipt(&edited_checkpoint(&w.log, &cp, *a, edit), 4, &path).unwrap())
            .collect();
        let f = attach(&frames[2], registered(2), &r).unwrap();
        assert_eq!(
            verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
            Some(refusal)
        );
    }
    // Another format is refused for its format, before the critical labels it may add.
    let later: Edit = &|h| {
        h.crit.push(private(-65_600));
        h.rest[1].1 = Value::Integer(3.into());
    };
    let signed = edited_checkpoint(&w.log, &cp, Alg::Ed25519, later);
    assert_eq!(
        Checkpoint::open(&signed, &w.store),
        Err(Refusal::UnsupportedFormat)
    );
    // The untouched header lists exactly format, the tree size and the time, in that order.
    let honest = CoseSign1::from_tagged_slice(&cp.sign(&w.log, Alg::Ed25519)).unwrap();
    assert_eq!(
        honest.protected.header.crit,
        [FORMAT_LABEL, TREE_SIZE_LABEL, CHECKPOINT_MS_LABEL].map(private)
    );
}

/// A receipt with its inclusion proof replaced by `proof`, given as raw CBOR (the header is
/// checked before the signature, so it need not be signed again).
fn with_proof(receipt: &[u8], proof: Vec<u8>) -> Vec<u8> {
    let mut s = CoseSign1::from_tagged_slice(receipt).unwrap();
    s.unprotected.rest = vec![(
        Label::Int(396),
        Value::Map(vec![(
            Value::Integer((-1).into()),
            Value::Array(vec![Value::Bytes(proof)]),
        )]),
    )];
    s.to_tagged_vec().unwrap()
}

#[test]
fn a_receipt_proof_nested_beyond_the_bound_is_malformed() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (_, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let cp = checkpoint(&tree);
    // At the bound the proof is read, and its re-encoding differs; past it, it is not read.
    // 10,000 levels: far past any stack, within a receipt's size cap.
    for (depth, refusal) in [
        (MAX_DEPTH, Refusal::NonCanonical),
        (MAX_DEPTH + 1, Refusal::Malformed),
        (10_000, Refusal::Malformed),
    ] {
        let mut r = receipts(&w.log, &cp, &tree, 4, &BOTH);
        r[0] = with_proof(&r[0], deep(depth));
        let f = attach(&frames[2], registered(2), &r).unwrap();
        assert_eq!(
            verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(),
            Some(refusal),
            "{depth}"
        );
    }
}

#[test]
fn a_statement_nested_beyond_the_bound_is_malformed() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    // The tag, the COSE array and the unprotected map are the first three levels.
    for (depth, refusal) in [
        (MAX_DEPTH - 3, Refusal::NonCanonical),
        (MAX_DEPTH - 2, Refusal::Malformed),
    ] {
        let nested = with_unprotected(&f, &under_1000(&deep(depth)));
        assert_eq!(
            verify_evidence(&nested, &c, &w.identity_cert, None, &w.store).err(),
            Some(refusal),
            "{depth}"
        );
    }
}

#[test]
fn receipts_statements_and_anchors_are_capped() {
    // Spec 3.5 names these sizes, and so does tools/verify_evidence.py.
    assert_eq!(MAX_RECEIPT_BYTES, 16 * 1024);
    assert_eq!(MAX_STATEMENT_BYTES, 303_184);
    assert_eq!(MAX_ANCHOR_BYTES, 64 * 1024);
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let opened = |f: &[u8], c: &[u8], a: Option<&[u8]>| {
        verify_evidence(f, c, &w.identity_cert, a, &w.store).err()
    };
    // At its cap each is read, and refused as the zeros it is; a byte over, for its size.
    for (over, refusal) in [(0, Refusal::Malformed), (1, Refusal::TooLarge)] {
        let r = vec![vec![0; MAX_RECEIPT_BYTES + over]; 2];
        let padded = hand_attached(&frames[2], registered(2), &r);
        let written = if over == 0 {
            Ok(padded.clone())
        } else {
            Err(Refusal::TooLarge)
        };
        assert_eq!(attach(&frames[2], registered(2), &r), written);
        assert_eq!(opened(&padded, &c, None), Some(refusal), "receipt");
        let statement = vec![0; MAX_STATEMENT_BYTES + over];
        assert_eq!(opened(&statement, &c, None), Some(refusal), "frame");
        assert_eq!(opened(&f, &statement, None), Some(refusal), "certificate");
        let a = hand_anchor(&r, &[], &tokens());
        let written = if over == 0 {
            Ok(a.clone())
        } else {
            Err(Refusal::TooLarge)
        };
        assert_eq!(anchor(&r, &[], &tokens()), written);
        assert_eq!(opened(&f, &c, Some(&a)), Some(refusal), "checkpoint");
    }
    // An anchor of zeros is one item with others after it.
    for (over, refusal) in [(0, Refusal::NonCanonical), (1, Refusal::TooLarge)] {
        let a = vec![0; MAX_ANCHOR_BYTES + over];
        assert_eq!(opened(&f, &c, Some(&a)), Some(refusal), "anchor");
    }
    // Nor does `receipt`: a checkpoint within the cap, whose proof takes it past.
    let cp = checkpoint(&tree);
    let path = tree.inclusion_proof(4, cp.tree_size).unwrap();
    let mut long = CoseSign1::from_tagged_slice(&cp.sign(&w.log, Alg::Ed25519)).unwrap();
    long.signature = vec![0; MAX_RECEIPT_BYTES - 512];
    let grown = |pad: usize| {
        let mut s = long.clone();
        s.signature.extend(vec![0; pad]);
        let signed = s.to_tagged_vec().unwrap();
        assert!(signed.len() <= MAX_RECEIPT_BYTES);
        receipt(&signed, 4, &path)
    };
    let room = MAX_RECEIPT_BYTES - grown(0).unwrap().len();
    assert_eq!(grown(room).map(|r| r.len()), Ok(MAX_RECEIPT_BYTES));
    assert_eq!(grown(room + 1), Err(Refusal::TooLarge));
    // `attach` and `anchor` write nothing over the caps: an object that fills a statement by
    // itself, and time-stamp tokens that fill an anchor.
    let r = receipts(&w.log, &checkpoint(&tree), &tree, 4, &BOTH);
    let huge = seal_one(Kind::Frame, vec![0; MAX_STATEMENT_BYTES], &w.device);
    assert_eq!(attach(&huge, registered(2), &r), Err(Refusal::TooLarge));
    let a = |size: usize| anchor(&r, &[], &[vec![0; size], vec![0; 1024]]);
    let used = a(MAX_ANCHOR_BYTES / 2).unwrap().len() - MAX_ANCHOR_BYTES / 2;
    assert_eq!(
        a(MAX_ANCHOR_BYTES - used).map(|a| a.len()),
        Ok(MAX_ANCHOR_BYTES)
    );
    assert_eq!(a(MAX_ANCHOR_BYTES - used + 1), Err(Refusal::TooLarge));
}

#[test]
fn an_anchors_consistency_path_holds_up_to_65_hashes() {
    // Evidence at size 2^63 + 1 and an anchor at 2^64 - 1, the sizes RFC 9162 2.1.4 needs 65
    // hashes for (v2_merkle.rs, the longest proof). The first four leaves are real: genesis, the
    // certificate, the frame and one more; every other hash stands for a subtree.
    let w = world();
    let f = signed_frame(&w, 100, 2);
    let leaves = [
        LogEntry::genesis(T0).leaf_hash(),
        cert_entry(&w).leaf_hash(),
        frame_entry(&w, &f, registered(0)).leaf_hash(),
        [0xaa; 32],
    ];
    let pairs = [
        node_hash(&leaves[0], &leaves[1]),
        node_hash(&leaves[2], &leaves[3]),
    ];
    let siblings: Vec<Hash> = (2..63).map(|i| [i; 32]).collect();
    let left = siblings
        .iter()
        .fold(node_hash(&pairs[0], &pairs[1]), |a, b| node_hash(&a, b));
    // The proof, from the leaf at 2^63 up, then the first 2^63 leaves.
    let mut proof: Vec<Hash> = (0..64).map(|i| [0x80 + i; 32]).collect();
    proof.push(left);
    let right = node_hash(
        &proof[1..63].iter().fold(proof[0], |a, b| node_hash(&a, b)),
        &proof[63],
    );
    let from = Checkpoint {
        tree_size: (1 << 63) + 1,
        checkpoint_ms: T0 + 60_000,
        root: node_hash(&left, &proof[0]),
    };
    let daily = Checkpoint {
        tree_size: u64::MAX,
        checkpoint_ms: T0 + 86_400_000,
        root: node_hash(&left, &right),
    };
    let statement = |object: &[u8], ms: u64, index: u64, start: [Hash; 2]| {
        let mut path = start.to_vec();
        path.extend(&siblings);
        path.push(proof[0]);
        let r: Vec<Vec<u8>> = BOTH
            .iter()
            .map(|a| receipt(&from.sign(&w.log, *a), index, &path).unwrap())
            .collect();
        attach(object, ms, &r).unwrap()
    };
    let c = statement(&w.device_cert, CERT_MS, 1, [leaves[0], pairs[1]]);
    let f = statement(&f, registered(0), 2, [leaves[3], pairs[0]]);
    let signed: Vec<Vec<u8>> = BOTH.iter().map(|a| daily.sign(&w.log, *a)).collect();
    let opened =
        |a: &[u8]| verify_evidence(&f, &c, &w.identity_cert, Some(a), &w.store).map(|e| e.anchor);
    assert_eq!(proof.len(), 65);
    // Within the 64 KiB cap with four time-stamp tokens of 13 KiB: one with its authority's
    // certificates is a few KiB.
    let a = anchor(&signed, &proof, &vec![vec![0x30; 13 * 1024]; 4]).unwrap();
    assert_eq!(opened(&a).unwrap().unwrap().checkpoint, daily);
    // A 66th hash is over the parser's cap, not an inconsistent anchor.
    let mut longer = proof.clone();
    longer.push([0; 32]);
    assert_eq!(anchor(&signed, &longer, &tokens()), Err(Refusal::Malformed));
    let a = hand_anchor(&signed, &longer, &tokens());
    assert_eq!(opened(&a), Err(Refusal::Malformed));
    let a = anchor(&signed, &proof[..64], &tokens()).unwrap();
    assert_eq!(opened(&a), Err(Refusal::BrokenChain));
}

#[test]
fn a_frame_or_certificate_at_leaf_0_is_refused() {
    // Spec 3.5: index 0 is the genesis entry's. A log without one, both orders.
    let w = world();
    let f = signed_frame(&w, 100, 2);
    let entries = [
        cert_entry(&w).to_bytes(),
        frame_entry(&w, &f, registered(0)).to_bytes(),
    ];
    let opened = |first: usize, genesis: bool| {
        let mut tree = MemTree::new();
        if genesis {
            tree.push(&LogEntry::genesis(T0).to_bytes());
        }
        tree.push(&entries[first]);
        tree.push(&entries[1 - first]);
        let cp = checkpoint(&tree);
        let shift = u64::from(genesis);
        let at = |i: usize| {
            let index = (i ^ first) as u64 + shift;
            if index > 0 {
                return receipts(&w.log, &cp, &tree, index, &BOTH);
            }
            // `receipt` writes none for leaf 0, so another leaf's gets leaf 0's proof.
            let path = tree.inclusion_proof(0, cp.tree_size).unwrap();
            let signed = cp.sign(&w.log, Alg::Ed25519);
            assert_eq!(receipt(&signed, 0, &path), Err(Refusal::Malformed));
            let path: Vec<Vec<u8>> = path.iter().map(|h| h.to_vec()).collect();
            let proof = cbor::encode(&Value::Array(vec![
                cbor::uint(cp.tree_size),
                cbor::uint(0),
                byte_strings(&path),
            ]));
            receipts(&w.log, &cp, &tree, 1, &BOTH)
                .iter()
                .map(|r| with_proof(r, proof.clone()))
                .collect()
        };
        let c = attach(&w.device_cert, CERT_MS, &at(0)).unwrap();
        let f = attach(&f, registered(0), &at(1)).unwrap();
        verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err()
    };
    assert_eq!(opened(0, true), None);
    assert_eq!(opened(0, false), Some(Refusal::Malformed), "certificate");
    // At leaf 0 a frame has no room for its certificate before it either.
    assert_eq!(opened(1, false), Some(Refusal::Malformed), "frame");
}
