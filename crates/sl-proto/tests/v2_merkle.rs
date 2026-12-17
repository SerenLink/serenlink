use sl_proto::v2::merkle::{
    Hash, MAX_PROOF_HASHES, MemTree, empty_root, leaf_hash, node_hash, root_from_inclusion,
    verify_consistency, verify_inclusion,
};

fn tree(n: u64) -> MemTree {
    let mut t = MemTree::new();
    for i in 0..n {
        t.push(&i.to_le_bytes());
    }
    t
}

#[test]
fn roots_follow_rfc_9162_for_small_trees() {
    let l = |i: u64| leaf_hash(&i.to_le_bytes());
    assert_eq!(MemTree::new().root(), empty_root());
    assert_eq!(tree(1).root(), l(0));
    assert_eq!(tree(2).root(), node_hash(&l(0), &l(1)));
    assert_eq!(tree(3).root(), node_hash(&node_hash(&l(0), &l(1)), &l(2)));
    assert_eq!(
        tree(5).root(),
        node_hash(
            &node_hash(&node_hash(&l(0), &l(1)), &node_hash(&l(2), &l(3))),
            &l(4)
        )
    );
}

#[test]
fn every_leaf_of_every_tree_up_to_70_proves_inclusion() {
    let t = tree(70);
    for size in 1..=70u64 {
        let root = t.root_at(size).unwrap();
        for i in 0..size {
            let path = t.inclusion_proof(i, size).unwrap();
            let leaf = leaf_hash(&i.to_le_bytes());
            assert!(
                verify_inclusion(&leaf, i, size, &path, &root),
                "leaf {i} of {size}"
            );
            assert!(
                !verify_inclusion(&leaf, (i + 1) % size.max(2), size, &path, &root) || size == 1
            );
            if let Some(first) = path.first() {
                let mut bad = path.clone();
                bad[0] = [first[0] ^ 1; 32];
                assert!(!verify_inclusion(&leaf, i, size, &bad, &root));
            }
        }
    }
}

#[test]
fn an_index_at_or_past_the_size_never_verifies() {
    let t = tree(4);
    let path = t.inclusion_proof(3, 4).unwrap();
    assert!(!verify_inclusion(
        &leaf_hash(&3u64.to_le_bytes()),
        4,
        4,
        &path,
        &t.root()
    ));
    assert!(t.inclusion_proof(4, 4).is_none());
}

#[test]
fn every_pair_of_sizes_up_to_70_proves_consistency() {
    let t = tree(70);
    for new in 1..=70u64 {
        let new_root = t.root_at(new).unwrap();
        for old in 1..=new {
            let old_root = t.root_at(old).unwrap();
            let proof = t.consistency_proof(old, new).unwrap();
            assert!(
                verify_consistency(old, &old_root, new, &new_root, &proof),
                "{old} -> {new}"
            );
            if old < new {
                assert!(!verify_consistency(old, &[0; 32], new, &new_root, &proof));
                let mut bad = proof.clone();
                let last = bad.len() - 1;
                bad[last][0] ^= 1;
                assert!(!verify_consistency(old, &old_root, new, &new_root, &bad));
            }
        }
    }
}

#[test]
fn a_rewritten_past_is_not_consistent() {
    let honest = tree(8);
    let mut rewritten = MemTree::new();
    for i in 0..8u64 {
        rewritten.push(&(if i == 2 { 99u64 } else { i }).to_le_bytes());
    }
    let proof = rewritten.consistency_proof(4, 8).unwrap();
    assert!(!verify_consistency(
        4,
        &honest.root_at(4).unwrap(),
        8,
        &rewritten.root(),
        &proof
    ));
}

#[test]
fn any_change_to_a_proof_fails() {
    let t = tree(40);
    for size in 1..=40u64 {
        let root = t.root_at(size).unwrap();
        for i in 0..size {
            let leaf = leaf_hash(&i.to_le_bytes());
            let path = t.inclusion_proof(i, size).unwrap();
            for k in 0..path.len() {
                let mut bad = path.clone();
                bad[k][31] ^= 0x80;
                assert!(
                    !verify_inclusion(&leaf, i, size, &bad, &root),
                    "flip {k} of leaf {i} of {size}"
                );
            }
            if !path.is_empty() {
                assert!(!verify_inclusion(
                    &leaf,
                    i,
                    size,
                    &path[..path.len() - 1],
                    &root
                ));
            }
            let mut longer = path.clone();
            longer.push([7; 32]);
            assert!(!verify_inclusion(&leaf, i, size, &longer, &root));
        }
        for old in 1..size {
            let old_root = t.root_at(old).unwrap();
            let proof = t.consistency_proof(old, size).unwrap();
            for k in 0..proof.len() {
                let mut bad = proof.clone();
                bad[k][31] ^= 0x80;
                assert!(
                    !verify_consistency(old, &old_root, size, &root, &bad),
                    "flip {k} of {old} -> {size}"
                );
            }
            assert!(!verify_consistency(
                old,
                &old_root,
                size,
                &root,
                &proof[..proof.len() - 1]
            ));
            let mut longer = proof.clone();
            longer.push([7; 32]);
            assert!(!verify_consistency(old, &old_root, size, &root, &longer));
            for other in 1..size {
                if other != old {
                    let other_root = t.root_at(other).unwrap();
                    assert!(
                        !verify_consistency(other, &other_root, size, &root, &proof),
                        "{old} as {other} -> {size}"
                    );
                }
            }
        }
    }
}

#[test]
fn equal_sizes_need_equal_roots_and_an_empty_proof() {
    let t = tree(5);
    let root = t.root();
    assert!(verify_consistency(5, &root, 5, &root, &[]));
    assert!(!verify_consistency(
        5,
        &root,
        5,
        &t.root_at(4).unwrap(),
        &[]
    ));
    assert!(!verify_consistency(5, &root, 5, &root, &[root]));
    assert!(!verify_consistency(
        5,
        &root,
        4,
        &t.root_at(4).unwrap(),
        &[]
    ));
}

#[test]
fn an_empty_tree_proves_no_inclusion() {
    assert!(MemTree::new().inclusion_proof(0, 0).is_none());
    assert!(!verify_inclusion(&leaf_hash(b""), 0, 0, &[], &empty_root()));
}

#[test]
fn proofs_at_the_largest_sizes_are_refused_without_panic() {
    let leaf = leaf_hash(b"x");
    let path = [[3u8; 32]; 64];
    for size in [u64::MAX, u64::MAX - 1, 1 << 63] {
        assert!(!verify_inclusion(&leaf, size - 1, size, &path, &leaf));
        assert!(!verify_consistency(size - 1, &leaf, size, &leaf, &path));
        assert!(!verify_consistency(3, &leaf, size, &leaf, &path));
    }
    assert!(!verify_inclusion(&leaf, 0, 2, &[[0; 32]; 65], &leaf));
    assert!(!verify_consistency(1, &leaf, 2, &leaf, &[[0; 32]; 65]));
}

/// RFC 9162 2.1.4.1's SUBPROOF(2^63 + 1, D[2^64 - 1], true), worked out from the tree's shape:
/// the leaf at 2^63, its right siblings of 1, 2, ..., 2^61 leaves, the 2^62 - 1 leaves after
/// them, then the first 2^63 leaves. Returns the proof and the old and new roots it joins.
fn longest_consistency_proof() -> (Vec<Hash>, Hash, Hash) {
    let proof: Vec<Hash> = (0..65u8).map(|i| [i; 32]).collect();
    let first_half = proof[64];
    let old_root = node_hash(&first_half, &proof[0]);
    let quarter = proof[1..=62]
        .iter()
        .fold(proof[0], |acc, sibling| node_hash(&acc, sibling));
    let new_root = node_hash(&first_half, &node_hash(&quarter, &proof[63]));
    (proof, old_root, new_root)
}

#[test]
fn a_consistency_proof_may_hold_one_hash_more_than_an_inclusion_proof() {
    let (proof, old_root, new_root) = longest_consistency_proof();
    assert_eq!(proof.len(), MAX_PROOF_HASHES + 1);
    let (old, new) = ((1u64 << 63) + 1, u64::MAX);
    assert!(verify_consistency(old, &old_root, new, &new_root, &proof));
    let mut longer = proof.clone();
    longer.push([7; 32]);
    assert!(!verify_consistency(old, &old_root, new, &new_root, &longer));
    // No u64 size lets a proof over 65 hashes past step 6's `sn == 0`, so the result cannot
    // tell the cap from the loop; the cap refuses this one before copying it.
    longer.resize(1000, [7; 32]);
    assert!(!verify_consistency(old, &old_root, new, &new_root, &longer));
}

#[test]
fn an_inclusion_proof_holds_at_most_64_hashes() {
    let leaf = leaf_hash(b"x");
    let path = [[3u8; 32]; MAX_PROOF_HASHES];
    let root = root_from_inclusion(&leaf, 0, u64::MAX, &path).unwrap();
    // Leaf 0's siblings are all to its right: 1, 2, ..., 2^62 leaves, then the last 2^63 - 1.
    let folded = path.iter().fold(leaf, |r, p| node_hash(&r, p));
    assert_eq!(root, folded);
    assert!(verify_inclusion(&leaf, 0, u64::MAX, &path, &root));
    let mut longer = path.to_vec();
    longer.push([3; 32]);
    assert!(root_from_inclusion(&leaf, 0, u64::MAX, &longer).is_none());
    assert!(!verify_inclusion(&leaf, 0, u64::MAX, &longer, &root));
}

#[test]
fn the_empty_tree_has_one_root() {
    let t = tree(5);
    let root = t.root();
    assert!(verify_consistency(0, &empty_root(), 5, &root, &[]));
    assert!(!verify_consistency(0, &[0; 32], 5, &root, &[]));
    assert!(!verify_consistency(0, &root, 5, &root, &[]));
    assert!(!verify_consistency(0, &empty_root(), 5, &root, &[root]));
    assert!(verify_consistency(0, &empty_root(), 0, &empty_root(), &[]));
    assert!(!verify_consistency(0, &[0; 32], 0, &[0; 32], &[]));
}
