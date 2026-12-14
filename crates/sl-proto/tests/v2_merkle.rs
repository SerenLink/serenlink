use sl_proto::v2::merkle::{
    MemTree, empty_root, leaf_hash, node_hash, verify_consistency, verify_inclusion,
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
