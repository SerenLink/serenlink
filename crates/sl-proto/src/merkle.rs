//! The transparency log's Merkle tree (spec 3.5): RFC 9162 §2.1 over SHA-256, the verifiable
//! data structure RFC9162_SHA256 of RFC 9942. Leaves hash as SHA-256(0x00 || entry), nodes as
//! SHA-256(0x01 || left || right), so a leaf can never pass for a node. The verifiers follow
//! RFC 9162's numbered algorithms step by step. `MemTree` is the in-memory reference that the
//! gateway's stored log is tested against.
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// The longest inclusion proof: a tree of up to 2^64 - 1 leaves needs at most 64 hashes.
pub const MAX_PROOF_HASHES: usize = 64;

/// The longest consistency proof, one hash more than an inclusion proof: RFC 9162 2.1.4.2
/// allows it, and sizes 2^63 + 1 to 2^64 - 1 need it.
pub const MAX_CONSISTENCY_HASHES: usize = MAX_PROOF_HASHES + 1;

pub fn leaf_hash(entry: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(entry);
    h.finalize().into()
}

pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn empty_root() -> Hash {
    Sha256::digest([]).into()
}

/// The largest power of two below `n`, for `n >= 2`.
fn split(n: usize) -> usize {
    1 << (usize::BITS - 1 - (n - 1).leading_zeros())
}

fn mth(leaves: &[Hash]) -> Hash {
    match leaves.len() {
        0 => empty_root(),
        1 => leaves[0],
        n => {
            let k = split(n);
            node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
        }
    }
}

/// RFC 9162 2.1.3.1, PATH(m, D[n]).
fn path(m: usize, leaves: &[Hash], out: &mut Vec<Hash>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = split(n);
    if m < k {
        path(m, &leaves[..k], out);
        out.push(mth(&leaves[k..]));
    } else {
        path(m - k, &leaves[k..], out);
        out.push(mth(&leaves[..k]));
    }
}

/// RFC 9162 2.1.4.1, SUBPROOF(m, D[n], b).
fn subproof(m: usize, leaves: &[Hash], b: bool, out: &mut Vec<Hash>) {
    let n = leaves.len();
    if m == n {
        if !b {
            out.push(mth(leaves));
        }
        return;
    }
    let k = split(n);
    if m <= k {
        subproof(m, &leaves[..k], b, out);
        out.push(mth(&leaves[k..]));
    } else {
        subproof(m - k, &leaves[k..], false, out);
        out.push(mth(&leaves[..k]));
    }
}

/// The root an inclusion proof leads to (RFC 9162 2.1.3.2, steps 1–4), or `None` if the proof
/// is malformed for its index and size (step 1, step 4a, or `sn` not 0 at step 5).
pub fn root_from_inclusion(leaf: &Hash, index: u64, size: u64, path: &[Hash]) -> Option<Hash> {
    if index >= size || path.len() > MAX_PROOF_HASHES {
        return None;
    }
    let (mut fn_, mut sn) = (index, size - 1);
    let mut r = *leaf;
    for p in path {
        if sn == 0 {
            return None;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            r = node_hash(p, &r);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    (sn == 0).then_some(r)
}

pub fn verify_inclusion(leaf: &Hash, index: u64, size: u64, path: &[Hash], root: &Hash) -> bool {
    root_from_inclusion(leaf, index, size, path).as_ref() == Some(root)
}

/// RFC 9162 2.1.4.2. Equal sizes need equal roots and an empty proof; the empty tree is
/// consistent with every tree, given `empty_root()` as its root and an empty proof.
pub fn verify_consistency(
    old_size: u64,
    old_root: &Hash,
    new_size: u64,
    new_root: &Hash,
    proof: &[Hash],
) -> bool {
    if old_size > new_size || proof.len() > MAX_CONSISTENCY_HASHES {
        return false;
    }
    if old_size == 0 && *old_root != empty_root() {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    if old_size == 0 {
        return proof.is_empty();
    }
    // Step 1.
    if proof.is_empty() {
        return false;
    }
    // Step 2.
    let mut path: Vec<Hash> = Vec::with_capacity(proof.len() + 1);
    if old_size.is_power_of_two() {
        path.push(*old_root);
    }
    path.extend_from_slice(proof);
    // Steps 3–4.
    let (mut fn_, mut sn) = (old_size - 1, new_size - 1);
    while fn_ & 1 == 1 {
        fn_ >>= 1;
        sn >>= 1;
    }
    // Steps 5–6.
    let (mut fr, mut sr) = (path[0], path[0]);
    for c in &path[1..] {
        if sn == 0 {
            return false;
        }
        if fn_ & 1 == 1 || fn_ == sn {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    // Step 7.
    fr == *old_root && sr == *new_root && sn == 0
}

/// An in-memory log of leaf hashes.
#[derive(Clone, Debug, Default)]
pub struct MemTree {
    leaves: Vec<Hash>,
}

impl MemTree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append an entry; returns its index.
    pub fn push(&mut self, entry: &[u8]) -> u64 {
        self.leaves.push(leaf_hash(entry));
        self.leaves.len() as u64 - 1
    }

    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn root(&self) -> Hash {
        mth(&self.leaves)
    }

    pub fn root_at(&self, size: u64) -> Option<Hash> {
        let size = usize::try_from(size).ok()?;
        (size <= self.leaves.len()).then(|| mth(&self.leaves[..size]))
    }

    pub fn inclusion_proof(&self, index: u64, size: u64) -> Option<Vec<Hash>> {
        let (index, size) = (usize::try_from(index).ok()?, usize::try_from(size).ok()?);
        if index >= size || size > self.leaves.len() {
            return None;
        }
        let mut out = Vec::new();
        path(index, &self.leaves[..size], &mut out);
        Some(out)
    }

    pub fn consistency_proof(&self, old_size: u64, new_size: u64) -> Option<Vec<Hash>> {
        let (old, new) = (
            usize::try_from(old_size).ok()?,
            usize::try_from(new_size).ok()?,
        );
        if old > new || new > self.leaves.len() {
            return None;
        }
        let mut out = Vec::new();
        if old > 0 && old < new {
            subproof(old, &self.leaves[..new], true, &mut out);
        }
        Some(out)
    }
}
