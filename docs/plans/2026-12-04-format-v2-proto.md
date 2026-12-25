# Format v2 in sl-proto (plan 1 of 6) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the v2 formats of `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md` (amended 2026-12-10) as a library in `sl-proto`: COSE signed objects with hybrid release keys, the trust store, release manifests, identity and device certificates, block codec v2 with logbook entries, device-signed frames, the RFC 9162 Merkle log with COSE Receipts and evidence verification; plus the executable definition (CDDL, committed vectors, property tests, fuzz targets, an independent Python verifier). All `no_std` where the library is concerned.

**Architecture:** A new module tree `sl_proto::v2` beside the v1 code, which stays untouched so the workspace keeps building. Signed objects use `coset` (COSE, RFC 9052) over deterministic CBOR; release keys and the log key are Ed25519 + SLH-DSA-SHA2-128s pairs; blocks keep a custom columnar codec, now with bit packing and decimal scaling; a frame is a COSE_Sign1 over a CBOR header plus concatenated sealed blocks; the log is an RFC 9162 Merkle tree whose signed roots become RFC 9942 receipts. Consumers switch to v2 in later plans; the log's storage and anchoring service are server work (plan 3).

**Tech Stack:** Rust 2024 (rust-version 1.88), `coset` 0.4 (its re-exported `ciborium` as `coset::cbor`), `slh-dsa` 0.2, `ed25519-dalek` 2, `sha2` 0.10, `prost` (v1 only), optional `zstd`.

> **V3 note (2026-12-14).** This plan moved from the v2 monorepo to the public `serenlink` repository unchanged in substance; only paths and commands were adapted (`edge/sl-proto` is now `crates/sl-proto`, `edge/sl-core` is `crates/sl-core`, `nix develop` replaces `nix-shell`). The v1 code it builds beside was ported in the repository's first commit. Plans 2–6 are milestone epics on the SerenLink V3 Project.

**The series** (each its own plan, written when the previous one lands):
1. **This plan:** formats in `sl-proto`.
2. `sl-core`: 5 s seals for every class, 60 s frames per class plus backlog, record on change with heartbeat, frame signing, logbook entries, the trust anchor on the v2 store, the device's checkpoint and consistency check.
3. Protocol 2 on the wire and the log: `wire.rs` v2 messages (hardware id, capabilities, frames, acks with leaf index and registration time, checkpoints and consistency proofs, the update-me floor), `sl_sim::refserver` + `sl-gateway-core` + `PgStore` together, quarantine of bad frames, the Merkle log in PostgreSQL, checkpoint signing, evidence export, daily RFC 3161 anchoring, the old × new fixture matrix.
4. `sl-agent`: `getrandom` identity seed, GNSS time anchors, hardware id, frames.
5. `sl-keys` and the ceremony: hybrid release keys and the log key, trust store, identity and device certificate issuance.
6. Cutover (spec section 6) and removal of v1.

## Global Constraints

- **This repository is PUBLIC**, history included: no hostnames, IPs, names, ops detail or keys in code, comments or tests. CI's public guard checks every PR.
- **`sl-proto` and `sl-core` stay `no_std`:** `nix develop -c bash -c 'cargo check --no-default-features -p sl-proto -p sl-core'` must pass after every task.
- **NixOS: no `cargo` on PATH.** Every cargo command runs as `nix develop -c bash -c '<cargo …>'` from the root of the worktree.
- **Work in a worktree of your own** on a branch per issue (the `next-task` skill names it); one PR per issue on the SerenLink V3 Project.
- **Commits:** one per task, message style `sl-proto: <what>`; **no `Co-Authored-By` or `Claude-Session` trailers** (a hook refuses them).
- **v1 is untouched.** All new code lives under `crates/sl-proto/src/v2/`; tests under `crates/sl-proto/tests/v2_*.rs`.
- Constants, exactly: `FORMAT = 2`; header label `FORMAT_LABEL = -65_538` (private use); SLH-DSA-SHA2-128s COSE algorithm `-65_537` (private use, until draft-ietf-cose-sphincs-plus becomes an RFC); Ed25519 is `coset::iana::Algorithm::Ed25519` (−19, RFC 9864), never the polymorphic `EdDSA`.
- Caps, exactly: trust store 34 KiB (33 KiB until #138), release manifest 32 KiB, identity certificate 32 KiB, device certificate 1 KiB, frame blocks 256 KiB before compression. *Amended 2026-12-22 (#144):* receipt and signed checkpoint 16 KiB, transparent statement 303,184 bytes, anchor 64 KiB, the values Task 12 always had.
- Private-use COSE labels, exactly: `-65_537` SLH-DSA algorithm, `-65_538` `format`, `-65_539` checkpoint tree size, `-65_540` checkpoint time (ms), `-65_541` registration time (ms) of a frame or device certificate. RFC 9942 labels: `394` receipts, `395` vds (value 1 = RFC9162_SHA256), `396` vdp, `-1` inclusion proofs.
- COSE objects are always tagged (COSE_Sign 98, COSE_Sign1 18): `TaggedCborSerializable::{from_tagged_slice, to_tagged_vec}`, never the untagged forms. *Amended 2026-12-15 (#71):* received objects are parsed with `signed::from_tagged` (Task 4), which bounds their nesting before coset sees them, never `from_tagged_slice`; encoding stays `to_tagged_vec`.
- Every signed object's unprotected header is empty as signed, a COSE_Sign's per-signer headers included; only a transparent statement (a frame or device certificate as evidence) carries receipts and registration time there, and a protected header must be in deterministic order as received.
- Varints in blocks and frames must be in their shortest form (one encoding per object).
- v2 block and chain hashes are full SHA-256 with a domain prefix (`serenlink/v2/block\0`, `serenlink/v2/chain\0`), never the v1 truncated hashes.
- Test seeds are distinct per role (release `[1; 32]`, log `[9; 32]`, identity `[11; 32]`, device `[5; 32]`) so a vector can never verify under the wrong key.
- Header labels are inserted in ascending deterministic-CBOR order (positive labels ascending, then negative labels by ascending magnitude), because coset writes extra labels in insertion order.
- Payload maps: non-negative integer keys; keys below `1000` must be understood (unknown ones are refused), keys from `1000` are optional and ignored when unknown.
- Signatures are checked over the bytes as received; any object whose re-encoding differs from its bytes is refused as `NonCanonical`.
- Deterministic CBOR means RFC 8949 §4.2.1 at every depth: every map's keys strictly ascending in the bytewise order of their encodings, nested maps and maps under ignored keys included. Re-encoding alone does not show it (a decoded map keeps its order as read), and the older RFC 7049 length-first order (cbor2's `canonical=True`) differs from it.
- Ed25519 verification uses `verify_strict`.

---

### Task 1: Dependencies, the `v2` module, refusals and algorithms

**Files:**
- Modify: `crates/sl-proto/Cargo.toml`
- Modify: `Cargo.toml` (dev profile for the slow signature crates)
- Modify: `crates/sl-proto/src/lib.rs`
- Create: `crates/sl-proto/src/v2/mod.rs`, `crates/sl-proto/src/v2/refusal.rs`, `crates/sl-proto/src/v2/alg.rs`
- Test: `crates/sl-proto/tests/v2_alg.rs`

**Interfaces:**
- Produces: `sl_proto::v2::coset` (re-export); `refusal::Refusal` with `code() -> u16`; `alg::{Alg, kid, verify_ed25519, verify_slh_dsa, SLH_DSA_SHA2_128S_PRIVATE}`.

- [ ] **Step 1: Add the dependencies**

In `crates/sl-proto/Cargo.toml`, under `[dependencies]`, add:

```toml
coset = { version = "0.4", default-features = false }
slh-dsa = { version = "0.2", default-features = false }
```

At the end of `Cargo.toml`, add (SLH-DSA is unusably slow unoptimised; tests sign with it):

```toml
[profile.dev.package.slh-dsa]
opt-level = 3

[profile.dev.package.sha2]
opt-level = 3
```

- [ ] **Step 2: Write the failing test**

Create `crates/sl-proto/tests/v2_alg.rs`:

```rust
use ed25519_dalek::{Signer as _, SigningKey};
use sl_proto::v2::alg::{Alg, kid, verify_ed25519};
use sl_proto::v2::coset::{Algorithm, iana};
use sl_proto::v2::refusal::Refusal;

#[test]
fn algorithms_round_trip_through_their_cose_ids() {
    for a in [Alg::Ed25519, Alg::SlhDsaSha2_128s] {
        assert_eq!(Alg::from_cose(&a.to_cose()), Some(a));
    }
}

#[test]
fn the_polymorphic_eddsa_id_is_not_accepted() {
    assert_eq!(Alg::from_cose(&Algorithm::Assigned(iana::Algorithm::EdDSA)), None);
}

#[test]
fn kid_is_16_bytes_and_depends_on_the_parts_and_their_order() {
    let a = kid(&[b"ab", b"c"]);
    assert_eq!(a, kid(&[b"ab", b"c"]));
    assert_ne!(a, kid(&[b"c", b"ab"]));
    assert_eq!(a.len(), 16);
}

#[test]
fn ed25519_verifies_and_refuses_a_changed_signature() {
    let key = SigningKey::from_bytes(&[3; 32]);
    let public = key.verifying_key().to_bytes();
    let mut sig = key.sign(b"m").to_bytes();
    assert!(verify_ed25519(&public, b"m", &sig));
    assert!(!verify_ed25519(&public, b"n", &sig));
    sig[0] ^= 1;
    assert!(!verify_ed25519(&public, b"m", &sig));
}

#[test]
fn refusal_codes_are_stable() {
    assert_eq!(Refusal::Malformed.code(), 1);
    assert_eq!(Refusal::BadSignature.code(), 8);
    assert_eq!(Refusal::WrongDevice.code(), 17);
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn ed25519_verifies_rfc_8032_test_1() {
    // RFC 8032 section 7.1, TEST 1: the empty message.
    let public: [u8; 32] = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").try_into().unwrap();
    let sig = hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    assert!(verify_ed25519(&public, b"", &sig));
    let seed: [u8; 32] = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").try_into().unwrap();
    assert_eq!(SigningKey::from_bytes(&seed).sign(b"").to_bytes().to_vec(), sig);
}
```

- [ ] **Step 3: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_alg'`
Expected: FAIL to compile, "could not find `v2` in `sl_proto`".

- [ ] **Step 4: Write the code**

In `crates/sl-proto/src/lib.rs`, after `pub mod varint;` (or with the other `pub mod` lines, keeping them sorted), add:

```rust
pub mod v2;
```

Create `crates/sl-proto/src/v2/mod.rs`:

```rust
//! Format v2 (`docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`): COSE signed
//! objects with hybrid release keys, block codec v2 and device-signed frames. It lives beside
//! v1 until every consumer has moved; then v1 goes.
pub use coset;

pub mod alg;
pub mod refusal;
```

Create `crates/sl-proto/src/v2/refusal.rs`:

```rust
//! Why a v2 object was refused (spec 7). The codes are stable: a device reports them on the
//! control lane, so a code is never reused or renumbered.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Not the shape the format requires.
    Malformed,
    /// Decodes, but re-encoding does not reproduce the bytes.
    NonCanonical,
    /// Over its size cap.
    TooLarge,
    /// A signed object of another kind.
    WrongContentType,
    /// A `format` version this build does not speak.
    UnsupportedFormat,
    /// A critical header label, or a payload key below 1000, that this build does not know.
    UnknownCritical,
    /// A known key signed with an algorithm this build does not know.
    UnknownAlgorithm,
    BadSignature,
    ThresholdNotMet,
    WrongHardware,
    /// Past its `fresh_until`.
    Stale,
    /// Not newer than what the device already holds.
    NotNewer,
    /// A frame whose blocks do not chain to its stated hashes.
    BrokenChain,
    /// A certificate serial the trust store revokes.
    Revoked,
    /// An identity certificate that does not name the host.
    WrongHost,
    /// A compression or codec this build does not carry.
    Unsupported,
    /// A frame from a device other than its certificate's.
    WrongDevice,
    /// A trust store chain that does not start at the pinned root.
    NotPinned,
}

impl Refusal {
    pub fn code(self) -> u16 {
        match self {
            Refusal::Malformed => 1,
            Refusal::NonCanonical => 2,
            Refusal::TooLarge => 3,
            Refusal::WrongContentType => 4,
            Refusal::UnsupportedFormat => 5,
            Refusal::UnknownCritical => 6,
            Refusal::UnknownAlgorithm => 7,
            Refusal::BadSignature => 8,
            Refusal::ThresholdNotMet => 9,
            Refusal::WrongHardware => 10,
            Refusal::Stale => 11,
            Refusal::NotNewer => 12,
            Refusal::BrokenChain => 13,
            Refusal::Revoked => 14,
            Refusal::WrongHost => 15,
            Refusal::Unsupported => 16,
            Refusal::WrongDevice => 17,
            Refusal::NotPinned => 18,
        }
    }
}
```

Create `crates/sl-proto/src/v2/alg.rs`:

```rust
//! Signature algorithms and key ids (spec 1.3). Ed25519 uses the fully specified COSE id of
//! RFC 9864; SLH-DSA-SHA2-128s has no assigned id yet, so it uses a private-use one until its
//! draft becomes an RFC, and moving to the assigned id is a `format` bump.
use coset::{Algorithm, RegisteredLabelWithPrivate, iana};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub const SLH_DSA_SHA2_128S_PRIVATE: i64 = -65_537;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    Ed25519,
    SlhDsaSha2_128s,
}

impl Alg {
    pub fn to_cose(self) -> Algorithm {
        match self {
            Alg::Ed25519 => RegisteredLabelWithPrivate::Assigned(iana::Algorithm::Ed25519),
            Alg::SlhDsaSha2_128s => RegisteredLabelWithPrivate::PrivateUse(SLH_DSA_SHA2_128S_PRIVATE),
        }
    }

    pub fn from_cose(a: &Algorithm) -> Option<Alg> {
        match a {
            RegisteredLabelWithPrivate::Assigned(iana::Algorithm::Ed25519) => Some(Alg::Ed25519),
            RegisteredLabelWithPrivate::PrivateUse(SLH_DSA_SHA2_128S_PRIVATE) => Some(Alg::SlhDsaSha2_128s),
            _ => None,
        }
    }
}

/// A key's id: the first 16 bytes of SHA-256 over its public parts, in order. Every caller
/// passes fixed-length parts, so concatenation without lengths is unambiguous.
pub fn kid(public_parts: &[&[u8]]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    for part in public_parts {
        hasher.update(part);
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&hasher.finalize()[..16]);
    id
}

pub fn verify_ed25519(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(message, &signature).is_ok()
}

pub fn verify_slh_dsa(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    use slh_dsa::signature::Verifier as _;
    let Ok(key) = slh_dsa::VerifyingKey::<slh_dsa::Sha2_128s>::try_from(&public[..]) else {
        return false;
    };
    let Ok(signature) = slh_dsa::Signature::<slh_dsa::Sha2_128s>::try_from(signature) else {
        return false;
    };
    key.verify(message, &signature).is_ok()
}
```

- [ ] **Step 5: Run the test and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_alg && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 6 tests pass (one is RFC 8032 §7.1 TEST 1, the empty-message vector); the check finishes without errors.

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml Cargo.lock crates/sl-proto/Cargo.toml crates/sl-proto/src/lib.rs crates/sl-proto/src/v2 crates/sl-proto/tests/v2_alg.rs
git commit -m "sl-proto: v2 module with refusal codes, COSE algorithm ids and key ids"
```

---

### Task 2: Deterministic CBOR payloads

**Files:**
- Create: `crates/sl-proto/src/v2/cbor.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod cbor;`)
- Test: `crates/sl-proto/tests/v2_cbor.rs`

**Interfaces:**
- Consumes: `refusal::Refusal`.
- Produces: `cbor::{OPTIONAL_KEYS_FROM, MAX_DEPTH, encode, map, uint, bytes, text, decode, Map, as_u64, as_bytes, as_text, as_array, fixed}`; `Map::{from_value, get, req, u64, bytes, text, array}`; crate-internal `deterministic(&Value) -> Result<(), Refusal>` for Task 4 and `read(&mut &[u8]) -> Result<Value, Refusal>` for Tasks 4 and 12. `Value` is `coset::cbor::value::Value`.

> **Amended 2026-12-15 (#27).** `decode` bounds nesting at `MAX_DEPTH` (16 levels of arrays, maps and tags, the outer map included) with ciborium's `from_reader_with_recursion_limit`, instead of its default of 256, so re-encoding, the order check and `Drop`, which recurse over the decoded value, stay within a small device stack. The deepest payload the format defines is the trust store at 3. The code and tests below include it.

> **Amended 2026-12-15 (#36, from PR #35).** `deterministic` is `pub(crate)`: Task 4's `canonical_protected` runs it over a protected header's bytes as received, since coset writes the labels it does not know in the order it read them. The code below includes it.

> **Amended 2026-12-15 (#71).** The bounded decode is `read`, crate-internal, which every decode of received bytes goes through: payloads here, COSE structures and protected headers (Task 4), inclusion proofs (Task 12). `MAX_DEPTH` bounds those too. The code below includes it.

> **Amended 2026-12-15 (#70).** Spec 1.2 now states the bound `MAX_DEPTH` enforces, as ciborium counts it: each array, map and tag is one level, the outer map counted and map keys included; a bignum (tag 2 or 3 over a byte string of at most 16 bytes) is decoded as an integer and is not a level, while tag 2 or 3 over a longer byte string, or over anything else, is. A deeper payload is in spec 7's refusals, as `Malformed`. The code and tests below are unchanged.

> **Amended 2026-12-16 (#100, owner's decision; folds in #99).** A value under an ignored key is any well-formed and valid CBOR (spec 1.2), as the independent verifier's cbor2 reads it, and ciborium's reader differs on bignums: it keeps a tag 2 or 3 over anything but a byte string as a plain tag, and refuses a negative bignum of 16 bytes whose magnitude is 2^127 or more (past `i128`). So `read` no longer calls ciborium's `from_reader_with_recursion_limit`: it builds the `Value` from ciborium's low-level decoder (`ciborium-ll`, now a direct dependency at ciborium's version) and counts the levels itself, as spec 1.2 states them. It refuses a tag 2 or 3 over anything but a byte string as `Malformed`, at any depth; reads such a negative bignum as a tag over its bytes, which re-encodes to them; and reads every bignum as ciborium reads one of up to 16 bytes, its magnitude without leading zeros, an integer if it fits in 64 bits, so one over 16 bytes with a leading zero is now `NonCanonical` (spec 1.1; ciborium kept its bytes as read, and the verifier already refused it). Everything else reads as before. The tests are `a_negative_bignum_of_16_bytes_is_accepted_whatever_its_magnitude`, `a_bignum_tag_over_anything_but_a_byte_string_is_malformed`, `a_bignum_is_deterministic_only_without_leading_zeros`, and for #99's count `a_bignum_of_up_to_16_bytes_is_an_integer_not_a_level` and `map_keys_and_empty_containers_count` in `v2_cbor.rs` (#99's "tag 2 over a non-byte-string counts" is now `Malformed` at any depth); the property test `read_decodes_as_ciborium_does` in `cbor.rs` checks `read` against ciborium's reader, its bignums mapped through these rules (the one value only `read` accepts being such a negative bignum), and `a_bignum_over_an_indefinite_length_byte_string_is_its_value` reads one split into chunks. Spec 7 lists the bignum refusal. `MAX_DEPTH`'s doc comment states the bignum exception. The code below does not include it; `cbor.rs` in the repository is the reference.

> **Amended 2026-12-18 (#114, owner's decision).** Spec 1.2 narrows what a value under an ignored key may be: well-formed, deterministic CBOR of the generic data model, with no `undefined`, no simple value but false, true and null, tags other than 2 and 3 opaque (their content not checked against the tag), and a NaN only as `f97e00`. `read` refuses `undefined` as `Malformed`, as it already refused the other simple values (ciborium read `undefined` as null, so it was refused only as `NonCanonical`, by re-encoding); `deterministic` refuses a NaN other than the one `f97e00` reads as (`CANONICAL_NAN`) as `NonCanonical`, since ciborium writes a NaN's payload and sign back as read. Tags were already opaque. The tests are `undefined_is_malformed`, `a_simple_value_other_than_false_true_or_null_is_malformed`, `a_tag_other_than_2_or_3_is_opaque` and `a_nan_is_deterministic_only_as_f97e00` in `v2_cbor.rs`; `read_decodes_as_ciborium_does` now expects `read` to refuse an item holding `undefined` (`holds_undefined`). Spec 7 lists the `undefined` and simple value refusal, and the NaN under deterministic encoding. The code below does not include it; `cbor.rs` in the repository is the reference.

> **Amended 2026-12-22 (#146, G2).** The CDDL header comment states #114's rules for extension values (`any`): `undefined` and simple values other than false, true and null refused, a NaN only as `f97e00`, a bignum only over a byte string, any other tag opaque. Comments only; no code changed, and the spec's text (1.2, 7) is unchanged.

> **Amended 2026-12-22 (#140).** `decode` already accepts, under an ignored key, a map whose keys are equal as numbers but distinct as CBOR items (1 and `true`, 0 and `false`, 1 and 1.0), as spec 1.2 says; the test `a_map_of_keys_equal_as_numbers_is_accepted` in `v2_cbor.rs` now holds it to that, with the order and repeat refusals. No code changed; Task 15's verifier follows.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_cbor.rs`:

```rust
use sl_proto::v2::cbor::{self, bytes, decode, map, text, uint};
use sl_proto::v2::refusal::Refusal;

#[test]
fn a_map_round_trips() {
    let b = cbor::encode(&map(vec![
        (2, text("x")),
        (1, uint(7)),
        (3, bytes(&[1, 2])),
    ]));
    let m = decode(&b, 100, &[1, 2, 3]).unwrap();
    assert_eq!(m.u64(1), Ok(7));
    assert_eq!(m.text(2), Ok("x"));
    assert_eq!(m.bytes(3), Ok(&[1u8, 2][..]));
}

#[test]
fn keys_are_written_in_ascending_order() {
    let b = cbor::encode(&map(vec![(2, uint(0)), (1, uint(0))]));
    assert_eq!(b, [0xa2, 0x01, 0x00, 0x02, 0x00]);
}

#[test]
fn a_non_shortest_integer_is_refused() {
    // {1: 5} with 5 written as 0x18 0x05.
    assert_eq!(
        decode(&[0xa1, 0x01, 0x18, 0x05], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn keys_out_of_order_are_refused() {
    assert_eq!(
        decode(&[0xa2, 0x02, 0x00, 0x01, 0x00], 100, &[1, 2]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn an_indefinite_length_map_is_refused() {
    assert_eq!(
        decode(&[0xbf, 0x01, 0x00, 0xff], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn trailing_bytes_are_refused() {
    let mut b = cbor::encode(&map(vec![(1, uint(0))]));
    b.push(0x00);
    assert!(decode(&b, 100, &[1]).is_err());
}

#[test]
fn an_unknown_key_below_1000_is_refused() {
    let b = cbor::encode(&map(vec![(1, uint(0)), (5, uint(0))]));
    assert_eq!(decode(&b, 100, &[1]).err(), Some(Refusal::UnknownCritical));
}

#[test]
fn an_unknown_key_from_1000_is_ignored() {
    let b = cbor::encode(&map(vec![(1, uint(0)), (1000, uint(9))]));
    let m = decode(&b, 100, &[1]).unwrap();
    assert!(m.get(1000).is_none());
    assert_eq!(m.u64(1), Ok(0));
}

#[test]
fn over_the_cap_is_refused() {
    let b = cbor::encode(&map(vec![(1, bytes(&[0; 64]))]));
    assert_eq!(decode(&b, 10, &[1]).err(), Some(Refusal::TooLarge));
}

#[test]
fn a_missing_or_mistyped_field_is_malformed() {
    let b = cbor::encode(&map(vec![(1, text("x"))]));
    let m = decode(&b, 100, &[1, 2]).unwrap();
    assert_eq!(m.u64(1), Err(Refusal::Malformed));
    assert_eq!(m.u64(2), Err(Refusal::Malformed));
}

#[test]
fn a_nested_map_out_of_order_is_refused() {
    // {1: {2: 0, 1: 0}}
    assert_eq!(
        decode(&[0xa1, 0x01, 0xa2, 0x02, 0x00, 0x01, 0x00], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn a_nested_duplicate_key_is_refused() {
    // {1: [{1: 0, 1: 0}]}
    assert_eq!(
        decode(&[0xa1, 0x01, 0x81, 0xa2, 0x01, 0x00, 0x01, 0x00], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
}

#[test]
fn nested_keys_follow_bytewise_order() {
    // {1: {-1: 0, 10: 0}}: 10 (0x0a) sorts before -1 (0x20), so this order is wrong.
    assert_eq!(
        decode(&[0xa1, 0x01, 0xa2, 0x20, 0x00, 0x0a, 0x00], 100, &[1]).err(),
        Some(Refusal::NonCanonical)
    );
    // {1: {10: 0, -1: 0}} is the deterministic order.
    assert!(decode(&[0xa1, 0x01, 0xa2, 0x0a, 0x00, 0x20, 0x00], 100, &[1]).is_ok());
}

#[test]
fn a_map_under_an_ignored_key_is_still_checked() {
    // {1000: {2: 0, 1: 0}}
    assert_eq!(
        decode(
            &[0xa1, 0x19, 0x03, 0xe8, 0xa2, 0x02, 0x00, 0x01, 0x00],
            100,
            &[]
        )
        .err(),
        Some(Refusal::NonCanonical)
    );
}

/// `{1000: x}` with `x` built from `depth - 1` nested containers of the given header byte
/// (one-element array `0x81`, one-entry map `{0: …}` `0xa1 0x00`, or tag 6 `0xc6`) around 0:
/// `depth` levels of nesting in all, the outer map included.
fn nested(depth: usize, open: &[u8]) -> Vec<u8> {
    let mut b = vec![0xa1, 0x19, 0x03, 0xe8];
    for _ in 1..depth {
        b.extend_from_slice(open);
    }
    b.push(0x00);
    b
}

#[test]
fn nesting_up_to_the_limit_is_accepted() {
    for open in [&[0x81][..], &[0xa1, 0x00], &[0xc6]] {
        assert!(
            decode(&nested(cbor::MAX_DEPTH, open), 1000, &[]).is_ok(),
            "{open:02x?}"
        );
    }
}

#[test]
fn nesting_beyond_the_limit_is_malformed() {
    for open in [&[0x81][..], &[0xa1, 0x00], &[0xc6]] {
        assert_eq!(
            decode(&nested(cbor::MAX_DEPTH + 1, open), 1000, &[]).err(),
            Some(Refusal::Malformed),
            "{open:02x?}"
        );
    }
}

#[test]
fn hostile_nesting_is_refused_without_recursing_through_it() {
    // 100,000 levels: far past any stack, refused at the limit.
    let b = nested(100_000, &[0x81]);
    assert_eq!(decode(&b, b.len(), &[]).err(), Some(Refusal::Malformed));
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_cbor'`
Expected: FAIL to compile, "could not find `cbor` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod cbor;` to `crates/sl-proto/src/v2/mod.rs` (keep the list sorted).

Create `crates/sl-proto/src/v2/cbor.rs`:

```rust
//! Deterministic CBOR for signed payloads (spec 1.1): maps with non-negative integer keys in
//! ascending order, definite lengths and shortest integer forms, the core deterministic
//! encoding of RFC 8949 §4.2.1 as RFC 9052 applies it. A payload is accepted only if
//! re-encoding it reproduces its bytes. Keys below `OPTIONAL_KEYS_FROM` must be understood;
//! unknown keys from it on are ignored, so an optional field can be added without a format
//! bump.
//!
//! Nesting is bounded by [`MAX_DEPTH`] while decoding, before anything else recurses over the
//! value (re-encoding, the order check, `Drop`), so a hostile payload cannot exhaust a small
//! device stack. Every decode of received bytes goes through [`read`], which sets the bound:
//! payloads here, COSE structures and protected headers in `signed`, inclusion proofs in
//! `receipt`. ciborium's own default is 256 levels, and each of its `from_reader*` calls also
//! puts a fixed 4 KiB scratch buffer on the stack.
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use coset::cbor::value::Value;

use super::refusal::Refusal;

pub const OPTIONAL_KEYS_FROM: u64 = 1000;

/// The deepest nesting of arrays, maps and tags a payload may have, its outer map counted as
/// one. The deepest payload the format defines (the trust store: map, array, map) has 3; the
/// rest is room for optional fields from [`OPTIONAL_KEYS_FROM`]. Deeper is `Malformed`. The
/// same bound holds for a whole COSE structure, its tag counted as one (the deepest the format
/// defines, a COSE_Sign's per-signer unprotected header, is at 5), for each protected header
/// and for an inclusion proof.
pub const MAX_DEPTH: usize = 16;

pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    coset::cbor::ser::into_writer(value, &mut out).expect("CBOR into a Vec cannot fail");
    out
}

/// A map value with its keys in ascending order. Keys must be distinct.
pub fn map(mut fields: Vec<(u64, Value)>) -> Value {
    fields.sort_by_key(|(k, _)| *k);
    debug_assert!(
        fields.windows(2).all(|w| w[0].0 < w[1].0),
        "duplicate map key"
    );
    Value::Map(
        fields
            .into_iter()
            .map(|(k, v)| (Value::Integer(k.into()), v))
            .collect(),
    )
}

pub fn uint(v: u64) -> Value {
    Value::Integer(v.into())
}

pub fn bytes(v: &[u8]) -> Value {
    Value::Bytes(v.to_vec())
}

pub fn text(v: &str) -> Value {
    Value::Text(String::from(v))
}

/// A decoded payload map: the known keys only.
pub struct Map(BTreeMap<u64, Value>);

/// Decode a payload of at most `cap` bytes whose known keys are `known`.
pub fn decode(bytes: &[u8], cap: usize, known: &[u64]) -> Result<Map, Refusal> {
    if bytes.len() > cap {
        return Err(Refusal::TooLarge);
    }
    let value = read(&mut &bytes[..])?;
    if encode(&value) != bytes {
        return Err(Refusal::NonCanonical);
    }
    deterministic(&value)?;
    Map::from_value(value, known)
}

/// Read one CBOR item from the front of `bytes`, nested at most [`MAX_DEPTH`] deep, and leave
/// the rest in `bytes`: deeper is `Malformed`, refused before anything recurses over it.
pub(crate) fn read(bytes: &mut &[u8]) -> Result<Value, Refusal> {
    coset::cbor::de::from_reader_with_recursion_limit(bytes, MAX_DEPTH)
        .map_err(|_| Refusal::Malformed)
}

/// Re-encoding reproduces lengths and integer forms, but not map key order: a `Value::Map`
/// keeps its entries as read. So every map, at any depth and under any key (ignored ones
/// included), must have strictly ascending keys in the bytewise order of their encodings
/// (RFC 8949 §4.2.1), which also rules out duplicates.
pub(crate) fn deterministic(value: &Value) -> Result<(), Refusal> {
    match value {
        Value::Map(entries) => {
            let mut prev: Option<Vec<u8>> = None;
            for (k, v) in entries {
                let key = encode(k);
                if prev.as_ref().is_some_and(|p| key <= *p) {
                    return Err(Refusal::NonCanonical);
                }
                deterministic(k)?;
                deterministic(v)?;
                prev = Some(key);
            }
            Ok(())
        }
        Value::Array(items) => items.iter().try_for_each(deterministic),
        Value::Tag(_, inner) => deterministic(inner),
        _ => Ok(()),
    }
}

impl Map {
    /// A map nested in an already-checked payload.
    pub fn from_value(value: Value, known: &[u64]) -> Result<Map, Refusal> {
        let Value::Map(entries) = value else {
            return Err(Refusal::Malformed);
        };
        let mut out = BTreeMap::new();
        let mut prev: Option<u64> = None;
        for (k, v) in entries {
            let key = as_u64(&k)?;
            if prev.is_some_and(|p| key <= p) {
                return Err(Refusal::NonCanonical);
            }
            prev = Some(key);
            if known.contains(&key) {
                out.insert(key, v);
            } else if key < OPTIONAL_KEYS_FROM {
                return Err(Refusal::UnknownCritical);
            }
        }
        Ok(Map(out))
    }

    pub fn get(&self, key: u64) -> Option<&Value> {
        self.0.get(&key)
    }

    pub fn req(&self, key: u64) -> Result<&Value, Refusal> {
        self.get(key).ok_or(Refusal::Malformed)
    }

    pub fn u64(&self, key: u64) -> Result<u64, Refusal> {
        as_u64(self.req(key)?)
    }

    pub fn bytes(&self, key: u64) -> Result<&[u8], Refusal> {
        as_bytes(self.req(key)?)
    }

    pub fn text(&self, key: u64) -> Result<&str, Refusal> {
        as_text(self.req(key)?)
    }

    pub fn array(&self, key: u64) -> Result<&[Value], Refusal> {
        as_array(self.req(key)?)
    }
}

pub fn as_u64(v: &Value) -> Result<u64, Refusal> {
    match v {
        Value::Integer(i) => u64::try_from(*i).map_err(|_| Refusal::Malformed),
        _ => Err(Refusal::Malformed),
    }
}

pub fn as_bytes(v: &Value) -> Result<&[u8], Refusal> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(Refusal::Malformed),
    }
}

pub fn as_text(v: &Value) -> Result<&str, Refusal> {
    match v {
        Value::Text(t) => Ok(t),
        _ => Err(Refusal::Malformed),
    }
}

pub fn as_array(v: &Value) -> Result<&[Value], Refusal> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(Refusal::Malformed),
    }
}

pub fn fixed<const N: usize>(v: &[u8]) -> Result<[u8; N], Refusal> {
    v.try_into().map_err(|_| Refusal::Malformed)
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_cbor && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 14 tests pass; check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/v2_cbor.rs
git commit -m "sl-proto: deterministic CBOR payloads; payload keys below 1000 must be understood"
```

---

### Task 3: Hybrid release keys

**Files:**
- Create: `crates/sl-proto/src/v2/release.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod release;`)
- Create: `crates/sl-proto/tests/common/mod.rs`
- Test: `crates/sl-proto/tests/v2_release.rs`

**Interfaces:**
- Consumes: `alg::{Alg, kid, verify_ed25519, verify_slh_dsa}`.
- Produces: `release::{Roles, ReleaseKey, ReleaseSecret}`; `Roles::{TRUST, FIRMWARE, TABLES, CONFIG, IDENTITY, LOG, ALL}` (`ALL` is the five release roles, not `LOG`), `Roles::contains(self, Roles) -> bool`; `ReleaseKey { ed25519: [u8; 32], slh_dsa: [u8; 32], roles: Roles, valid_from_ms: u64, valid_until_ms: Option<u64> }` (the window bounds a log key's checkpoints; release keys use 0 / `None`), `ReleaseKey::kid(&self) -> [u8; 16]`, `ReleaseKey::verify(&self, Alg, &[u8], &[u8]) -> bool`, `with_window(self, u64, Option<u64>) -> Self`, `valid_at(&self, u64) -> bool`; `ReleaseSecret::from_seeds(&[u8; 32], &[u8; 48]) -> Self`, `public(&self, Roles) -> ReleaseKey`, `kid(&self) -> [u8; 16]`, `sign(&self, Alg, &[u8]) -> Vec<u8>`. Test helper `common::secret(u8) -> ReleaseSecret`.

- [ ] **Step 1: Write the test helper and the failing test**

Create `crates/sl-proto/tests/common/mod.rs`:

```rust
#![allow(dead_code)]
use sl_proto::v2::release::ReleaseSecret;

/// A release key from fixed seeds, distinct per `n`.
pub fn secret(n: u8) -> ReleaseSecret {
    ReleaseSecret::from_seeds(&[n; 32], &[n.wrapping_add(100); 48])
}
```

Create `crates/sl-proto/tests/v2_release.rs`:

```rust
mod common;

use common::secret;
use sl_proto::v2::alg::Alg;
use sl_proto::v2::release::Roles;

#[test]
fn both_halves_verify_and_refuse_another_message() {
    let s = secret(1);
    let k = s.public(Roles::ALL);
    for alg in [Alg::Ed25519, Alg::SlhDsaSha2_128s] {
        let sig = s.sign(alg, b"m");
        assert!(k.verify(alg, b"m", &sig));
        assert!(!k.verify(alg, b"n", &sig));
    }
}

#[test]
fn signature_sizes_match_rfc_8032_and_fips_205() {
    let s = secret(1);
    assert_eq!(s.sign(Alg::Ed25519, b"m").len(), 64);
    assert_eq!(s.sign(Alg::SlhDsaSha2_128s, b"m").len(), 7856);
}

#[test]
fn a_half_does_not_verify_under_the_other_algorithm() {
    let s = secret(1);
    let k = s.public(Roles::ALL);
    assert!(!k.verify(Alg::SlhDsaSha2_128s, b"m", &s.sign(Alg::Ed25519, b"m")));
    assert!(!k.verify(Alg::Ed25519, b"m", &s.sign(Alg::SlhDsaSha2_128s, b"m")));
}

#[test]
fn the_same_seeds_give_the_same_key() {
    assert_eq!(secret(1).public(Roles::ALL), secret(1).public(Roles::ALL));
    assert_eq!(secret(1).kid(), secret(1).public(Roles::TRUST).kid());
    assert_ne!(secret(1).kid(), secret(2).kid());
}

#[test]
fn roles_contain_their_members_only() {
    assert!(Roles::ALL.contains(Roles::FIRMWARE));
    assert!(!Roles::TRUST.contains(Roles::FIRMWARE));
    assert!(!Roles::ALL.contains(Roles::LOG));
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_release'`
Expected: FAIL to compile, "could not find `release` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod release;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/release.rs`:

```rust
//! Release keys (spec 1.3–1.4, ADR 0002): each is a pair, Ed25519 and SLH-DSA-SHA2-128s, and
//! counts towards a threshold only when both of its signatures verify, so a break of either
//! algorithm alone forges nothing. Roles say what a key may sign; today one key holds all of
//! them (ADR 0003).
use alloc::vec::Vec;

use ed25519_dalek::{Signer as _, SigningKey};
use slh_dsa::Sha2_128s;
use slh_dsa::signature::{Keypair as _, Signer as _};

use super::alg::{self, Alg};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roles(pub u8);

impl Roles {
    pub const TRUST: Roles = Roles(1 << 0);
    pub const FIRMWARE: Roles = Roles(1 << 1);
    pub const TABLES: Roles = Roles(1 << 2);
    pub const CONFIG: Roles = Roles(1 << 3);
    pub const IDENTITY: Roles = Roles(1 << 4);
    /// The online log key (spec 3.5). A key holding it holds no other role.
    pub const LOG: Roles = Roles(1 << 5);
    /// Every release role; never `LOG`.
    pub const ALL: Roles = Roles(0b1_1111);

    pub fn contains(self, other: Roles) -> bool {
        self.0 & other.0 == other.0
    }
}

/// A release key's public half, as a trust store carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseKey {
    pub ed25519: [u8; 32],
    pub slh_dsa: [u8; 32],
    pub roles: Roles,
    /// When the key may sign, in UTC ms. Used for log keys (spec 3.5): a checkpoint dated
    /// outside its key's window is refused, so a retired or compromised log key forges nothing
    /// new while honest receipts from its window still verify.
    pub valid_from_ms: u64,
    pub valid_until_ms: Option<u64>,
}

impl ReleaseKey {
    /// Over the pair, so both halves of one key carry the same `kid`.
    pub fn kid(&self) -> [u8; 16] {
        alg::kid(&[&self.ed25519[..], &self.slh_dsa[..]])
    }

    pub fn verify(&self, alg: Alg, message: &[u8], signature: &[u8]) -> bool {
        match alg {
            Alg::Ed25519 => alg::verify_ed25519(&self.ed25519, message, signature),
            Alg::SlhDsaSha2_128s => alg::verify_slh_dsa(&self.slh_dsa, message, signature),
        }
    }

    pub fn with_window(mut self, from_ms: u64, until_ms: Option<u64>) -> Self {
        self.valid_from_ms = from_ms;
        self.valid_until_ms = until_ms;
        self
    }

    pub fn valid_at(&self, utc_ms: u64) -> bool {
        utc_ms >= self.valid_from_ms && self.valid_until_ms.is_none_or(|until| utc_ms <= until)
    }
}

/// A release key's private half. Used only by the offline ceremony and by tests.
pub struct ReleaseSecret {
    ed25519: SigningKey,
    slh_dsa: slh_dsa::SigningKey<Sha2_128s>,
}

impl ReleaseSecret {
    /// From the ceremony's seeds: 32 bytes for Ed25519; 48 for SLH-DSA, being its `sk_seed`,
    /// `sk_prf` and `pk_seed` of 16 bytes each (FIPS 205 key generation).
    pub fn from_seeds(ed25519_seed: &[u8; 32], slh_dsa_seed: &[u8; 48]) -> Self {
        Self {
            ed25519: SigningKey::from_bytes(ed25519_seed),
            slh_dsa: slh_dsa::SigningKey::slh_keygen_internal(
                &slh_dsa_seed[..16],
                &slh_dsa_seed[16..32],
                &slh_dsa_seed[32..],
            ),
        }
    }

    pub fn public(&self, roles: Roles) -> ReleaseKey {
        let mut slh_dsa = [0u8; 32];
        slh_dsa.copy_from_slice(self.slh_dsa.verifying_key().to_bytes().as_slice());
        ReleaseKey {
            ed25519: self.ed25519.verifying_key().to_bytes(),
            slh_dsa,
            roles,
            valid_from_ms: 0,
            valid_until_ms: None,
        }
    }

    pub fn kid(&self) -> [u8; 16] {
        self.public(Roles(0)).kid()
    }

    pub fn sign(&self, alg: Alg, message: &[u8]) -> Vec<u8> {
        match alg {
            Alg::Ed25519 => self.ed25519.sign(message).to_bytes().to_vec(),
            Alg::SlhDsaSha2_128s => self.slh_dsa.sign(message).to_bytes().as_slice().to_vec(),
        }
    }
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_release && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 5 tests pass; check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/common crates/sl-proto/tests/v2_release.rs
git commit -m "sl-proto: hybrid release keys, Ed25519 + SLH-DSA-SHA2-128s"
```

---

### Task 4: The COSE envelope

**Files:**
- Create: `crates/sl-proto/src/v2/signed.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod signed;`)
- Test: `crates/sl-proto/tests/v2_signed.rs`

**Interfaces:**
- Consumes: `alg`, `release::{ReleaseKey, ReleaseSecret, Roles}`, `refusal::Refusal`, `crate::auth::Signer` (`sign(&self, &[u8]) -> [u8; 64]`, `public_key(&self) -> [u8; 32]`).
- Produces: `signed::{FORMAT, FORMAT_LABEL, Kind, seal_multi, payload_unverified, open_multi, seal_one, open_one}`, and crate-internal `body_header(Kind) -> HeaderBuilder`, `check_body(&Header, Kind, extra_crit: &[i64], extra: &[i64]) -> Result<(), Refusal>`, `canonical(&T, &[u8])`, `canonical_protected(&ProtectedHeader)` (a protected header must re-encode to its bytes as received, its keys in deterministic order) and `from_tagged<T: TaggedCborSerializable>(&[u8]) -> Result<T, Refusal>` (the only way an object is parsed) for Task 12:
  - `seal_multi(Kind, Vec<u8>, &[&ReleaseSecret]) -> Vec<u8>`
  - `payload_unverified(&[u8], Kind, usize) -> Result<Vec<u8>, Refusal>`
  - `open_multi(&[u8], Kind, usize, &[ReleaseKey], Roles, usize) -> Result<Vec<u8>, Refusal>`
  - `seal_one(Kind, Vec<u8>, &dyn Signer) -> Vec<u8>`
  - `open_one(&[u8], Kind, usize, &[u8; 32]) -> Result<Vec<u8>, Refusal>`

> **Amended 2026-12-15 (#61, owner's decision on #15 Q4 and #36 answers 1–2).** A body's protected header holds only the labels spec 1.2 lists for its kind, every kind alike. `check_body` takes `extra`, the kind's further non-critical labels (a receipt's `vds`), and refuses a `crit` list that repeats a label or is not in deterministic order (encoded labels strictly ascending) as `NonCanonical`, before checking the labels are known; then, after `format`, any other body label as `Malformed`: `alg` and `kid` only on a COSE_Sign1 body (device certificate, frame, receipt), nothing else on any. The code below includes it; the tests are `a_body_crit_repeated_or_out_of_order_is_refused` and `a_body_label_its_kind_does_not_list_is_refused` in `v2_signed.rs` in the repository.

> **Amended 2026-12-15 (#36, the owner's decisions on #6, landed in PR #35).** Each object has one encoding (spec 1.2). `canonical_protected` also runs Task 2's `cbor::deterministic` (now `pub(crate)`) over a protected header's bytes as received, since coset writes the labels it does not know (`rest`) in the order it read them. Every signer's header, a key the verifier does not know included, holds exactly a known `alg` and a 16-byte `kid`: `crit` is `UnknownCritical`, a missing or unknown `alg` `UnknownAlgorithm`, anything else `Malformed`. A COSE_Sign's signatures are strictly ascending by `kid` (bytewise), then by `alg` in the bytewise order of its CBOR label (Ed25519 before SLH-DSA), so another order or a repeat is `NonCanonical`; `seal_multi` sorts its signers by `kid` and drops repeats. The code below includes it; the tests are `a_protected_header_with_extra_labels_out_of_order_is_refused`, `a_signer_header_carries_only_alg_and_kid`, `an_unknown_signer_is_checked_before_it_is_ignored`, `signatures_must_be_in_kid_then_alg_order` and `a_repeated_signature_is_refused` in `v2_signed.rs` in the repository.

> **Amended 2026-12-15 (#71).** coset parses with ciborium's default limit of 256 levels, then decodes each protected header on its own, and a counter signature's (label 7) in turn, one fresh decode per level: a chain of counter signatures nested in one another's header bytes overflows the stack. Every object is parsed with `from_tagged` instead of `from_tagged_slice`: it reads the object with `cbor::read` (bound `MAX_DEPTH`, the tag counted as one), then each protected header in it the same way, refuses a counter signature in any header as `Malformed` (no object of this format carries one, spec 1.2), and only then hands the value to coset. `canonical_protected` reads with `cbor::read` too, before its key-order check (`cbor::deterministic`, crate-internal from Task 2). The code below includes it; the tests are `a_cose_object_nested_beyond_the_bound_is_malformed`, `a_protected_header_nested_beyond_the_bound_is_malformed`, `a_counter_signature_is_refused_before_coset_recurses_into_it` and `a_counter_signature_in_a_signer_header_is_refused` in `v2_signed.rs` in the repository, with their helpers in `tests/common/mod.rs`.

> **Amended 2026-12-16 (#90).** A COSE_Sign has one or more signers (spec 1.1; RFC 9052 §4.1 makes `signatures` `[+ COSE_Signature]`), but coset decodes an empty `signatures` array, and `parse_multi` did not check: `payload_unverified` returned the payload of an object no one signed, and `open_multi` refused it only on the threshold. `parse_multi` now refuses an empty array as `Malformed`, beside its other checks of the object's shape (a non-empty unprotected header, a detached payload), so every caller refuses it the same way: `payload_unverified`, `open_multi` at any threshold, and through them `TrustStore::{open_baseline, open_pinned, accept_successor}`, `Manifest::open` and `IdentityCert::open`. The Python verifier (Task 15) already refuses it. The code below includes it; the tests are `a_cose_sign_with_no_signatures_is_malformed` and `every_cose_sign_object_with_no_signatures_is_malformed` in `v2_signed.rs` in the repository.

> **Amended 2026-12-17 (#111, owner's decision).** The encoder refuses what every reader refuses (#90): `seal_multi` returns `Result<Vec<u8>, Refusal>` and refuses an empty signer list as `Malformed` before signing anything, without panicking, instead of writing a COSE_Sign with no signatures. The `sign` of `TrustStore`, `Manifest` and `IdentityCert` (Tasks 5–7) return its result, and their callers in the repository's tests unwrap it; the listings in Tasks 4–7, 10, 12 and 13 do not. The committed vectors' bytes are unchanged. The code below does not include it; `signed.rs` in the repository is the reference, and the test is `sealing_with_no_signers_is_refused` in `v2_signed.rs`.

> **Amended 2026-12-22 (#144, G1).** `format` is checked before the content type, `crit` and every other label of the body's header, as spec 1.2 says; before, `check_body` reached it after the content type and `crit`, so a format-3 object with a new critical label was `UnknownCritical`. The check moved from `check_body` to `from_tagged`, on the header as read by `cbor::read`, because coset itself refuses labels it does not know (an unassigned `crit` label or `alg`, an empty `crit`), as `Malformed`. An integer other than 2 is `UnsupportedFormat`; a missing `format`, or one that is not an integer, is `Malformed`. Only the object's encoding comes first: a header or object not in its one encoding is `NonCanonical`. The code below does not include it; `signed.rs` in the repository is the reference, and the tests are `another_format_is_refused_before_anything_else_in_the_header` in `v2_signed.rs` and the format-3 checkpoint in `a_checkpoint_header_holds_only_its_labels_with_crit_in_order` in `v2_evidence.rs`.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_signed.rs`:

```rust
mod common;

use common::secret;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::v2::alg::Alg;
use sl_proto::v2::coset::cbor::value::Value;
use sl_proto::v2::coset::{CoseSign, CoseSign1, Header, Label, RegisteredLabelWithPrivate, TaggedCborSerializable};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::Roles;
use sl_proto::v2::signed::{FORMAT_LABEL, Kind, open_multi, open_one, seal_multi, seal_one};

const CAP: usize = 64 * 1024;

fn reheader(bytes: &[u8], edit: impl FnOnce(&mut Header)) -> Vec<u8> {
    let mut s = CoseSign::from_tagged_slice(bytes).unwrap();
    edit(&mut s.protected.header);
    s.protected.original_data = None;
    s.to_tagged_vec().unwrap()
}

fn keep_only(bytes: &[u8], alg: Alg) -> Vec<u8> {
    let mut s = CoseSign::from_tagged_slice(bytes).unwrap();
    s.signatures
        .retain(|sig| sig.protected.header.alg.as_ref().and_then(Alg::from_cose) == Some(alg));
    s.to_tagged_vec().unwrap()
}

#[test]
fn one_release_key_meets_threshold_one() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"payload".to_vec(), &[&s]);
    let keys = [s.public(Roles::ALL)];
    assert_eq!(open_multi(&b, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1), Ok(b"payload".to_vec()));
}

#[test]
fn threshold_two_needs_two_distinct_keys() {
    let (a, b) = (secret(1), secret(2));
    let keys = [a.public(Roles::ALL), b.public(Roles::ALL)];
    let one = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a]);
    assert_eq!(open_multi(&one, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2), Err(Refusal::ThresholdNotMet));
    let twice = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &a]);
    assert_eq!(open_multi(&twice, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2), Err(Refusal::ThresholdNotMet));
    let two = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &b]);
    assert!(open_multi(&two, Kind::TrustStore, CAP, &keys, Roles::TRUST, 2).is_ok());
}

#[test]
fn a_key_without_the_role_does_not_count() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    let keys = [s.public(Roles::FIRMWARE)];
    assert_eq!(open_multi(&b, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1), Err(Refusal::ThresholdNotMet));
}

#[test]
fn an_unknown_signer_is_ignored() {
    let (a, c) = (secret(1), secret(3));
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&a, &c]);
    assert!(open_multi(&b, Kind::TrustStore, CAP, &[a.public(Roles::ALL)], Roles::TRUST, 1).is_ok());
}

#[test]
fn either_half_alone_is_not_enough() {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    for alg in [Alg::Ed25519, Alg::SlhDsaSha2_128s] {
        let half = keep_only(&b, alg);
        assert_eq!(open_multi(&half, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1), Err(Refusal::ThresholdNotMet));
    }
}

#[test]
fn the_wrong_kind_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    let keys = [s.public(Roles::ALL)];
    assert_eq!(open_multi(&b, Kind::ReleaseManifest, CAP, &keys, Roles::TRUST, 1), Err(Refusal::WrongContentType));
}

#[test]
fn an_unknown_critical_label_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    let b = reheader(&b, |h| h.crit.push(RegisteredLabelWithPrivate::PrivateUse(-65_600)));
    assert_eq!(open_multi(&b, Kind::TrustStore, CAP, &[s.public(Roles::ALL)], Roles::TRUST, 1), Err(Refusal::UnknownCritical));
}

#[test]
fn another_format_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    let b = reheader(&b, |h| {
        for (label, value) in h.rest.iter_mut() {
            if *label == Label::Int(FORMAT_LABEL) {
                *value = Value::Integer(3.into());
            }
        }
    });
    assert_eq!(open_multi(&b, Kind::TrustStore, CAP, &[s.public(Roles::ALL)], Roles::TRUST, 1), Err(Refusal::UnsupportedFormat));
}

#[test]
fn over_the_cap_is_refused() {
    let s = secret(1);
    let b = seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s]);
    assert_eq!(open_multi(&b, Kind::TrustStore, 100, &[s.public(Roles::ALL)], Roles::TRUST, 1), Err(Refusal::TooLarge));
}

#[test]
fn every_single_byte_change_is_refused() {
    let s = secret(1);
    let keys = [s.public(Roles::ALL)];
    let b = seal_multi(Kind::TrustStore, b"payload".to_vec(), &[&s]);
    for i in 0..b.len() {
        let mut m = b.clone();
        m[i] ^= 0x01;
        assert!(open_multi(&m, Kind::TrustStore, CAP, &keys, Roles::TRUST, 1).is_err(), "byte {i}");
    }
}

#[test]
fn sign1_round_trips_and_refuses_another_key() {
    let device = KeySigner::from_seed([5; 32]);
    let b = seal_one(Kind::Frame, b"f".to_vec(), &device);
    assert_eq!(open_one(&b, Kind::Frame, CAP, &device.public_key()), Ok(b"f".to_vec()));
    let other = KeySigner::from_seed([6; 32]);
    assert_eq!(open_one(&b, Kind::Frame, CAP, &other.public_key()), Err(Refusal::BadSignature));
    assert_eq!(open_one(&b, Kind::DeviceCert, CAP, &device.public_key()), Err(Refusal::WrongContentType));
}

#[test]
fn a_non_empty_unprotected_header_is_refused() {
    let s = secret(1);
    let mut multi = CoseSign::from_tagged_slice(&seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s])).unwrap();
    multi.unprotected.rest.push((Label::Int(7), Value::Integer(1.into())));
    let b = multi.to_tagged_vec().unwrap();
    assert_eq!(open_multi(&b, Kind::TrustStore, CAP, &[s.public(Roles::ALL)], Roles::TRUST, 1), Err(Refusal::Malformed));

    let device = KeySigner::from_seed([5; 32]);
    let mut one = CoseSign1::from_tagged_slice(&seal_one(Kind::Frame, b"f".to_vec(), &device)).unwrap();
    one.unprotected.rest.push((Label::Int(7), Value::Integer(1.into())));
    let b = one.to_tagged_vec().unwrap();
    assert_eq!(open_one(&b, Kind::Frame, CAP, &device.public_key()), Err(Refusal::Malformed));
}

#[test]
fn a_per_signer_unprotected_label_is_refused() {
    let s = secret(1);
    let mut multi = CoseSign::from_tagged_slice(&seal_multi(Kind::TrustStore, b"p".to_vec(), &[&s])).unwrap();
    multi.signatures[0].unprotected.rest.push((Label::Int(7), Value::Integer(1.into())));
    let b = multi.to_tagged_vec().unwrap();
    assert_eq!(open_multi(&b, Kind::TrustStore, CAP, &[s.public(Roles::ALL)], Roles::TRUST, 1), Err(Refusal::Malformed));
}

#[test]
fn a_protected_header_in_another_key_order_is_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let mut one = CoseSign1::from_tagged_slice(&seal_one(Kind::Frame, b"f".to_vec(), &device)).unwrap();
    let original = one.protected.original_data.clone().unwrap();
    let Value::Map(mut entries) = sl_proto::v2::coset::cbor::de::from_reader::<Value, _>(&original[..]).unwrap() else {
        panic!("protected header is not a map")
    };
    entries.reverse();
    let mut reordered = Vec::new();
    sl_proto::v2::coset::cbor::ser::into_writer(&Value::Map(entries), &mut reordered).unwrap();
    one.protected.original_data = Some(reordered);
    let b = one.to_tagged_vec().unwrap();
    assert_eq!(open_one(&b, Kind::Frame, CAP, &device.public_key()), Err(Refusal::NonCanonical));
}

#[test]
fn sign1_every_single_byte_change_is_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let b = seal_one(Kind::Frame, b"frame".to_vec(), &device);
    for i in 0..b.len() {
        let mut m = b.clone();
        m[i] ^= 0x01;
        assert!(open_one(&m, Kind::Frame, CAP, &device.public_key()).is_err(), "byte {i}");
    }
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_signed'`
Expected: FAIL to compile, "could not find `signed` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod signed;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/signed.rs`:

```rust
//! The COSE envelope of every signed object (spec 1.1–1.4). Objects a release key signs are
//! COSE_Sign, one signature per half of each release key; device certificates and frames are
//! COSE_Sign1 under an Ed25519 key, all tagged (98 and 18) as RFC 9942 and RFC 9943 expect of
//! receipts and transparent statements. The body's protected header carries the content type, a
//! `format` version and the `crit` list; a verifier refuses any critical label it does not
//! know. Signatures are checked over the bytes as received: an object whose re-encoding
//! differs is refused, so nothing is ever re-encoded before verifying.
//!
//! Each object has exactly one encoding. Every protected header is in deterministic CBOR order.
//! The header of each signer of a COSE_Sign holds exactly a known `alg` and a 16-byte `kid`,
//! whether or not the verifier knows the key. The signatures are in strictly ascending order
//! by `kid` (bytewise), then by `alg` in the bytewise order of its CBOR label (Ed25519, −19,
//! before SLH-DSA, −65 537). So nobody can reorder or repeat a signature without being refused.
//! The body's header holds only the labels spec 1.2 lists for its kind, every kind alike, and
//! its `crit` list is in deterministic order with no label twice.
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use coset::{
    AsCborValue, CborSerializable, CoseSign, CoseSign1, CoseSign1Builder, CoseSignBuilder, CoseSignatureBuilder, Header,
    HeaderBuilder, Label, ProtectedHeader, RegisteredLabel, RegisteredLabelWithPrivate, TaggedCborSerializable,
};

use super::alg::{self, Alg};
use super::cbor;
use super::refusal::Refusal;
use super::release::{ReleaseKey, ReleaseSecret, Roles};
use crate::auth::Signer;

pub const FORMAT: u64 = 2;
pub const FORMAT_LABEL: i64 = -65_538;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    TrustStore,
    ReleaseManifest,
    IdentityCert,
    DeviceCert,
    Frame,
    Receipt,
}

impl Kind {
    pub fn content_type(self) -> &'static str {
        match self {
            Kind::TrustStore => "application/x.serenlink.trust-store+cbor",
            Kind::ReleaseManifest => "application/x.serenlink.release-manifest+cbor",
            Kind::IdentityCert => "application/x.serenlink.identity-cert+cbor",
            Kind::DeviceCert => "application/x.serenlink.device-cert+cbor",
            Kind::Frame => "application/x.serenlink.frame+cbor",
            Kind::Receipt => "application/x.serenlink.receipt+cbor",
        }
    }
}

pub(crate) fn body_header(kind: Kind) -> HeaderBuilder {
    HeaderBuilder::new()
        .content_type(String::from(kind.content_type()))
        .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(FORMAT_LABEL))
        .value(FORMAT_LABEL, Value::Integer(FORMAT.into()))
}

/// Check the body's protected header: the content type, `crit`, `format`, and nothing the
/// kind does not list (spec 1.2). `crit` is `format` and `extra_crit`, the further private
/// labels this kind marks critical (receipts: tree size and time), each once and in
/// deterministic order. `extra` are the kind's further non-critical labels (receipts: `vds`).
/// A COSE_Sign1 body also holds its one signer's `alg` and `kid`; a COSE_Sign body does not.
pub(crate) fn check_body(
    h: &Header,
    kind: Kind,
    extra_crit: &[i64],
    extra: &[i64],
) -> Result<(), Refusal> {
    match &h.content_type {
        Some(RegisteredLabel::Text(t)) if t == kind.content_type() => {}
        _ => return Err(Refusal::WrongContentType),
    }
    let mut prev: Option<Vec<u8>> = None;
    for c in &h.crit {
        let label = cbor::encode(&c.clone().to_cbor_value().map_err(|_| Refusal::Malformed)?);
        if prev.as_ref().is_some_and(|p| label <= *p) {
            return Err(Refusal::NonCanonical);
        }
        prev = Some(label);
    }
    let known = |c: &RegisteredLabelWithPrivate<coset::iana::HeaderParameter>| match c {
        RegisteredLabelWithPrivate::PrivateUse(l) => *l == FORMAT_LABEL || extra_crit.contains(l),
        _ => false,
    };
    if !h.crit.iter().all(known) {
        return Err(Refusal::UnknownCritical);
    }
    let format_label = RegisteredLabelWithPrivate::PrivateUse(FORMAT_LABEL);
    if !h.crit.contains(&format_label)
        || extra_crit
            .iter()
            .any(|l| !h.crit.contains(&RegisteredLabelWithPrivate::PrivateUse(*l)))
    {
        return Err(Refusal::Malformed);
    }
    let listed = |l: &Label| match l {
        Label::Int(i) => *i == FORMAT_LABEL || extra_crit.contains(i) || extra.contains(i),
        Label::Text(_) => false,
    };
    let one_signer = matches!(kind, Kind::DeviceCert | Kind::Frame | Kind::Receipt);
    let only = Header {
        alg: if one_signer { h.alg.clone() } else { None },
        crit: h.crit.clone(),
        content_type: h.content_type.clone(),
        key_id: if one_signer {
            h.key_id.clone()
        } else {
            Vec::new()
        },
        rest: h.rest.iter().filter(|(l, _)| listed(l)).cloned().collect(),
        ..Header::default()
    };
    // `format` before the other labels: another format may list labels this one does not.
    match h
        .rest
        .iter()
        .find(|(l, _)| *l == Label::Int(FORMAT_LABEL))
        .map(|(_, v)| v)
    {
        Some(Value::Integer(i)) if u64::try_from(*i).ok() == Some(FORMAT) => {}
        Some(Value::Integer(_)) => return Err(Refusal::UnsupportedFormat),
        _ => return Err(Refusal::Malformed),
    }
    if *h != only {
        return Err(Refusal::Malformed);
    }
    Ok(())
}

/// A counter signature (RFC 9052 §3.1): coset parses one as a `COSE_Signature`, protected
/// header and all, wherever a header holds it.
const COUNTER_SIGNATURE: i64 = coset::iana::HeaderParameter::CounterSignature as i64;

/// Parse a tagged COSE object without letting coset recurse past [`cbor::MAX_DEPTH`]. coset
/// reads with ciborium's default limit of 256, then decodes each protected header on its own,
/// and a counter signature's in turn: one fresh decode per level, with nothing bounding how
/// many headers nest inside one another's bytes. So the object is read here first with the
/// bound, and each protected header in it too, and a counter signature, which no object of this
/// format carries (spec 1.2), is refused before coset reaches it.
pub(crate) fn from_tagged<T: TaggedCborSerializable>(bytes: &[u8]) -> Result<T, Refusal> {
    let mut rest = bytes;
    let value = cbor::read(&mut rest)?;
    if !rest.is_empty() {
        return Err(Refusal::Malformed);
    }
    let Value::Tag(tag, inner) = value else {
        return Err(Refusal::Malformed);
    };
    if tag != T::TAG {
        return Err(Refusal::Malformed);
    }
    if let Value::Array(items) = inner.as_ref() {
        headers(items)?;
        // A COSE_Sign's signatures, each `[protected, unprotected, signature]`.
        if T::TAG == CoseSign::TAG
            && let Some(Value::Array(signatures)) = items.get(3)
        {
            for sig in signatures {
                if let Value::Array(sig) = sig {
                    headers(sig)?;
                }
            }
        }
    }
    T::from_cbor_value(*inner).map_err(|_| Refusal::Malformed)
}

/// The headers that `[protected, unprotected, …]` starts with: the protected one read with the
/// bound, and neither holding a counter signature.
fn headers(items: &[Value]) -> Result<(), Refusal> {
    if let Some(Value::Bytes(protected)) = items.first()
        && !protected.is_empty()
    {
        no_counter_signature(&cbor::read(&mut protected.as_slice())?)?;
    }
    items.get(1).map_or(Ok(()), no_counter_signature)
}

fn no_counter_signature(header: &Value) -> Result<(), Refusal> {
    let label = Value::Integer(COUNTER_SIGNATURE.into());
    match header {
        Value::Map(entries) if entries.iter().any(|(k, _)| *k == label) => Err(Refusal::Malformed),
        _ => Ok(()),
    }
}

pub(crate) fn canonical<T: TaggedCborSerializable + Clone>(object: &T, bytes: &[u8]) -> Result<(), Refusal> {
    let again = object.clone().to_tagged_vec().map_err(|_| Refusal::Malformed)?;
    if again != bytes {
        return Err(Refusal::NonCanonical);
    }
    Ok(())
}

/// coset keeps a protected header's bytes as received, so re-encoding the object never
/// re-checks them: re-encode the parsed header and compare. coset writes the labels it does
/// not know in the order it read them, so the map's key order is checked on its own as well.
pub(crate) fn canonical_protected(p: &ProtectedHeader) -> Result<(), Refusal> {
    let Some(original) = &p.original_data else {
        return Ok(());
    };
    if original.is_empty() {
        return if p.header.is_empty() { Ok(()) } else { Err(Refusal::NonCanonical) };
    }
    match p.header.clone().to_vec() {
        Ok(again) if again == *original => {}
        _ => return Err(Refusal::NonCanonical),
    }
    let value = cbor::read(&mut original.as_slice())?;
    cbor::deterministic(&value)
}

/// A signer's place in the order of signatures: by `alg` after `kid`, in the bytewise order
/// of the algorithm's CBOR label.
fn alg_rank(a: Alg) -> u8 {
    match a {
        Alg::Ed25519 => 0,
        Alg::SlhDsaSha2_128s => 1,
    }
    let value = cbor::read(&mut original.as_slice())?;
    cbor::deterministic(&value)
}

/// A signer's protected header holds exactly a known `alg` and a 16-byte `kid` (spec 1.2),
/// whether or not the key is one the verifier knows.
fn signer(h: &Header) -> Result<([u8; 16], Alg), Refusal> {
    if !h.crit.is_empty() {
        return Err(Refusal::UnknownCritical);
    }
    let a = h.alg.as_ref().and_then(Alg::from_cose).ok_or(Refusal::UnknownAlgorithm)?;
    let kid = <[u8; 16]>::try_from(h.key_id.as_slice()).map_err(|_| Refusal::Malformed)?;
    let only = Header { alg: h.alg.clone(), key_id: h.key_id.clone(), ..Header::default() };
    if *h != only {
        return Err(Refusal::Malformed);
    }
    Ok((kid, a))
}

/// Sign `payload` with both halves of every signer, in `kid` order; a signer given twice
/// signs once.
pub fn seal_multi(kind: Kind, payload: Vec<u8>, signers: &[&ReleaseSecret]) -> Vec<u8> {
    let mut signers = signers.to_vec();
    signers.sort_by_key(|s| s.kid());
    signers.dedup_by_key(|s| s.kid());
    let mut builder = CoseSignBuilder::new().protected(body_header(kind).build()).payload(payload);
    for signer in signers {
        for a in [Alg::Ed25519, Alg::SlhDsaSha2_128s] {
            let mut h = HeaderBuilder::new().key_id(signer.kid().to_vec()).build();
            h.alg = Some(a.to_cose());
            let sig = CoseSignatureBuilder::new().protected(h).build();
            builder = builder.add_created_signature(sig, b"", |tbs| signer.sign(a, tbs));
        }
    }
    builder.build().to_tagged_vec().expect("encoding a COSE_Sign cannot fail")
}

fn parse_multi(bytes: &[u8], kind: Kind, cap: usize) -> Result<CoseSign, Refusal> {
    if bytes.len() > cap {
        return Err(Refusal::TooLarge);
    }
    let s: CoseSign = from_tagged(bytes)?;
    canonical(&s, bytes)?;
    canonical_protected(&s.protected)?;
    let mut prev: Option<([u8; 16], u8)> = None;
    for sig in &s.signatures {
        canonical_protected(&sig.protected)?;
        if !sig.unprotected.is_empty() {
            return Err(Refusal::Malformed);
        }
        let (kid, a) = signer(&sig.protected.header)?;
        let place = (kid, alg_rank(a));
        if prev.is_some_and(|p| place <= p) {
            return Err(Refusal::NonCanonical);
        }
        prev = Some(place);
    }
    check_body(&s.protected.header, kind, &[], &[])?;
    // One or more signers (spec 1.1, RFC 9052 §4.1): coset decodes an empty array without
    // complaint, and `payload_unverified` must not hand out what no one signed.
    if !s.unprotected.is_empty() || s.payload.is_none() || s.signatures.is_empty() {
        return Err(Refusal::Malformed);
    }
    Ok(s)
}

/// The payload before any signature is checked: only to learn which keys and role to check
/// it against (a baseline store's own keys, a manifest's kind). Never act on it unverified.
pub fn payload_unverified(bytes: &[u8], kind: Kind, cap: usize) -> Result<Vec<u8>, Refusal> {
    Ok(parse_multi(bytes, kind, cap)?.payload.unwrap_or_default())
}

/// The payload, if at least `threshold` distinct keys among `keys` holding `role` signed it
/// with both halves. A signature by a key not in `keys` is ignored once its header has been
/// checked; a bad signature by one that is refuses the whole object.
pub fn open_multi(
    bytes: &[u8],
    kind: Kind,
    cap: usize,
    keys: &[ReleaseKey],
    role: Roles,
    threshold: usize,
) -> Result<Vec<u8>, Refusal> {
    let s = parse_multi(bytes, kind, cap)?;
    let mut halves: BTreeMap<[u8; 16], (bool, bool)> = BTreeMap::new();
    for sig in &s.signatures {
        let (kid, a) = signer(&sig.protected.header)?;
        let Some(key) = keys.iter().find(|k| k.kid() == kid) else {
            continue;
        };
        if !key.verify(a, &s.tbs_data(b"", sig), &sig.signature) {
            return Err(Refusal::BadSignature);
        }
        if !key.roles.contains(role) {
            continue;
        }
        let entry = halves.entry(kid).or_default();
        match a {
            Alg::Ed25519 => entry.0 = true,
            Alg::SlhDsaSha2_128s => entry.1 = true,
        }
    }
    if halves.values().filter(|(ed, slh)| *ed && *slh).count() < threshold.max(1) {
        return Err(Refusal::ThresholdNotMet);
    }
    Ok(s.payload.unwrap_or_default())
}

/// Sign `payload` with one Ed25519 key (device certificates, frames).
pub fn seal_one(kind: Kind, payload: Vec<u8>, signer: &dyn Signer) -> Vec<u8> {
    let mut h = body_header(kind).key_id(alg::kid(&[&signer.public_key()[..]]).to_vec()).build();
    h.alg = Some(Alg::Ed25519.to_cose());
    CoseSign1Builder::new()
        .protected(h)
        .payload(payload)
        .create_signature(b"", |tbs| signer.sign(tbs).to_vec())
        .build()
        .to_tagged_vec()
        .expect("encoding a COSE_Sign1 cannot fail")
}

pub fn open_one(bytes: &[u8], kind: Kind, cap: usize, public: &[u8; 32]) -> Result<Vec<u8>, Refusal> {
    if bytes.len() > cap {
        return Err(Refusal::TooLarge);
    }
    let s: CoseSign1 = from_tagged(bytes)?;
    canonical(&s, bytes)?;
    canonical_protected(&s.protected)?;
    if !s.unprotected.is_empty() {
        return Err(Refusal::Malformed);
    }
    let h = &s.protected.header;
    check_body(h, kind, &[], &[])?;
    if h.alg.as_ref().and_then(Alg::from_cose) != Some(Alg::Ed25519) {
        return Err(Refusal::UnknownAlgorithm);
    }
    if h.key_id.as_slice() != &alg::kid(&[&public[..]])[..] {
        return Err(Refusal::BadSignature);
    }
    if !alg::verify_ed25519(public, &s.tbs_data(b""), &s.signature) {
        return Err(Refusal::BadSignature);
    }
    s.payload.ok_or(Refusal::Malformed)
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_signed && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 15 tests pass (the byte-change tests take a few seconds: one SLH-DSA verify per byte); check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/v2_signed.rs
git commit -m "sl-proto: COSE envelope with crit, format and hybrid thresholds"
```

---

### Task 5: The v2 trust store

**Files:**
- Create: `crates/sl-proto/src/v2/trust.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod trust;`)
- Modify: `crates/sl-proto/Cargo.toml` (`sha2` dev-dependency)
- Test: `crates/sl-proto/tests/v2_trust.rs`

**Interfaces:**
- Consumes: `cbor`, `signed::{Kind, seal_multi, payload_unverified, open_multi}`, `release::{ReleaseKey, ReleaseSecret, Roles}`.
- Produces: `trust::{MAX_TRUST_STORE_BYTES, MAX_RELEASE_KEYS (= 6), MAX_REVOKED_IDENTITIES (= 64), MAX_REVOKED_DEVICES (= 256), MAX_TLS_ROOT_BYTES, Thresholds, DeviceRevocation, TrustStore}`; `Thresholds::{ONE, for_role(&self, Roles) -> usize}`; `DeviceRevocation { serial: u64, from_ms: u64 }`; `TrustStore { version: u64, fresh_until_ms: u64, release_keys: Vec<ReleaseKey>, thresholds: Thresholds, min_identity_serial: u64, revoked_identity_serials: Vec<u64>, min_full_version: u32, appliance_tls_root: Option<Vec<u8>>, revoked_devices: Vec<DeviceRevocation> }` with `to_payload`, `from_payload`, `sign(&self, &[&ReleaseSecret]) -> Vec<u8>`, `open_baseline(&[u8]) -> Result<TrustStore, Refusal>`, `open_pinned(&[&[u8]], &[u8; 32]) -> Result<TrustStore, Refusal>`, `accept_successor(&self, &[u8]) -> Result<TrustStore, Refusal>`, `threshold(&self, Roles) -> usize`, `is_fresh(&self, u64) -> bool`, `identity_ok(&self, u64) -> bool`, `device_ok(&self, u64, Option<u64>) -> bool`, `log_keys(&self) -> impl Iterator<Item = &ReleaseKey>`.
- Rules the code enforces (review 2026-12-10):
  - **Pinned root.** A third party starts from `open_pinned`: the first store's SHA-256 must equal a pin obtained out of band (`NotPinned`), then each successor is accepted in turn. `open_baseline` is for a device whose firmware carries the store.
  - **TUF rotation.** A successor must meet the old store's TRUST threshold **and** its own (TUF spec 5.3.4), so a new store cannot name keys that never signed it.
  - **Invariants.** Each role's threshold is between 1 and the number of keys holding that role; no two keys share a half; a key's window is not inverted; a TLS root, if present, is non-empty.
  - **Two revocation lists.** Identity certificate serials (key 6) and device certificate serials with an effective time (key 9): a device revoked from `from_ms` keeps the standing of frames registered before it, which `device_ok(serial, Some(registered_ms))` checks; with no proven time it is refused.

> **Amended 2026-12-16 (#73, owner's decisions on #37 questions 2–4).** Spec 1.5 now states three more rules, and the code enforces them. **One encoding:** `from_payload` refuses an explicit `valid_from` of 0 (key 4) and a revocation list not strictly ascending by serial (key 6, and key 9 by its serial) as `NonCanonical`, so `from_payload(b)?.to_payload() == b` for every accepted `b` without extension keys (1000 and up, which it ignores). **Windows on log keys only:** a `valid_from` or `valid_until` on a key without the `log` role is `Malformed`. **Revocation only grows:** `accept_successor` refuses, as `Malformed`, a successor whose `min_identity_serial` is below the current store's, that drops a revoked identity serial not below its own `min_identity_serial`, or that drops a device revocation or moves its `from_ms` later; it checks this after `NotNewer` and before the successor's own signatures. Owner's decisions on PR #106 (2026-12-16): the refusal stays `Malformed` (code 1), and a device revocation's `from_ms` may move earlier, which is growth, never later. Interfaces are unchanged. The code below does not include it; `trust.rs` and `v2_trust.rs` in the repository are the reference, and the tests are `an_explicit_valid_from_of_zero_is_non_canonical`, `revoked_identity_serials_out_of_order_or_repeated_are_non_canonical`, `revoked_devices_out_of_serial_order_or_repeated_are_non_canonical`, `a_window_on_a_key_without_the_log_role_is_refused`, the property test `every_accepted_store_payload_is_its_stores_encoding` (an accepted payload re-encodes to its bytes and its revocation lists are strictly ascending), `min_identity_serial_never_falls`, `a_revoked_identity_serial_leaves_only_below_the_new_minimum` and `a_device_revocation_is_never_dropped_nor_moved_later`.

> **Amended 2026-12-17 (#111, owner's decision).** `TrustStore::sign` returns `Result<Vec<u8>, Refusal>`, `seal_multi`'s result (Task 4's #111 amendment): an empty signer list is `Malformed`. The code below returns `Vec<u8>`, and its tests take the bytes without unwrapping; `trust.rs` in the repository is the reference, and `v2_trust.rs` unwraps them.

> **Amended 2026-12-17 (#109 and #119, owner's decisions).** Device revocations compact under a floor of timed steps, so the 256 entries of `revoked_devices` bound one store, not a fleet's lifetime. These are the owner's decisions of 2026-12-16 and 2026-12-17, from the reviews of #106 and PR #118; spec 1.5 and 7 now state them, and ADR 0017 records them. `TrustStore` gains `device_floor: Vec<FloorStep>` (empty: no floor), payload key 10, and `trust` exports `FloorStep { serial: u64, from_ms: u64 }`, `MAX_FLOOR_STEPS` (= 32), `TrustStore::floor_from(&self, u64) -> Option<u64>` and `TrustStore::floor_covers(&self, &DeviceRevocation) -> bool`. Key 10 is optional, a list of 1 to 32 steps `[serial, from_ms]`. Absent means no floor, so the committed trust-store vector, which has none, is unchanged. Anything but a list of pairs of `uint`s is `Malformed`, and over 32 steps is `TooLarge`. A serial is revoked from `floor_from(serial)`, the `from_ms` of the first step whose serial is above it. `device_ok` refuses a serial for data registered at or after that time, or with no proven time, as it does for a listed revocation, so data registered before the floor keeps its standing (ADR 0013). One encoding (#119): `from_payload` refuses, as `NonCanonical`, an empty floor, a step at serial 0, steps not strictly ascending in both serial and `from_ms`, a device revocation the floor covers (`floor_from(r.serial) <= r.from_ms`), and a revoked identity serial below `min_identity_serial`. `accept_successor` refuses, as `Malformed`, a successor whose floor revokes some serial later than the current floor does, checked at the top serial `s - 1` of each current step `[s, t]` since `floor_from` never falls as the serial rises; and one that drops a device revocation its own floor does not cover. Merging two adjacent steps into the higher serial at the lower time is growth. Every `TrustStore` literal in this plan's tests (Tasks 5, 6, 7, 10 and 12) gains `device_floor: vec![]`. The code below does not include any of this; `trust.rs` and `v2_trust.rs` in the repository are the reference. The tests are `a_device_below_the_floor_is_refused_from_its_from_ms`, `each_serial_is_floored_from_the_first_step_above_it`, `a_device_floor_empty_or_at_serial_zero_is_non_canonical`, `floor_steps_not_strictly_ascending_in_serial_and_time_are_non_canonical`, `a_device_floor_over_the_cap_is_too_large`, `a_device_floor_not_a_list_of_pairs_of_uints_is_malformed`, `a_revocation_the_store_already_covers_is_non_canonical`, `the_device_floor_never_falls_nor_moves_later`, `a_successor_floor_revokes_each_old_steps_range_no_later` (adding, inserting and merging steps) and `a_device_revocation_leaves_only_when_the_new_floor_covers_it`. The property test `every_accepted_store_payload_is_its_stores_encoding` now also writes key 10, from floors built ascending and sometimes perturbed, and checks that accepted floors ascend and that no accepted store lists what its own minimum or floor revokes. Two unit property tests in `trust.rs`, `the_floor_check_is_pointwise` and `a_revocation_leaves_only_where_it_is_revoked_as_early`, check `accept_successor`'s rule against its pointwise statement, serial by serial. `a_full_store_signed_by_three_keys_fits_the_cap` is now the true worst case: every list at its cap (32 steps included), every integer 9 bytes wide, 32,666 bytes signed. `a_third_party_checks_frame_device_identity_and_store` in `v2_frame.rs` (Task 10) runs a certificate below the floor through `verify_chain_at`.

> **Amended 2026-12-18 (#122, owner's decision).** The identity floor has timed steps, as the device floor does (spec 1.5 and 7, ADR 0018). `TrustStore` gains `identity_floor: Vec<FloorStep>` (empty: none), payload key 11, optional, so the committed trust-store vector is unchanged. `trust` exports `MAX_IDENTITY_FLOOR_STEPS` (= 32) and `TrustStore::identity_floor_from(&self, u64) -> Option<u64>`. Key 5 stays: the two are read as one floor, `[[min_identity_serial, 0]] ++ identity_floor`, under the #109 amendment's rules. `identity_floor_from` gives 0 below the minimum, then the `from_ms` of the first step above the serial, and `None` above the last. `identity_ok(&self, serial, registered_ms: Option<u64>)` takes the device certificate's proven registration time. It refuses a serial below the minimum or listed whatever the time, and one a timed step reaches when registered at or after the step's `from_ms`, or with no proven time. Anything but a list of pairs of `uint`s is `Malformed`, and over 32 steps is `TooLarge`. One encoding: `from_payload` refuses, as `NonCanonical`, an empty identity floor, a first step not above `min_identity_serial` or from 0, and steps not strictly ascending in both serial and `from_ms`. Listed identity revocations have no time, so only the minimum covers them, as before. `accept_successor` checks each current step of the combined list at its top serial, as for devices. The minimum's step makes this the rule that `min_identity_serial` never falls; raising it over a step is growth. Every `TrustStore` literal in this plan's tests gains `identity_floor: vec![]`. The code below does not include any of this; `trust.rs` and `v2_trust.rs` in the repository are the reference. The new tests:
>
> - `an_identity_below_the_floor_is_refused_from_its_from_ms`
> - `an_identity_floor_empty_not_above_the_minimum_or_from_zero_is_non_canonical`
> - `identity_floor_steps_not_strictly_ascending_in_serial_and_time_are_non_canonical`
> - `an_identity_floor_over_the_cap_is_too_large`
> - `an_identity_floor_not_a_list_of_pairs_of_uints_is_malformed`
> - `the_identity_floor_never_falls_nor_moves_later`
> - `a_successor_identity_floor_revokes_each_old_steps_range_no_later`
> - `the_identity_floor_check_is_pointwise`, a unit property test in `trust.rs`
>
> The property test `every_accepted_store_payload_is_its_stores_encoding` now also writes key 11.

> **Amended 2026-12-18 (#122, owner's decision).** `MAX_TRUST_STORE_BYTES` is 33 KiB (33,792), not 32 KiB (spec 1.5, ADR 0018), and the verifier's `MAX_TRUST_STORE` follows it. With both floors at 32 steps, a store with every list full is 33,277 bytes signed. `a_full_store_signed_by_three_keys_fits_the_cap` now fills the identity floor too.

> **Amended 2026-12-22 (#146, owner's decisions of 2026-12-18).** Spec 1.5 and 7 now state what `TrustStore::from_payload` and the verifier already refuse: a key half shared by two entries, `roles` of 0 or with an unknown bit, a threshold of 0 or above the keys holding its role (so every role is held), and the count caps (6 keys, 64 revoked identities, 256 revoked devices, 32 floor steps, a TLS root of 1 to 2,048 bytes). A log key's validity window is optional; a key without one is unbounded, as the code and the CDDL have it, and spec 3.5 says so. Spec 1.3 says an SLH-DSA public key is a raw 32-byte string, not an AKP COSE_Key. Text only; no code changed.

> **Amended 2026-12-22 (#139).** Spec 1.5 and 7 now state the rule `TrustStore::from_payload` already enforces: a key window whose `valid_until` is below its `valid_from` is `Malformed`. The verifier refuses it too ("key window ends before it starts"); the CDDL notes it in a comment. Text only; no code changed.

> **Amended 2026-12-22 (#138, owner's decisions of 2026-12-22).** A listed identity revocation has a time, as a listed device revocation does (spec 1.5 and 7, ADR 0023). `revoked_identity_serials` (key 6) is `Vec<IdentityRevocation>`, written `[[serial, from_ms]]`; `trust` exports `IdentityRevocation { serial: u64, from_ms: u64 }` and `TrustStore::identity_floor_covers(&self, &IdentityRevocation) -> bool`. The committed vector holds the list empty, so it is unchanged. `identity_ok` refuses a listed serial for a device certificate registered at or after its `from_ms`, or with no proven time. `from_payload` refuses, as `NonCanonical`, a listed identity that the identity floor, its minimum included, covers, and anything but pairs of `uint`s as `Malformed`. `accept_successor` refuses, as `Malformed`, one dropped where the successor's identity floor does not cover it, or moved later. `MAX_TRUST_STORE_BYTES` is 34 KiB (34,816): a store with every list full is 33,917 bytes signed. This replaces what the #73, #109 and #122 amendments above say of key 6 and the cap, and the code below does not include it. New tests: `revoked_identities_not_a_list_of_pairs_of_uints_are_malformed`, `an_identity_revocation_is_never_dropped_nor_moved_later`, `an_identity_revocation_leaves_only_when_the_new_floor_covers_it` (in place of `a_revoked_identity_serial_leaves_only_below_the_new_minimum`), `a_store_one_byte_over_34_kib_is_too_large` and the unit property test `an_identity_revocation_leaves_only_where_it_is_revoked_as_early`.

> **Amended 2026-12-22 (#147, G5).** `sign` refuses what a reader would: it runs `from_payload` on the payload and returns its refusal, then refuses, as `TooLarge`, a store over `MAX_TRUST_STORE_BYTES` once signed (`signed::capped`, `pub(crate)`). `to_payload` stays unchecked. Whether the signers meet a threshold is left to the reader. The code below does not include it; the tests are `sign_refuses_every_store_from_payload_refuses` and `a_store_signed_past_34_kib_is_refused_when_signing`.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_trust.rs`:

```rust
mod common;

use common::secret;
use sha2::{Digest, Sha256};
use sl_proto::v2::cbor::{self, map, uint};
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::trust::{DeviceRevocation, MAX_TRUST_STORE_BYTES, Thresholds, TrustStore};

fn store(version: u64, keys: &[&ReleaseSecret]) -> TrustStore {
    TrustStore {
        version,
        fresh_until_ms: 2_000_000_000_000,
        release_keys: keys.iter().map(|k| k.public(Roles::ALL)).collect(),
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        revoked_identity_serials: vec![7],
        min_full_version: 2,
        appliance_tls_root: None,
        revoked_devices: vec![DeviceRevocation { serial: 7, from_ms: 5_000 }],
    }
}

#[test]
fn the_payload_round_trips_with_and_without_a_tls_root() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    s.appliance_tls_root = Some(vec![0x30; 600]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Ok(s.clone()));
    s.appliance_tls_root = Some(vec![]);
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Err(Refusal::Malformed));
}

#[test]
fn a_baseline_must_be_signed_by_its_own_keys() {
    let (a, b) = (secret(1), secret(2));
    let s = store(1, &[&a]);
    assert_eq!(TrustStore::open_baseline(&s.sign(&[&a])), Ok(s.clone()));
    assert_eq!(TrustStore::open_baseline(&s.sign(&[&b])), Err(Refusal::ThresholdNotMet));
}

#[test]
fn a_successor_needs_the_current_keys_and_its_own() {
    let (a, b) = (secret(1), secret(2));
    let current = store(1, &[&a]);
    // Rotation to a new key: signed by the current key and by the new one.
    let next = store(2, &[&b]);
    assert_eq!(current.accept_successor(&next.sign(&[&a, &b])), Ok(next.clone()));
    // Only the current key: the new key is not shown to be held.
    assert_eq!(current.accept_successor(&next.sign(&[&a])), Err(Refusal::ThresholdNotMet));
    // Only the new key: no authority.
    assert_eq!(current.accept_successor(&next.sign(&[&b])), Err(Refusal::ThresholdNotMet));
    assert_eq!(current.accept_successor(&store(1, &[&a]).sign(&[&a])), Err(Refusal::NotNewer));
    // The rotated-to key now signs what follows.
    assert!(next.accept_successor(&store(3, &[&b]).sign(&[&b])).is_ok());
}

#[test]
fn a_verifier_starts_from_a_pinned_root() {
    let (a, b, stranger) = (secret(1), secret(2), secret(3));
    let genesis = store(1, &[&a]).sign(&[&a]);
    let next = store(2, &[&b]).sign(&[&a, &b]);
    let pin: [u8; 32] = Sha256::digest(&genesis).into();
    assert_eq!(TrustStore::open_pinned(&[&genesis, &next], &pin).map(|s| s.version), Ok(2));
    // A self-signed store from anyone else is not the pinned root.
    let forged = store(1, &[&stranger]).sign(&[&stranger]);
    assert_eq!(TrustStore::open_pinned(&[&forged], &pin), Err(Refusal::NotPinned));
    assert_eq!(TrustStore::open_pinned(&[], &pin), Err(Refusal::Malformed));
}

#[test]
fn a_full_store_signed_by_three_keys_fits_the_cap() {
    let (a, b, c) = (secret(1), secret(2), secret(3));
    let mut s = store(1, &[&a, &b, &c]);
    s.release_keys
        .extend([7, 8, 9].map(|n| secret(n).public(Roles::LOG).with_window(1_000, Some(2_000_000_000_000))));
    s.revoked_identity_serials = (100..164).collect();
    s.revoked_devices = (0..256).map(|n| DeviceRevocation { serial: 1_000_000 + n, from_ms: 1_796_000_000_000 }).collect();
    s.appliance_tls_root = Some(vec![0x30; 2048]);
    s.thresholds = Thresholds { trust: 3, firmware: 3, tables: 3, config: 3, identity: 3 };
    let signed = s.sign(&[&a, &b, &c]);
    assert!(signed.len() <= MAX_TRUST_STORE_BYTES, "{} bytes", signed.len());
    assert_eq!(TrustStore::open_baseline(&signed), Ok(s));
}

#[test]
fn bounds_and_thresholds_are_enforced() {
    let a = secret(1);
    let mut s = store(1, &[&a]);
    s.revoked_identity_serials = (0..65).collect();
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Err(Refusal::TooLarge));
    let mut s = store(1, &[&a]);
    s.thresholds.trust = 0;
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Err(Refusal::Malformed));
    // A threshold above the number of keys holding the role could never be met again.
    let mut s = store(1, &[&a]);
    s.thresholds.firmware = 2;
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Err(Refusal::Malformed));
}

#[test]
fn a_key_half_shared_between_entries_is_refused() {
    let (a, b) = (secret(1), secret(2));
    let mut s = store(1, &[&a, &b]);
    s.release_keys[1].ed25519 = s.release_keys[0].ed25519;
    assert_eq!(TrustStore::from_payload(&s.to_payload()), Err(Refusal::Malformed));
}

#[test]
fn an_unknown_payload_key_below_1000_is_refused() {
    let b = cbor::encode(&map(vec![(1, uint(1)), (19, uint(0))]));
    assert_eq!(TrustStore::from_payload(&b), Err(Refusal::UnknownCritical));
}

#[test]
fn log_keys_are_listed_with_the_log_role_only() {
    let (a, log) = (secret(1), secret(9));
    let mut s = store(1, &[&a]);
    s.release_keys.push(log.public(Roles::LOG).with_window(10, Some(20)));
    let back = TrustStore::from_payload(&s.to_payload()).unwrap();
    assert_eq!(back, s);
    let key = back.log_keys().next().unwrap();
    assert!(key.valid_at(10) && key.valid_at(20) && !key.valid_at(9) && !key.valid_at(21));
    // A log key never counts as a release key.
    let signed_by_log = store(2, &[&a]).sign(&[&log]);
    assert_eq!(back.accept_successor(&signed_by_log), Err(Refusal::ThresholdNotMet));
    // A key holding the log role and another is refused.
    let mut bad = store(1, &[&a]);
    bad.release_keys.push(log.public(Roles(Roles::LOG.0 | Roles::TRUST.0)));
    assert_eq!(TrustStore::from_payload(&bad.to_payload()), Err(Refusal::Malformed));
}

#[test]
fn freshness_and_revocation() {
    let a = secret(1);
    let s = store(1, &[&a]);
    assert!(s.is_fresh(2_000_000_000_000));
    assert!(!s.is_fresh(2_000_000_000_001));
    assert!(s.identity_ok(1));
    assert!(!s.identity_ok(0));
    assert!(!s.identity_ok(7));
    // Device serial 7 is revoked from 5,000 ms: earlier data stands, later or unknown does not.
    assert!(s.device_ok(7, Some(4_999)));
    assert!(!s.device_ok(7, Some(5_000)));
    assert!(!s.device_ok(7, None));
    assert!(s.device_ok(8, None));
    assert_eq!(s.threshold(Roles::FIRMWARE), 1);
}
```

Add `sha2 = "0.10"` under `[dev-dependencies]` in `crates/sl-proto/Cargo.toml` (the pinned-root test hashes the store).

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_trust'`
Expected: FAIL to compile, "could not find `trust` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod trust;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/trust.rs`:

```rust
//! The v2 trust store (spec 1.5): release keys and log keys with roles and per-role
//! thresholds, freshness, certificate revocation, the oldest protocol version given full
//! service, and the appliance's TLS root.
//!
//! A successor is accepted only if the current store's keys sign it to the current trust
//! threshold **and** its own keys sign it to its own trust threshold, as TUF requires of a
//! new root: the first proves authority, the second that the new keys are really held. A
//! verifier outside SerenLink starts from a pinned root, the SHA-256 of the first store it
//! trusts, published out of band (`open_pinned`); a store that only signs itself proves
//! nothing.
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use sha2::{Digest, Sha256};

use super::cbor::{self, Map, bytes, map, uint};
use super::refusal::Refusal;
use super::release::{ReleaseKey, ReleaseSecret, Roles};
use super::signed::{self, Kind};

/// Three hybrid signatures (about 8 KB each) and a full payload fit.
pub const MAX_TRUST_STORE_BYTES: usize = 32 * 1024;
/// Release keys and log keys together.
pub const MAX_RELEASE_KEYS: usize = 6;
pub const MAX_REVOKED_IDENTITIES: usize = 64;
pub const MAX_REVOKED_DEVICES: usize = 256;
pub const MAX_TLS_ROOT_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Thresholds {
    pub trust: u8,
    pub firmware: u8,
    pub tables: u8,
    pub config: u8,
    pub identity: u8,
}

impl Thresholds {
    pub const ONE: Thresholds = Thresholds {
        trust: 1,
        firmware: 1,
        tables: 1,
        config: 1,
        identity: 1,
    };

    /// The threshold for `role`; a role this store does not know cannot be met.
    pub fn for_role(&self, role: Roles) -> usize {
        usize::from(match role {
            Roles::TRUST => self.trust,
            Roles::FIRMWARE => self.firmware,
            Roles::TABLES => self.tables,
            Roles::CONFIG => self.config,
            Roles::IDENTITY => self.identity,
            _ => u8::MAX,
        })
    }
}

/// A revoked device certificate. Frames registered before `from_ms` keep their standing;
/// later ones are refused. Without a proven registration time every revocation applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRevocation {
    pub serial: u64,
    pub from_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustStore {
    pub version: u64,
    pub fresh_until_ms: u64,
    pub release_keys: Vec<ReleaseKey>,
    pub thresholds: Thresholds,
    /// Server identity certificates (signed by release keys) below this serial are revoked.
    pub min_identity_serial: u64,
    pub revoked_identity_serials: Vec<u64>,
    pub min_full_version: u32,
    pub appliance_tls_root: Option<Vec<u8>>,
    /// Device certificates (signed by the identity key) have their own serial space.
    pub revoked_devices: Vec<DeviceRevocation>,
}

const KEY_FIELDS: &[u64] = &[1, 2, 3, 4, 5];

impl TrustStore {
    pub fn to_payload(&self) -> Vec<u8> {
        let keys = self
            .release_keys
            .iter()
            .map(|k| {
                let mut fields = vec![(1, bytes(&k.ed25519)), (2, bytes(&k.slh_dsa)), (3, uint(k.roles.0.into()))];
                if k.valid_from_ms != 0 {
                    fields.push((4, uint(k.valid_from_ms)));
                }
                if let Some(until) = k.valid_until_ms {
                    fields.push((5, uint(until)));
                }
                map(fields)
            })
            .collect();
        let t = &self.thresholds;
        let thresholds = map(vec![
            (1, uint(t.trust.into())),
            (2, uint(t.firmware.into())),
            (3, uint(t.tables.into())),
            (4, uint(t.config.into())),
            (5, uint(t.identity.into())),
        ]);
        let mut fields = vec![
            (1, uint(self.version)),
            (2, uint(self.fresh_until_ms)),
            (3, Value::Array(keys)),
            (4, thresholds),
            (5, uint(self.min_identity_serial)),
            (6, Value::Array(self.revoked_identity_serials.iter().map(|s| uint(*s)).collect())),
            (7, uint(self.min_full_version.into())),
        ];
        if let Some(root) = &self.appliance_tls_root {
            fields.push((8, bytes(root)));
        }
        fields.push((
            9,
            Value::Array(
                self.revoked_devices
                    .iter()
                    .map(|r| Value::Array(vec![uint(r.serial), uint(r.from_ms)]))
                    .collect(),
            ),
        ));
        cbor::encode(&map(fields))
    }

    pub fn from_payload(payload: &[u8]) -> Result<TrustStore, Refusal> {
        let m = cbor::decode(payload, MAX_TRUST_STORE_BYTES, &[1, 2, 3, 4, 5, 6, 7, 8, 9])?;
        let keys = m.array(3)?;
        if keys.is_empty() {
            return Err(Refusal::Malformed);
        }
        if keys.len() > MAX_RELEASE_KEYS {
            return Err(Refusal::TooLarge);
        }
        let mut release_keys: Vec<ReleaseKey> = Vec::with_capacity(keys.len());
        for k in keys {
            let k = Map::from_value(k.clone(), KEY_FIELDS)?;
            let roles = Roles(u8::try_from(k.u64(3)?).map_err(|_| Refusal::Malformed)?);
            let any = Roles(Roles::ALL.0 | Roles::LOG.0);
            if roles.0 == 0 || !any.contains(roles) || (roles.contains(Roles::LOG) && roles != Roles::LOG) {
                return Err(Refusal::Malformed);
            }
            let key = ReleaseKey {
                ed25519: cbor::fixed(k.bytes(1)?)?,
                slh_dsa: cbor::fixed(k.bytes(2)?)?,
                roles,
                valid_from_ms: match k.get(4) {
                    Some(v) => cbor::as_u64(v)?,
                    None => 0,
                },
                valid_until_ms: match k.get(5) {
                    Some(v) => Some(cbor::as_u64(v)?),
                    None => None,
                },
            };
            // A half shared between entries would let one key count twice.
            if release_keys.iter().any(|o| o.ed25519 == key.ed25519 || o.slh_dsa == key.slh_dsa) {
                return Err(Refusal::Malformed);
            }
            if key.valid_until_ms.is_some_and(|until| until < key.valid_from_ms) {
                return Err(Refusal::Malformed);
            }
            release_keys.push(key);
        }
        let t = Map::from_value(m.req(4)?.clone(), &[1, 2, 3, 4, 5])?;
        let threshold = |key: u64, role: Roles| -> Result<u8, Refusal> {
            let v = t.u64(key)?;
            let holders = release_keys.iter().filter(|k| k.roles.contains(role)).count() as u64;
            // Zero would accept anything; more than the role's keys could never be met again.
            if v == 0 || v > holders {
                return Err(Refusal::Malformed);
            }
            Ok(v as u8)
        };
        let thresholds = Thresholds {
            trust: threshold(1, Roles::TRUST)?,
            firmware: threshold(2, Roles::FIRMWARE)?,
            tables: threshold(3, Roles::TABLES)?,
            config: threshold(4, Roles::CONFIG)?,
            identity: threshold(5, Roles::IDENTITY)?,
        };
        let revoked_identity_serials = m.array(6)?.iter().map(cbor::as_u64).collect::<Result<Vec<_>, _>>()?;
        if revoked_identity_serials.len() > MAX_REVOKED_IDENTITIES {
            return Err(Refusal::TooLarge);
        }
        let appliance_tls_root = match m.get(8) {
            Some(v) => {
                let root = cbor::as_bytes(v)?;
                if root.is_empty() {
                    return Err(Refusal::Malformed);
                }
                if root.len() > MAX_TLS_ROOT_BYTES {
                    return Err(Refusal::TooLarge);
                }
                Some(root.to_vec())
            }
            None => None,
        };
        let devices = m.array(9)?;
        if devices.len() > MAX_REVOKED_DEVICES {
            return Err(Refusal::TooLarge);
        }
        let revoked_devices = devices
            .iter()
            .map(|r| match cbor::as_array(r)? {
                [serial, from] => Ok(DeviceRevocation {
                    serial: cbor::as_u64(serial)?,
                    from_ms: cbor::as_u64(from)?,
                }),
                _ => Err(Refusal::Malformed),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(TrustStore {
            version: m.u64(1)?,
            fresh_until_ms: m.u64(2)?,
            release_keys,
            thresholds,
            min_identity_serial: m.u64(5)?,
            revoked_identity_serials,
            min_full_version: u32::try_from(m.u64(7)?).map_err(|_| Refusal::Malformed)?,
            appliance_tls_root,
            revoked_devices,
        })
    }

    pub fn sign(&self, signers: &[&ReleaseSecret]) -> Vec<u8> {
        signed::seal_multi(Kind::TrustStore, self.to_payload(), signers)
    }

    fn self_signed(signed_store: &[u8], store: &TrustStore) -> Result<(), Refusal> {
        signed::open_multi(
            signed_store,
            Kind::TrustStore,
            MAX_TRUST_STORE_BYTES,
            &store.release_keys,
            Roles::TRUST,
            store.threshold(Roles::TRUST),
        )
        .map(|_| ())
    }

    /// A store signed by its own keys to its own trust threshold. Trust it only as a device
    /// does, from its factory image; a verifier uses `open_pinned`.
    pub fn open_baseline(signed_store: &[u8]) -> Result<TrustStore, Refusal> {
        let payload = signed::payload_unverified(signed_store, Kind::TrustStore, MAX_TRUST_STORE_BYTES)?;
        let store = Self::from_payload(&payload)?;
        Self::self_signed(signed_store, &store)?;
        Ok(store)
    }

    /// The newest store of `chain`, whose first store must hash to `pin` and each later one
    /// be an accepted successor of the one before.
    pub fn open_pinned(chain: &[&[u8]], pin: &[u8; 32]) -> Result<TrustStore, Refusal> {
        let (first, rest) = chain.split_first().ok_or(Refusal::Malformed)?;
        if Sha256::digest(first).as_slice() != pin {
            return Err(Refusal::NotPinned);
        }
        let mut store = Self::open_baseline(first)?;
        for next in rest {
            store = store.accept_successor(next)?;
        }
        Ok(store)
    }

    pub fn accept_successor(&self, signed_store: &[u8]) -> Result<TrustStore, Refusal> {
        let payload = signed::open_multi(
            signed_store,
            Kind::TrustStore,
            MAX_TRUST_STORE_BYTES,
            &self.release_keys,
            Roles::TRUST,
            self.threshold(Roles::TRUST),
        )?;
        let next = Self::from_payload(&payload)?;
        if next.version <= self.version {
            return Err(Refusal::NotNewer);
        }
        Self::self_signed(signed_store, &next)?;
        Ok(next)
    }

    pub fn threshold(&self, role: Roles) -> usize {
        self.thresholds.for_role(role)
    }

    pub fn is_fresh(&self, now_utc_ms: u64) -> bool {
        now_utc_ms <= self.fresh_until_ms
    }

    pub fn identity_ok(&self, serial: u64) -> bool {
        serial >= self.min_identity_serial && !self.revoked_identity_serials.contains(&serial)
    }

    /// Whether a device certificate stands for data registered at `registered_ms`; `None`
    /// (no proven time) means any revocation of the serial applies.
    pub fn device_ok(&self, serial: u64, registered_ms: Option<u64>) -> bool {
        self.revoked_devices
            .iter()
            .filter(|r| r.serial == serial)
            .all(|r| registered_ms.is_some_and(|t| t < r.from_ms))
    }

    /// The keys that may sign log checkpoints (spec 3.5).
    pub fn log_keys(&self) -> impl Iterator<Item = &ReleaseKey> {
        self.release_keys.iter().filter(|k| k.roles == Roles::LOG)
    }
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_trust && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 10 tests pass; check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/v2_trust.rs
git commit -m "sl-proto: v2 trust store with roles, thresholds, freshness and log keys"
```

---

### Task 6: Release manifests

**Files:**
- Create: `crates/sl-proto/src/v2/manifest.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod manifest;`)
- Test: `crates/sl-proto/tests/v2_manifest.rs`

**Interfaces:**
- Consumes: `trust::TrustStore`, `signed`, `cbor`, `crate::artifact::ArtifactKind` (`from_u32`, `max_size`).
- Produces: `manifest::{MAX_MANIFEST_BYTES, MAX_HARDWARE_ID_LEN, role_for, Manifest}`; `Manifest { kind: ArtifactKind, version: u32, hardware_id: String, size: u64, sha256: [u8; 32], protocol_versions: Vec<u32>, fresh_until_ms: Option<u64> }` with `to_payload`, `from_payload`, `sign(&self, &[&ReleaseSecret]) -> Vec<u8>`, `open(&[u8], &TrustStore, &str /* hardware id */, Option<u32> /* installed version */, Option<u64> /* now, UTC ms */) -> Result<Manifest, Refusal>` (a version not above the installed one is `NotNewer`: anti-rollback), `body_matches(&self, &[u8]) -> bool`, `max_body(ArtifactKind) -> u64` (a Trust artifact is capped at the v2 trust store's 32 KiB, not v1's limit).

> **Amended 2026-12-17 (#111, owner's decision).** `Manifest::sign` returns `Result<Vec<u8>, Refusal>`, `seal_multi`'s result (Task 4's #111 amendment): an empty signer list is `Malformed`. The code below returns `Vec<u8>`, and its tests take the bytes without unwrapping; `manifest.rs` in the repository is the reference, and `v2_manifest.rs` unwraps them.

> **Amended 2026-12-18 (#143, owner's decision).** An empty `protocol_versions` is `Malformed`: `from_payload` refuses it after the cap check, and `Manifest::sign` refuses it too (the encoder refuses what the decoder refuses; `to_payload` stays the raw field writer, as for the other fields). The CDDL key 6 is `[1*16 u32]`. Spec §4.2 and §7 say so, and that comparing the list with the versions the server speaks is the device's install step (`sl-core`, plan 2), since `sl-proto` does not know them. The code below does not include the check; `manifest.rs` in the repository is the reference. The test is `an_empty_protocol_versions_is_refused_by_decoder_and_encoder` in `v2_manifest.rs`. The Python verifier reads evidence, not release manifests, so it has nothing to change; no committed vector changes.

> **Amended 2026-12-22 (#41, owner's decision of 2026-12-15).** `MAX_MANIFEST_BYTES` is `32 * 1024`, not 10 KiB: one hybrid signature (about 7.9 KB) fitted but two did not, so a firmware, tables or config threshold above 1 could never be met. The code below still says `10 * 1024`; `manifest.rs` is the reference. A trust-store artifact is still capped at the trust store's own cap (`max_body`). The tests are `a_threshold_of_two_is_met_by_two_release_keys` and `a_manifest_one_byte_over_32_kib_is_too_large` in `v2_manifest.rs`.

> **Amended 2026-12-22 (#146, G23).** Spec 1.5 states the manifest's limits `from_payload` already enforces: a hardware id of 1 to 64 bytes, 1 to 16 protocol versions, a size of at least 1. Text only; no code changed.

> **Amended 2026-12-22 (#145, G10, owner's decision of 2026-12-18).** `protocol_versions` is a set (spec 1.5): strictly ascending by value, or `NonCanonical`, by `from_payload` and `Manifest::sign` alike; `sign` does not sort. The check is Task 5's `ascending`, now generic and in `cbor.rs`. The test is `protocol_versions_are_strictly_ascending_for_decoder_and_encoder`.

> **Amended 2026-12-22 (#147, G9).** `Manifest::sign` refuses what a reader would, as `TrustStore::sign` does (Task 5's #147 amendment): whatever `from_payload` refuses, and, as `TooLarge`, a body over `max_body` or a manifest over `MAX_MANIFEST_BYTES` once signed. The code below does not include it; the rules' tests in `v2_manifest.rs` check `sign` too, and `a_manifest_signed_past_32_kib_is_refused_when_signing` the size.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_manifest.rs`:

```rust
mod common;

use common::secret;
use sha2::{Digest, Sha256};
use sl_proto::artifact::ArtifactKind;
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::trust::{Thresholds, TrustStore};

fn store_with(key: &ReleaseSecret, roles: Roles) -> TrustStore {
    TrustStore {
        version: 1,
        fresh_until_ms: u64::MAX,
        release_keys: vec![key.public(roles)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        revoked_devices: vec![],
    }
}

fn firmware(body: &[u8]) -> Manifest {
    Manifest {
        kind: ArtifactKind::Firmware,
        version: 5,
        hardware_id: "pi-linux-arm64".into(),
        size: body.len() as u64,
        sha256: Sha256::digest(body).into(),
        protocol_versions: vec![2],
        fresh_until_ms: None,
    }
}

#[test]
fn a_manifest_opens_for_its_hardware_and_matches_its_body() {
    let k = secret(1);
    let m = firmware(b"image");
    let opened = Manifest::open(&m.sign(&[&k]), &store_with(&k, Roles::ALL), "pi-linux-arm64", None, None).unwrap();
    assert_eq!(opened, m);
    assert!(opened.body_matches(b"image"));
    assert!(!opened.body_matches(b"imagf"));
}

#[test]
fn another_hardware_is_refused() {
    let k = secret(1);
    let signed = firmware(b"image").sign(&[&k]);
    assert_eq!(Manifest::open(&signed, &store_with(&k, Roles::ALL), "esp32s3-v1", None, None), Err(Refusal::WrongHardware));
}

#[test]
fn a_key_without_the_firmware_role_cannot_sign_firmware() {
    let k = secret(1);
    let signed = firmware(b"image").sign(&[&k]);
    assert_eq!(Manifest::open(&signed, &store_with(&k, Roles::TABLES), "pi-linux-arm64", None, None), Err(Refusal::ThresholdNotMet));
}

#[test]
fn a_stale_manifest_is_refused_only_when_time_is_known() {
    let k = secret(1);
    let mut m = firmware(b"image");
    m.kind = ArtifactKind::Tables;
    m.fresh_until_ms = Some(1_000);
    let signed = m.sign(&[&k]);
    let s = store_with(&k, Roles::ALL);
    assert_eq!(Manifest::open(&signed, &s, "pi-linux-arm64", None, Some(1_001)), Err(Refusal::Stale));
    assert!(Manifest::open(&signed, &s, "pi-linux-arm64", None, Some(1_000)).is_ok());
    assert!(Manifest::open(&signed, &s, "pi-linux-arm64", None, None).is_ok());
}

#[test]
fn an_older_or_equal_version_is_not_installed_again() {
    let k = secret(1);
    let signed = firmware(b"image").sign(&[&k]);
    let s = store_with(&k, Roles::ALL);
    assert!(Manifest::open(&signed, &s, "pi-linux-arm64", Some(4), None).is_ok());
    assert_eq!(Manifest::open(&signed, &s, "pi-linux-arm64", Some(5), None), Err(Refusal::NotNewer));
}

#[test]
fn a_v2_trust_store_fits_a_trust_manifest() {
    let k = secret(1);
    let mut m = firmware(b"image");
    m.kind = ArtifactKind::Trust;
    m.size = 24 * 1024;
    assert!(Manifest::open(&m.sign(&[&k]), &store_with(&k, Roles::ALL), "pi-linux-arm64", None, None).is_ok());
}

#[test]
fn a_body_over_its_kind_limit_is_refused() {
    let k = secret(1);
    let mut m = firmware(b"image");
    m.kind = ArtifactKind::Configuration;
    m.size = 64 * 1024 + 1;
    assert_eq!(Manifest::open(&m.sign(&[&k]), &store_with(&k, Roles::ALL), "pi-linux-arm64", None, None), Err(Refusal::TooLarge));
}
```


- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_manifest'`
Expected: FAIL to compile, "could not find `manifest` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod manifest;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/manifest.rs`:

```rust
//! Release manifests (spec 1.5): what to install, for which hardware, speaking which protocol
//! versions, signed by release keys holding the role for its kind. A device refuses a
//! manifest for other hardware, and a stale one when it knows the time.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use sha2::{Digest, Sha256};

use super::cbor::{self, bytes, map, text, uint};
use super::refusal::Refusal;
use super::release::{ReleaseSecret, Roles};
use super::signed::{self, Kind};
use super::trust::TrustStore;
use crate::artifact::ArtifactKind;

pub const MAX_MANIFEST_BYTES: usize = 10 * 1024;
pub const MAX_HARDWARE_ID_LEN: usize = 64;
pub const MAX_PROTOCOL_VERSIONS: usize = 16;

/// The largest body a manifest of `kind` may describe: v1's limits, except a trust store,
/// which v2 makes larger.
pub fn max_body(kind: ArtifactKind) -> u64 {
    match kind {
        ArtifactKind::Trust => super::trust::MAX_TRUST_STORE_BYTES as u64,
        other => other.max_size(),
    }
}

pub fn role_for(kind: ArtifactKind) -> Roles {
    match kind {
        ArtifactKind::Configuration => Roles::CONFIG,
        ArtifactKind::Tables => Roles::TABLES,
        ArtifactKind::Firmware => Roles::FIRMWARE,
        ArtifactKind::Trust => Roles::TRUST,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub kind: ArtifactKind,
    pub version: u32,
    pub hardware_id: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub protocol_versions: Vec<u32>,
    pub fresh_until_ms: Option<u64>,
}

impl Manifest {
    pub fn to_payload(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, uint(self.kind as u64)),
            (2, uint(self.version.into())),
            (3, text(&self.hardware_id)),
            (4, uint(self.size)),
            (5, bytes(&self.sha256)),
            (6, Value::Array(self.protocol_versions.iter().map(|v| uint((*v).into())).collect())),
        ];
        if let Some(fresh) = self.fresh_until_ms {
            fields.push((7, uint(fresh)));
        }
        cbor::encode(&map(fields))
    }

    pub fn from_payload(payload: &[u8]) -> Result<Manifest, Refusal> {
        let m = cbor::decode(payload, MAX_MANIFEST_BYTES, &[1, 2, 3, 4, 5, 6, 7])?;
        let kind = u32::try_from(m.u64(1)?)
            .ok()
            .and_then(ArtifactKind::from_u32)
            .ok_or(Refusal::Malformed)?;
        let hardware_id = m.text(3)?;
        if hardware_id.is_empty() || hardware_id.len() > MAX_HARDWARE_ID_LEN {
            return Err(Refusal::Malformed);
        }
        let versions = m.array(6)?;
        if versions.len() > MAX_PROTOCOL_VERSIONS {
            return Err(Refusal::TooLarge);
        }
        let protocol_versions = versions
            .iter()
            .map(|v| u32::try_from(cbor::as_u64(v)?).map_err(|_| Refusal::Malformed))
            .collect::<Result<Vec<_>, _>>()?;
        let fresh_until_ms = match m.get(7) {
            Some(v) => Some(cbor::as_u64(v)?),
            None => None,
        };
        Ok(Manifest {
            kind,
            version: u32::try_from(m.u64(2)?).map_err(|_| Refusal::Malformed)?,
            hardware_id: String::from(hardware_id),
            size: m.u64(4)?,
            sha256: cbor::fixed(m.bytes(5)?)?,
            protocol_versions,
            fresh_until_ms,
        })
    }

    pub fn sign(&self, signers: &[&ReleaseSecret]) -> Vec<u8> {
        signed::seal_multi(Kind::ReleaseManifest, self.to_payload(), signers)
    }

    /// A manifest `store` vouches for, for `hardware_id`, newer than `current_version` (the
    /// version installed, if any: an older manifest is never installed again). `now_utc_ms` is
    /// trusted time, if the device has any; without it freshness cannot be judged and is not.
    pub fn open(
        signed_manifest: &[u8],
        store: &TrustStore,
        hardware_id: &str,
        current_version: Option<u32>,
        now_utc_ms: Option<u64>,
    ) -> Result<Manifest, Refusal> {
        let payload = signed::payload_unverified(signed_manifest, Kind::ReleaseManifest, MAX_MANIFEST_BYTES)?;
        let m = Self::from_payload(&payload)?;
        let role = role_for(m.kind);
        signed::open_multi(
            signed_manifest,
            Kind::ReleaseManifest,
            MAX_MANIFEST_BYTES,
            &store.release_keys,
            role,
            store.threshold(role),
        )?;
        if m.hardware_id != hardware_id {
            return Err(Refusal::WrongHardware);
        }
        if let (Some(now), Some(fresh)) = (now_utc_ms, m.fresh_until_ms)
            && now > fresh
        {
            return Err(Refusal::Stale);
        }
        if m.size > max_body(m.kind) {
            return Err(Refusal::TooLarge);
        }
        if current_version.is_some_and(|current| m.version <= current) {
            return Err(Refusal::NotNewer);
        }
        Ok(m)
    }

    pub fn body_matches(&self, body: &[u8]) -> bool {
        body.len() as u64 == self.size && Sha256::digest(body).as_slice() == self.sha256
    }
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_manifest && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 7 tests pass; check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/Cargo.toml crates/sl-proto/src/v2 crates/sl-proto/tests/v2_manifest.rs
git commit -m "sl-proto: v2 release manifests with hardware id, protocol versions and freshness"
```

---

### Task 7: Identity and device certificates

**Files:**
- Create: `crates/sl-proto/src/v2/identity.rs`, `crates/sl-proto/src/v2/device_cert.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod device_cert;` and `pub mod identity;`)
- Test: `crates/sl-proto/tests/v2_certs.rs`

**Interfaces:**
- Consumes: `trust::TrustStore`, `signed`, `cbor`, `crate::auth::Signer`.
- Produces: `identity::{MAX_IDENTITY_CERT_BYTES, IdentityCert}`; `IdentityCert { public_key: [u8; 32], hostnames: Vec<String>, serial: u64, hardware_ids: Vec<String> }` with `to_payload`, `from_payload`, `sign(&self, &[&ReleaseSecret]) -> Vec<u8>`, `open(&[u8], &TrustStore, Option<&str>, Option<&str>) -> Result<IdentityCert, Refusal>`. `device_cert::{MAX_DEVICE_CERT_BYTES, DeviceCert}`; `DeviceCert { public_key: [u8; 32], device_id: [u8; 16], hardware_id: String, serial: u64 }` with `to_payload`, `from_payload`, `sign(&self, &dyn Signer) -> Vec<u8>`, `open(&[u8], &[u8; 32]) -> Result<DeviceCert, Refusal>`.

> **Amended 2026-12-17 (#111, owner's decision).** `IdentityCert::sign` returns `Result<Vec<u8>, Refusal>`, `seal_multi`'s result (Task 4's #111 amendment): an empty signer list is `Malformed`. The code below returns `Vec<u8>`, and its tests take the bytes without unwrapping; `identity.rs` in the repository is the reference, and `v2_certs.rs` unwraps them.

> **Amended 2026-12-18 (#122, owner's decision).** `IdentityCert::open` refuses an identity the trust store revokes from any time. The new `IdentityCert::open_at(signed_cert, store, hostname, hardware_id, registered_ms: Option<u64>)` passes the device certificate's proven registration time to `identity_ok` (Task 5's #122 amendment), and `open` is `open_at` with `None`. The test is `an_identity_below_the_floor_stands_for_certificates_registered_before_its_from_ms` in `v2_certs.rs`.

> **Amended 2026-12-22 (#138, owner's decisions of 2026-12-22).** `open_at` holds a listed identity to its `from_ms` too (Task 5's #138 amendment). The test is `a_listed_identity_stands_for_certificates_registered_before_its_from_ms` in `v2_certs.rs`.

> **Amended 2026-12-22 (#41, owner's decision of 2026-12-15).** `MAX_IDENTITY_CERT_BYTES` is `32 * 1024`, not 10 KiB, as the manifest's cap (Task 6): the cap applies to the whole COSE_Sign, so two hybrid signers (about 16 KB) could never meet an identity threshold of 2. The code below still says `10 * 1024`; `identity.rs` is the reference. The tests are `an_identity_threshold_of_two_is_met_by_two_release_keys` and `an_identity_certificate_one_byte_over_32_kib_is_too_large` in `v2_certs.rs`.

> **Amended 2026-12-22 (#146, G23).** Spec 1.5 states the certificate limits the code already enforces: 1 to 8 hostnames of 1 to 253 bytes, a scope of up to 16 hardware ids of 1 to 64 bytes, and a device certificate's hardware id of 1 to 64 bytes. Text only; no code changed.

> **Amended 2026-12-22 (#145, G10, owner's decision of 2026-12-18).** An identity certificate's hostnames and its scope are sets (spec 1.5): each strictly ascending, bytewise over the UTF-8 and not length first, or `NonCanonical`, by `from_payload` and `IdentityCert::sign` alike; `sign` does not sort. The test is `hostnames_and_scope_are_strictly_ascending_for_decoder_and_encoder`.

> **Amended 2026-12-22 (#147, G8).** `IdentityCert::sign` and `DeviceCert::sign` refuse what a reader would, as `TrustStore::sign` does (Task 5's #147 amendment), so `DeviceCert::sign` returns `Result<Vec<u8>, Refusal>`, not the `Vec<u8>` above. The code below, and the test helpers of Tasks 10 and 12, do not include it; the tests are `an_identity_certificates_limits_hold_for_decoder_and_encoder`, `an_identity_certificate_signed_past_32_kib_is_refused_when_signing` and `a_device_certificates_hardware_id_is_1_to_64_bytes_for_decoder_and_encoder`.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_certs.rs`:

```rust
mod common;

use common::secret;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::v2::device_cert::{DeviceCert, MAX_DEVICE_CERT_BYTES};
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::trust::{Thresholds, TrustStore};

fn store_with(key: &ReleaseSecret) -> TrustStore {
    TrustStore {
        version: 1,
        fresh_until_ms: u64::MAX,
        release_keys: vec![key.public(Roles::ALL)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        revoked_identity_serials: vec![4],
        min_full_version: 2,
        appliance_tls_root: None,
        revoked_devices: vec![],
    }
}

fn identity(serial: u64, hardware_ids: Vec<String>) -> IdentityCert {
    IdentityCert {
        public_key: KeySigner::from_seed([9; 32]).public_key(),
        hostnames: vec!["gateway.example".into()],
        serial,
        hardware_ids,
    }
}

#[test]
fn an_identity_certificate_opens_for_its_host_and_scope() {
    let k = secret(1);
    let store = store_with(&k);
    let cert = identity(2, vec!["pi-linux-arm64".into()]);
    let signed = cert.sign(&[&k]);
    assert_eq!(IdentityCert::open(&signed, &store, Some("gateway.example"), Some("pi-linux-arm64")), Ok(cert));
    assert_eq!(IdentityCert::open(&signed, &store, Some("other.example"), None), Err(Refusal::WrongHost));
    assert_eq!(IdentityCert::open(&signed, &store, None, Some("esp32s3-v1")), Err(Refusal::WrongHardware));
}

#[test]
fn an_unscoped_identity_serves_any_hardware() {
    let k = secret(1);
    let signed = identity(2, vec![]).sign(&[&k]);
    assert!(IdentityCert::open(&signed, &store_with(&k), None, Some("esp32s3-v1")).is_ok());
}

#[test]
fn a_revoked_identity_is_refused() {
    let k = secret(1);
    let signed = identity(4, vec![]).sign(&[&k]);
    assert_eq!(IdentityCert::open(&signed, &store_with(&k), None, None), Err(Refusal::Revoked));
}

#[test]
fn an_identity_signed_by_a_stranger_is_refused() {
    let (k, stranger) = (secret(1), secret(2));
    let signed = identity(2, vec![]).sign(&[&stranger]);
    assert_eq!(IdentityCert::open(&signed, &store_with(&k), None, None), Err(Refusal::ThresholdNotMet));
}

#[test]
fn a_device_certificate_is_small_and_bound_to_its_issuer() {
    let issuer = KeySigner::from_seed([9; 32]);
    let cert = DeviceCert {
        public_key: KeySigner::from_seed([5; 32]).public_key(),
        device_id: [7; 16],
        hardware_id: "signalk-wasm".into(),
        serial: 10,
    };
    let signed = cert.sign(&issuer);
    assert!(signed.len() <= MAX_DEVICE_CERT_BYTES, "{} bytes", signed.len());
    assert_eq!(DeviceCert::open(&signed, &issuer.public_key()), Ok(cert));
    let other = KeySigner::from_seed([8; 32]);
    assert_eq!(DeviceCert::open(&signed, &other.public_key()), Err(Refusal::BadSignature));
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_certs'`
Expected: FAIL to compile, "could not find `device_cert` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod device_cert;` and `pub mod identity;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/identity.rs`:

```rust
//! The server identity certificate (spec 1.5): the identity key, the hosts it may serve and
//! its scope of hardware, certified by release keys holding the identity role. No expiry
//! (ADR 0011): freshness and revocation come from the trust store.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;

use super::cbor::{self, bytes, map, text, uint};
use super::refusal::Refusal;
use super::release::{ReleaseSecret, Roles};
use super::signed::{self, Kind};
use super::trust::TrustStore;

pub const MAX_IDENTITY_CERT_BYTES: usize = 10 * 1024;
pub const MAX_HOSTNAMES: usize = 8;
pub const MAX_HOSTNAME_LEN: usize = 253;
pub const MAX_HARDWARE_IDS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCert {
    pub public_key: [u8; 32],
    pub hostnames: Vec<String>,
    pub serial: u64,
    /// The hardware it may serve; empty means any.
    pub hardware_ids: Vec<String>,
}

fn texts(values: &[Value], max_count: usize, max_len: usize) -> Result<Vec<String>, Refusal> {
    if values.len() > max_count {
        return Err(Refusal::TooLarge);
    }
    values
        .iter()
        .map(|v| {
            let t = cbor::as_text(v)?;
            if t.is_empty() || t.len() > max_len {
                return Err(Refusal::Malformed);
            }
            Ok(String::from(t))
        })
        .collect()
}

impl IdentityCert {
    pub fn to_payload(&self) -> Vec<u8> {
        cbor::encode(&map(vec![
            (1, bytes(&self.public_key)),
            (2, Value::Array(self.hostnames.iter().map(|h| text(h)).collect())),
            (3, uint(self.serial)),
            (4, Value::Array(self.hardware_ids.iter().map(|h| text(h)).collect())),
        ]))
    }

    pub fn from_payload(payload: &[u8]) -> Result<IdentityCert, Refusal> {
        let m = cbor::decode(payload, MAX_IDENTITY_CERT_BYTES, &[1, 2, 3, 4])?;
        let hostnames = texts(m.array(2)?, MAX_HOSTNAMES, MAX_HOSTNAME_LEN)?;
        if hostnames.is_empty() {
            return Err(Refusal::Malformed);
        }
        Ok(IdentityCert {
            public_key: cbor::fixed(m.bytes(1)?)?,
            hostnames,
            serial: m.u64(3)?,
            hardware_ids: texts(m.array(4)?, MAX_HARDWARE_IDS, super::manifest::MAX_HARDWARE_ID_LEN)?,
        })
    }

    pub fn sign(&self, signers: &[&ReleaseSecret]) -> Vec<u8> {
        signed::seal_multi(Kind::IdentityCert, self.to_payload(), signers)
    }

    /// A certificate `store` vouches for. `hostname` and `hardware_id`, when given, must be
    /// within it; a third party verifying a record passes neither.
    pub fn open(
        signed_cert: &[u8],
        store: &TrustStore,
        hostname: Option<&str>,
        hardware_id: Option<&str>,
    ) -> Result<IdentityCert, Refusal> {
        let payload = signed::open_multi(
            signed_cert,
            Kind::IdentityCert,
            MAX_IDENTITY_CERT_BYTES,
            &store.release_keys,
            Roles::IDENTITY,
            store.threshold(Roles::IDENTITY),
        )?;
        let cert = Self::from_payload(&payload)?;
        if !store.identity_ok(cert.serial) {
            return Err(Refusal::Revoked);
        }
        if let Some(host) = hostname
            && !cert.hostnames.iter().any(|h| h == host)
        {
            return Err(Refusal::WrongHost);
        }
        if let Some(hw) = hardware_id
            && !cert.hardware_ids.is_empty()
            && !cert.hardware_ids.iter().any(|h| h == hw)
        {
            return Err(Refusal::WrongHardware);
        }
        Ok(cert)
    }
}
```

Create `crates/sl-proto/src/v2/device_cert.rs`:

```rust
//! The device certificate (spec 1.5, ADR 0004): a device's key, id and hardware, issued by
//! the server identity key at pairing. It binds a device, not a boat: a resale changes the
//! owner, never the certificate.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::cbor::{self, bytes, map, text, uint};
use super::refusal::Refusal;
use super::signed::{self, Kind};
use crate::auth::Signer;

pub const MAX_DEVICE_CERT_BYTES: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    pub public_key: [u8; 32],
    pub device_id: [u8; 16],
    pub hardware_id: String,
    pub serial: u64,
}

impl DeviceCert {
    pub fn to_payload(&self) -> Vec<u8> {
        cbor::encode(&map(vec![
            (1, bytes(&self.public_key)),
            (2, bytes(&self.device_id)),
            (3, text(&self.hardware_id)),
            (4, uint(self.serial)),
        ]))
    }

    pub fn from_payload(payload: &[u8]) -> Result<DeviceCert, Refusal> {
        let m = cbor::decode(payload, MAX_DEVICE_CERT_BYTES, &[1, 2, 3, 4])?;
        let hardware_id = m.text(3)?;
        if hardware_id.is_empty() || hardware_id.len() > super::manifest::MAX_HARDWARE_ID_LEN {
            return Err(Refusal::Malformed);
        }
        Ok(DeviceCert {
            public_key: cbor::fixed(m.bytes(1)?)?,
            device_id: cbor::fixed(m.bytes(2)?)?,
            hardware_id: String::from(hardware_id),
            serial: m.u64(4)?,
        })
    }

    pub fn sign(&self, identity: &dyn Signer) -> Vec<u8> {
        signed::seal_one(Kind::DeviceCert, self.to_payload(), identity)
    }

    pub fn open(signed_cert: &[u8], identity_public: &[u8; 32]) -> Result<DeviceCert, Refusal> {
        let payload = signed::open_one(signed_cert, Kind::DeviceCert, MAX_DEVICE_CERT_BYTES, identity_public)?;
        Self::from_payload(&payload)
    }
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_certs && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 5 tests pass; check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/v2_certs.rs
git commit -m "sl-proto: v2 identity certificates with scope, and device certificates"
```

---

### Task 8: Bit packing

**Files:**
- Create: `crates/sl-proto/src/v2/bitpack.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod bitpack;`)
- Test: `crates/sl-proto/tests/v2_bitpack.rs`

**Interfaces:**
- Consumes: `crate::error::DecodeError`.
- Produces: `bitpack::{zigzag(i64) -> u64, unzigzag(u64) -> i64, pack(&mut Vec<u8>, &[u64]), unpack(&[u8], &mut usize, usize) -> Result<Vec<u64>, DecodeError>}`.

> **Amended 2026-12-22 (#145, G14).** `unpack` refuses a run with a second encoding (a width above the smallest, an empty run with a width, padding that is not zero) as `DecodeError::NonCanonical`, new, where it gave `BadTag(width)` or `Trailing`: `BadTag` is now only a width over 64, which is malformed.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_bitpack.rs`:

```rust
use sl_proto::error::DecodeError;
use sl_proto::v2::bitpack::{pack, unpack, unzigzag, zigzag};

fn round_trip(values: &[u64]) -> Vec<u8> {
    let mut buf = Vec::new();
    pack(&mut buf, values);
    let mut pos = 0;
    assert_eq!(unpack(&buf, &mut pos, values.len()).unwrap(), values);
    assert_eq!(pos, buf.len());
    buf
}

#[test]
fn values_round_trip_at_every_width() {
    for width in 0..=64u32 {
        let max = if width == 0 {
            0
        } else {
            u64::MAX >> (64 - width)
        };
        round_trip(&[0, max, max / 2, 1.min(max), max]);
    }
}

#[test]
fn all_zeros_take_one_byte() {
    assert_eq!(round_trip(&[0; 100]), [0]);
}

#[test]
fn small_values_pack_tightly() {
    // 8 values below 4: width 2, so 2 bytes after the width byte.
    assert_eq!(round_trip(&[3, 0, 1, 2, 3, 3, 0, 1]).len(), 3);
}

#[test]
fn zigzag_round_trips_signed_values() {
    for v in [0i64, -1, 1, -1000, 1000, i64::MIN, i64::MAX] {
        assert_eq!(unzigzag(zigzag(v)), v);
    }
    assert_eq!(zigzag(-1), 1);
    assert_eq!(zigzag(1), 2);
}

#[test]
fn truncated_input_is_refused() {
    let mut buf = Vec::new();
    pack(&mut buf, &[1000, 2000, 3000]);
    buf.pop();
    assert_eq!(unpack(&buf, &mut 0, 3), Err(DecodeError::Truncated));
}

#[test]
fn a_width_over_64_is_refused() {
    assert_eq!(unpack(&[65, 0], &mut 0, 1), Err(DecodeError::BadTag(65)));
}

#[test]
fn nonzero_padding_is_refused() {
    // width 1, one value 1, padding bits set.
    assert_eq!(
        unpack(&[1, 0b1111_1111], &mut 0, 1),
        Err(DecodeError::Trailing)
    );
}

#[test]
fn a_wider_width_than_needed_is_refused() {
    // [1] packs at width 1, [0] at width 0: any wider width is another encoding.
    assert_eq!(unpack(&[8, 0x01], &mut 0, 1), Err(DecodeError::BadTag(8)));
    assert_eq!(
        unpack(&[64, 0, 0, 0, 0, 0, 0, 0, 0], &mut 0, 1),
        Err(DecodeError::BadTag(64))
    );
}

#[test]
fn an_empty_run_is_width_zero_only() {
    assert_eq!(round_trip(&[]), [0]);
    assert_eq!(unpack(&[1], &mut 0, 0), Err(DecodeError::BadTag(1)));
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_bitpack'`
Expected: FAIL to compile, "could not find `bitpack` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod bitpack;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/bitpack.rs`:

```rust
//! Bit packing for block codec v2 (spec 3.1): a run of unsigned values written at the
//! smallest width that holds the largest, as one width byte (0 to 64) then the values,
//! least significant bit first, padded with zero bits to a whole byte. Signed values go
//! through zigzag first, so small magnitudes of either sign stay narrow.
use alloc::vec;
use alloc::vec::Vec;

use crate::error::DecodeError;

pub fn zigzag(v: i64) -> u64 {
    ((v << 1) ^ (v >> 63)) as u64
}

pub fn unzigzag(u: u64) -> i64 {
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}

pub fn pack(out: &mut Vec<u8>, values: &[u64]) {
    let width = values
        .iter()
        .copied()
        .max()
        .map_or(0, |m| 64 - m.leading_zeros());
    out.push(width as u8);
    if width == 0 {
        return;
    }
    let (mut acc, mut bits) = (0u128, 0u32);
    for &v in values {
        acc |= u128::from(v) << bits;
        bits += width;
        while bits >= 8 {
            out.push(acc as u8);
            acc >>= 8;
            bits -= 8;
        }
    }
    if bits > 0 {
        out.push(acc as u8);
    }
}

/// Read `n` values at `*pos`. The caller bounds `n` (a block's record allowance). A width
/// other than the smallest that holds the largest value is refused as `BadTag(width)`, so a
/// run has exactly one encoding (an empty run is width 0).
pub fn unpack(buf: &[u8], pos: &mut usize, n: usize) -> Result<Vec<u64>, DecodeError> {
    let tag = *buf.get(*pos).ok_or(DecodeError::Truncated)?;
    *pos += 1;
    if tag > 64 || (n == 0 && tag > 0) {
        return Err(DecodeError::BadTag(tag));
    }
    let width = tag;
    if width == 0 {
        return Ok(vec![0; n]);
    }
    let width = u32::from(width);
    let need = (n as u128 * u128::from(width)).div_ceil(8);
    if need > (buf.len() - *pos) as u128 {
        return Err(DecodeError::Truncated);
    }
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    let mut out = Vec::with_capacity(n);
    let (mut acc, mut bits) = (0u128, 0u32);
    for _ in 0..n {
        while bits < width {
            acc |= u128::from(buf[*pos]) << bits;
            *pos += 1;
            bits += 8;
        }
        out.push((acc as u64) & mask);
        acc >>= width;
        bits -= width;
    }
    if acc != 0 {
        return Err(DecodeError::Trailing);
    }
    let max = out.iter().copied().max().unwrap_or(0);
    if 64 - max.leading_zeros() != width {
        return Err(DecodeError::BadTag(tag));
    }
    Ok(out)
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_bitpack && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 9 tests pass; check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/v2_bitpack.rs
git commit -m "sl-proto: bit packing and zigzag for block codec v2"
```

---

### Task 9: Block codec v2

**Files:**
- Create: `crates/sl-proto/src/v2/block.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod block;`)
- Test: `crates/sl-proto/tests/v2_block.rs`

**Interfaces:**
- Consumes: `bitpack`, `crate::varint::{put_u64, get_u64}` (wrapped: the v2 reader refuses an overlong varint), `crate::record::{AnchorSource, Gap, GapReason, Kind}`, `crate::value::{Value, ValueType}`, `crate::error::DecodeError`, `crate::block::MAX_BLOCK_BYTES`.
- Produces: `block::{BLOCK_VERSION (= 2), DEFAULT_HEARTBEAT_MS (= 60_000), MAX_SCALE (= 18), MAX_ENTRY_TEXT (= 1024), MAX_ATTACHMENTS (= 8), MAX_BLOB (= 16 * 1024), Define, Leap, TimeAnchor, EntryKind, Entry, Column, Block}`:
  - `EntryKind { Note = 1, Service = 2, Crew = 3, LaidUpStart = 4, LaidUpEnd = 5, Incident = 6 }`
  - `Entry { mono_ms: u64, utc_ms: u64, kind: EntryKind, text: String, attachments: Vec<[u8; 32]> }`
  - `Define { local_id: u32, stable_key: u64, path: String, source: u64, value_type: ValueType, unit: String, kind: Kind, scale: Option<i8>, heartbeat_ms: u32 }`
  - `TimeAnchor { mono_ms: u64, utc_ms: u64, source: AnchorSource, quality: u8, valid: bool, leap: Leap }`
  - `Column { local_id: u32, value_type: ValueType, scale: Option<i8>, samples: Vec<(u64, Value)> }`
  - `Block { boot_id: u32, table_version: u32, base_mono_ms: u64, defines, anchors, gaps: Vec<Gap>, entries: Vec<Entry>, columns }` with `new(u32, u32, u64)`, `record_count(&self) -> u32`, `push_sample(&mut self, u32, Option<i8>, u64, Value)`, `encode(&self, &mut Vec<u8>) -> Result<(), DecodeError>`, `decode_bounded(&[u8], u32) -> Result<Block, DecodeError>`; crate-internal `get_varint(&[u8], &mut usize) -> Result<u64, DecodeError>` (shortest form only) for Task 10.
- Every integer sequence (sample times as offsets from `base_mono_ms`, integers, scaled floats, latitudes, longitudes) is a **series**: the first value as a zigzag varint, then the deltas between neighbours, zigzagged and bit packed; an empty sequence writes nothing. Writing the first value apart keeps a position far from zero from widening every delta.

> **Amended 2026-12-15 (#49, owner's decision).** A blob value is at most `MAX_BLOB`, 16 KiB like `MAX_CHUNK` (spec 3.1). `decode_bounded` refuses a longer one with `BadLength`; `encode` now returns `Result<(), DecodeError>` and refuses it with the same error before writing anything, so `out` is left as it was. Its callers in this plan (Tasks 9, 10, 12, 13 and 14, the fuzz target included) unwrap the result. The code below includes it; the tests are `a_blob_at_the_cap_round_trips`, `encode_refuses_a_blob_over_the_cap_and_writes_nothing` and `decode_refuses_a_blob_over_the_cap` in `v2_block.rs` in the repository.

> **Amended 2026-12-15 (#50, owner's decision).** Two adjacent columns with the same `local_id`, value type and scale *as written* are one encoding too many (spec 3.1). `decode_bounded` refuses the second with `BadTag(value_type)`. `encode` merges them into one column instead of refusing them, because `push_sample` alone cannot prevent them: it keeps a column asked for a scale apart from one asked for none, yet both are written raw (scale none) when the first is not a float, its scale is out of range (beyond `MAX_SCALE`), or it holds a value that is not finite or does not fit. The same merge covers columns built by hand. Such a block decodes as one column holding both columns' samples in order, like a raw-written column already decodes with `scale: None`. The interfaces are unchanged. The code below does not include it; the code is `runs` and the column loops of `encode` and `decode_bounded` in `block.rs`, and the tests are `decode_refuses_adjacent_columns_of_one_signal_type_and_scale`, `adjacent_columns_of_one_signal_differing_in_type_or_scale_round_trip`, `encode_merges_adjacent_columns_of_one_signal_type_and_scale` and `columns_written_raw_merge_with_a_raw_neighbour_of_their_signal` in `v2_block.rs` in the repository.

> **Amended 2026-12-16 (#51).** The encoder refuses what the decoder refuses, with the error the decoder gives first for it (reading in its order: defines, anchors, gaps, entries, columns), before writing anything, so `out` is left as it was. Before, it wrote blocks its own decoder refused or misread. It now refuses a define's scale beyond `MAX_SCALE` as `BadTag` of the scale byte. That includes `Some(-128)`, which it wrote as the no-scale byte, so it decoded as `None`. It refuses entry text over `MAX_ENTRY_TEXT` bytes and more than `MAX_ATTACHMENTS` attachments as `BadLength`, and more than `u32::MAX` records as `TooManyRecords`, the error `decode_bounded(.., u32::MAX)` gives. Both sides now refuse a scale on a define whose value type is not F32 or F64 as `BadTag` of the scale byte, as they already did for a column (owner's decision (2026-12-16); spec 3.1 and 7 now state it, with the ±18 range). `record_count` saturates at `u32::MAX` instead of truncating with `as u32`. Each other decoder refusal concerns bytes the encoder never writes: the version, varints in their shortest form, `u32` fields, enum tags, anchor flags, bit-pack widths and padding, a column's flag and scale (`scaled` writes raw any scale it cannot write), adjacent columns written alike (#50), scaled units that do not re-encode, Bool, Enum and Position values out of range, lengths beyond the input, and trailing bytes. The interfaces are unchanged. The code below does not include it; the code is `scale_fits`, `take_records`, `Block::check`, `record_count` and `Reader::scale_byte` in `block.rs`. The test `entry_limits_are_enforced` below now fails, since `encoded` unwraps the refusal: the repository replaces it with `entry_text_over_the_cap_is_refused_by_the_encoder_and_the_decoder` and `attachments_over_the_cap_are_refused_by_the_encoder_and_the_decoder`. The other tests are `a_define_scale_beyond_max_scale_is_refused_by_the_encoder_and_the_decoder`, `a_define_scale_of_minus_128_is_refused_not_written_as_no_scale`, `a_scale_on_a_define_that_is_not_a_float_is_refused_by_the_encoder_and_the_decoder`, `encode_gives_the_refusal_the_decoder_reads_first` and the property test `the_encoder_refuses_exactly_what_the_decoder_refuses` in `v2_block.rs`, which checks the encoder's error against the first refusal worked out from the spec in the decoder's reading order (`first_refusal`), plus the unit test `the_encoder_holds_a_block_to_the_decoders_record_allowance` in `block.rs`. That last test runs the record check against a smaller allowance, since no test can hold `u32::MAX` records.

> **Amended 2026-12-16 (#107, owner's decision).** A column holds samples of one value type (spec 3.1), but `encode` wrote a sample whose value was not its column's type as a zero of that type (`encode_raw`'s fallbacks), and read an F32 in a scaled F64 column as if it were F64: the block decoded and re-encoded to the same bytes, without the value it was given. `push_sample` never builds such a column, since it takes the column's type from the value; a column built by hand can. No bytes hold it, so the decoder has no error for it: `encode` now refuses it with `BadTag` of the column's value type (no new error variant), before writing anything, so `out` is left as it was. `Block::check` refuses it where the decoder would read the sample: after the run's record count, at that run's samples in order, beside a blob over `MAX_BLOB` (whichever comes first). A refused sample refuses the run it is in, so columns the encoder merges (#50) are refused if either holds one, and merge as before otherwise. The interfaces are unchanged. `scaled` reads as units only values of the column's type, so a value of another type never joins a scaled run. The code is the sample loop of `Block::check` and `scaled` in `block.rs`; the tests are `encode_refuses_a_sample_of_another_type_than_its_column`, `push_sample_never_builds_a_column_holding_another_type`, `a_sample_of_another_type_is_refused_where_the_decoder_reads_the_samples` and `a_sample_of_another_type_is_refused_in_columns_the_encoder_merges` in `v2_block.rs`, whose property test `the_encoder_refuses_exactly_what_the_decoder_refuses` now also generates such samples, refuses them in `first_refusal`, and checks that a block that encodes decodes with each sample's value type, plus the unit test `a_sample_of_another_type_is_refused_after_its_runs_record_count` in `block.rs`, which holds the refusal's place against the record allowance.

> **Amended 2026-12-16 (#101, owner's decision).** #50's rule covered only adjacent columns, so `[1:a][2:b][1:c]`, signal 1's second column written like its first, was still a second encoding of `[1:a,c][2:b]`. Spec 3.1 and 7 now refuse a column with the value type and scale, as written, of its signal's previous column (the last column before it with that `local_id`), adjacent or not. `decode_bounded` keeps each signal's previous column's value type and scale (a `BTreeMap` by local id, so a block of many empty columns stays O(n log n)) and refuses such a column with `BadTag(value_type)`, where it refused #50's. `encode` merges it into that column: `runs` joins a column to its signal's last run when they are written alike, and the run is written where its first column is, so the merged block decodes as both columns' samples in order at that place, and re-encodes to the same bytes. `push_sample` builds such a column only when two columns kept apart by the scale asked for are both written raw, as in #50. Columns of one signal that differ from the signal's previous column stay apart even when an earlier one is written alike: scale -2, raw, scale -2 is three columns. `Block::check` reads the merged run's records and samples where the decoder reads them, so a refusal in the later column comes before those of the columns between. Committed vectors are unchanged and the interfaces too. The code is the column loop of `decode_bounded` and `runs` (`Run::columns` now a `Vec<&Column>`) in `block.rs`; the tests are `decode_refuses_a_column_written_like_its_signals_previous_column`, `a_column_unlike_its_signals_previous_column_round_trips`, `encode_merges_a_column_into_its_signals_previous_column`, `a_column_written_raw_merges_into_its_signals_previous_raw_column` and `a_refusal_in_a_merged_column_comes_where_its_signals_previous_column_is_read` in `v2_block.rs`, whose `first_refusal` now reads the columns as the decoder does (`layout`, with each column's written scale read from the codec one sample at a time) and whose property test checks a block that encodes decodes to that layout; plus the unit test `a_column_merged_into_its_signals_previous_column_is_checked_with_it` in `block.rs`.

> **Amended 2026-12-18 (#121, owner's decision).** A block had one encoding only for a given column order: `[1:a][2:b]` and `[2:b][1:a]` hold the same samples and both decoded. Spec 3.1 and 7 now put a block's columns in non-decreasing `local_id`, a signal's own columns in the order they were written (that order carries meaning). `decode_bounded` refuses a column whose local id is lower than the previous column's, as soon as it reads that local id, before the column's value type, record count and scale: with `Overflow`, as it refuses a local id beyond `u32` and a varint not in its shortest form, a number it reads that the one encoding rules out (no new error variant, the owner's decision; a frame refuses either as `Malformed`). `Overflow`'s doc in `error.rs` now says so. Since a signal's previous column is now the one just before it, the decoder keeps only the previous column's local id, value type and scale, instead of #101's `BTreeMap` by local id, and refuses a column written like it with the same local id as #101 does, with `BadTag(value_type)`; a column of a signal after another signal's column, which #101 refused as written like its signal's previous one, is now refused first as out of order. `encode` writes the columns stably sorted by local id, then merges as #101 says: `runs` sorts the columns (`sort_by_key`, which is stable) and joins a column to the run before it when it has the same local id and is written alike, so the encoder's order of checks is the decoder's and `Block::check` follows it unchanged. `push_sample` still appends a signal's new column at the end, so a block it builds with signals interleaved decodes with its columns sorted by local id, its samples unchanged. Committed vectors are unchanged (their columns are already in order of local id) and the interfaces too. The code is the column loop of `decode_bounded` and `runs` in `block.rs`; the tests are `decode_refuses_a_column_whose_local_id_is_lower_than_the_previous_columns`, `a_column_out_of_order_is_refused_before_the_rest_of_its_header_is_read`, `encode_writes_columns_in_local_id_order`, `a_signals_columns_keep_their_written_order`, `columns_sorted_by_local_id_then_merge_with_their_signals_previous_column` and `a_refusal_comes_where_the_decoder_reads_its_column_in_local_id_order` in `v2_block.rs`, whose `layout` now sorts the columns by local id before merging, whose property tests `the_order_columns_of_different_signals_are_given_in_changes_nothing`, `the_decoder_refuses_columns_out_of_local_id_order` and `columns_written_in_any_order_decode_only_in_their_one_encoding` (a block's columns as written, given back in any order, are refused or re-encode to exactly those bytes) check both sides, and whose generated blocks now hold columns of three signals; #101's `decode_refuses_a_column_written_like_its_signals_previous_column` is folded into the first of these, since its bytes are now refused as out of order, and `a_column_unlike_its_signals_previous_column_round_trips`, `push_sample_never_builds_a_column_holding_another_type` and `a_sample_of_another_type_is_refused_where_the_decoder_reads_the_samples` expect the columns in order of local id.

> **Amended 2026-12-22 (#145, G14).** `DecodeError` gains `NonCanonical`, for every second encoding a block may hold: a varint not in its shortest form, a column's lower local id and scaled units that do not encode back to themselves (all `Overflow` before, which is now only a number that does not fit), a column written like its signal's previous column (`BadTag` before) and Task 8's runs. It also gains `UnsupportedVersion(u8)`, for a version byte other than 2 (`BadTag` before). The amendments above that name the old errors (#101, #121) are superseded on that point. v1's errors do not change.

> **Amended 2026-12-22 (#132, G15, owner's decisions of 2026-12-18 and 2026-12-22).** Spec 3.1 and 7 now say what a block may not say, and both decoders refuse it. Two defines of one `local_id`, identical or not, a column whose value type is not its signal's define's in the same block, and a gap from the block's own boot with `from_mono_ms` above `to_mono_ms` give the new `DecodeError::Inconsistent`; a `lost_class` over 2 gives `BadTag` of it. A frame refuses all four as `Malformed`. A gap from another boot may have either order, since two boots' clocks do not compare, and a define in an earlier block is out of a block decoder's reach. A column's samples are in non-decreasing time, compared as absolute `u64` times, or `NonCanonical`. `decode_bounded` checks each as soon as what it is about is read: the define's local id, the lost class, the gap's end, the column's value type (before its record count), the column's times (before its values). `encode` refuses the first four with the same errors, in the same order, and stably sorts each column's samples by time, after merging the columns written alike, so one late sample never makes a block impossible to write; a refused sample (#107, #49) is therefore the first in time order. The interfaces are unchanged. The code is `check_define`, `check_column`, `check_lost_class`, `check_gap_range`, `Block::check`, `decode_bounded` and `runs` (`Run` now holds its samples in the order written) in `block.rs`. The tests are `two_defines_of_one_local_id_are_refused_by_the_encoder_and_the_decoder`, `a_gaps_lost_class_is_a_class_id_for_the_encoder_and_the_decoder`, `a_gap_within_the_blocks_boot_that_ends_before_it_starts_is_refused`, `a_column_of_another_type_than_its_define_is_refused_by_the_encoder_and_the_decoder`, `a_column_is_held_to_its_own_signals_define_in_the_same_block`, `the_decoder_refuses_a_column_out_of_time_order`, `encode_writes_a_columns_samples_in_time_order`, `encode_sorts_samples_after_merging_columns_and_never_across_columns` and `a_refused_sample_is_the_first_in_time_order` in `v2_block.rs`, whose `first_refusal` models the new rules, whose `in_time_order` models the sort, and whose generated blocks now repeat defines, define their columns' signals and hold gaps within their own boot; the property test `the_decoder_takes_a_column_only_in_time_order` is new, and `the_encoder_refuses_exactly_what_the_decoder_refuses` now checks every sample's value too, scaled ones against `rescaled`, spec 3.1's scaling worked out in the test (`written_scale` uses it as well, where it asked the codec). `integer_and_position_columns_round_trip` in `v2_properties.rs` expects the samples sorted.
>
> **For plan 2 (the recorder on codec v2):** the encoder refuses a whole block that breaks these rules, so the recorder must give a signal one value type and one define per block. A signal whose value type changes, or that is defined again, needs the current block sealed first, or a new `local_id`. A gap within the current boot must not end before it starts. Late samples need nothing: the encoder sorts them.

> **Amended 2026-12-22 (#132 and #48, owner's decisions of 2026-12-15 and 2026-12-18).** Spec 3.1 states a v2 block's complete byte layout, derived from `block.rs`, `bitpack.rs`, `varint.rs` and `value.rs`, so a third party can write a decoder from it. It also says what the code does with a column's scale: each float column carries its own scale flag and byte, which say how it is written, the define holds the signal's scale, a column with a value that is not finite or does not fit falls back to raw and decodes with `scale: None`, and the decoder does not compare the two. Text only; no format, code or vector change.

> **Amended 2026-12-24 (#211).** `MAX_BLOCK_BYTES` is removed. It was v1's 1 MiB limit, carried over here and written out in `block.rs` by Task 12 of `2026-12-22-device-engine-and-protocol-2.md`, and nothing enforced it. What bounds a block is `MAX_FRAME_BLOCKS_BYTES` (Task 10, 256 KiB for all of a frame's blocks): `seal` and `open` hold a frame to it, and the device's log takes no block over `MAX_RECORD_BLOCK`, 6 bytes less. `Block::encode` and `decode_bounded` have no byte limit of their own.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_block.rs`:

```rust
use sl_proto::error::DecodeError;
use sl_proto::record::{AnchorSource, Gap, GapReason, Kind};
use sl_proto::v2::block::{Block, Define, Entry, EntryKind, Leap, TimeAnchor};
use sl_proto::value::{Value, ValueType};

fn encoded(b: &Block) -> Vec<u8> {
    let mut out = Vec::new();
    b.encode(&mut out).unwrap();
    out
}

fn round_trip(b: &Block) -> Block {
    Block::decode_bounded(&encoded(b), u32::MAX).unwrap()
}

#[test]
fn raw_columns_of_every_type_round_trip_exactly() {
    let mut b = Block::new(3, 1, 1_000_000);
    for (i, t) in (0..20u64).map(|i| (i, 1_000_000 + i * 2_000)) {
        let i64v = i as i64;
        b.push_sample(1, None, t, Value::F64(1.0 / (i as f64 + 3.0)));
        b.push_sample(2, None, t, Value::F32(i as f32 * 0.1));
        b.push_sample(3, None, t, Value::I64(if i == 5 { i64::MIN } else { i64v * -7 }));
        b.push_sample(4, None, t, Value::Bool(i % 3 == 0));
        b.push_sample(5, None, t, Value::Enum(i as u32 * 11));
        b.push_sample(6, None, t, Value::Position { lat_e7: 503_000_000 + i as i32, lon_e7: -12_000_000 - i as i32 });
        b.push_sample(7, None, t, Value::Blob(vec![i as u8; i as usize]));
    }
    assert_eq!(round_trip(&b), b);
}

#[test]
fn scaled_columns_keep_values_within_half_their_resolution_and_shrink() {
    let mut scaled = Block::new(1, 1, 0);
    let mut raw = Block::new(1, 1, 0);
    let values: Vec<f64> = (0..300).map(|i| 13.0 + (i as f64 * 0.37).sin() * 0.5).collect();
    for (i, v) in values.iter().enumerate() {
        scaled.push_sample(1, Some(-2), i as u64 * 2_000, Value::F64(*v));
        raw.push_sample(1, None, i as u64 * 2_000, Value::F64(*v));
    }
    let back = round_trip(&scaled);
    for ((_, got), want) in back.columns[0].samples.iter().zip(&values) {
        let Value::F64(got) = got else { panic!("not F64") };
        assert!((got - want).abs() <= 0.005 + 1e-12, "{got} vs {want}");
    }
    assert!(encoded(&scaled).len() * 3 < encoded(&raw).len());
}

#[test]
fn a_scaled_column_with_a_non_finite_value_is_written_raw() {
    let mut b = Block::new(1, 1, 0);
    b.push_sample(1, Some(-1), 0, Value::F64(1.25));
    b.push_sample(1, Some(-1), 1, Value::F64(f64::NAN));
    let back = round_trip(&b);
    let Value::F64(first) = back.columns[0].samples[0].1 else { panic!() };
    let Value::F64(second) = back.columns[0].samples[1].1 else { panic!() };
    assert_eq!(first, 1.25);
    assert!(second.is_nan());
}

#[test]
fn defines_anchors_and_gaps_round_trip() {
    let mut b = Block::new(9, 4, 500);
    b.defines.push(Define {
        local_id: 1,
        stable_key: 1_303_060_001,
        path: "environment.wind.speedApparent".into(),
        source: 0xdead_beef,
        value_type: ValueType::F64,
        unit: "m/s".into(),
        kind: Kind::Linear,
        scale: Some(-2),
        heartbeat_ms: 60_000,
    });
    b.defines.push(Define {
        local_id: 2,
        stable_key: 0,
        path: "navigation.state".into(),
        source: 0,
        value_type: ValueType::Enum,
        unit: String::new(),
        kind: Kind::Enum,
        scale: None,
        heartbeat_ms: 300_000,
    });
    b.anchors.push(TimeAnchor { mono_ms: 600, utc_ms: 1_796_000_000_000, source: AnchorSource::Gnss, quality: 3, valid: true, leap: Leap::Insert });
    b.gaps.push(Gap { reason: GapReason::PowerOff, lost_class: 0, from_boot: 8, from_mono_ms: 1, to_mono_ms: 2, lost_first_seq: 3, lost_records: 4 });
    b.entries.push(Entry {
        mono_ms: 700,
        utc_ms: 1_796_000_000_100,
        kind: EntryKind::Service,
        text: "Engine serviced: oil, filters, impeller".into(),
        attachments: vec![[0xab; 32]],
    });
    assert_eq!(round_trip(&b), b);
    assert_eq!(b.record_count(), 5);
}

#[test]
fn entry_limits_are_enforced() {
    let mut b = Block::new(1, 1, 0);
    b.entries.push(Entry { mono_ms: 0, utc_ms: 0, kind: EntryKind::Note, text: "x".repeat(1025), attachments: vec![] });
    assert_eq!(Block::decode_bounded(&encoded(&b), u32::MAX), Err(DecodeError::BadLength));
    let mut b = Block::new(1, 1, 0);
    b.entries.push(Entry { mono_ms: 0, utc_ms: 0, kind: EntryKind::Note, text: String::new(), attachments: vec![[0; 32]; 9] });
    assert_eq!(Block::decode_bounded(&encoded(&b), u32::MAX), Err(DecodeError::BadLength));
}

#[test]
fn every_truncation_is_refused() {
    let mut b = Block::new(1, 1, 0);
    for i in 0..10u64 {
        b.push_sample(1, Some(-1), i * 1000, Value::F64(i as f64 / 10.0));
        b.push_sample(2, None, i * 1000, Value::Position { lat_e7: i as i32, lon_e7: -(i as i32) });
    }
    let buf = encoded(&b);
    for n in 0..buf.len() {
        assert!(Block::decode_bounded(&buf[..n], u32::MAX).is_err(), "prefix {n}");
    }
}

#[test]
fn limits_and_versions_are_enforced() {
    let mut b = Block::new(1, 1, 0);
    for i in 0..10u64 {
        b.push_sample(1, None, i, Value::I64(i as i64));
    }
    let mut buf = encoded(&b);
    assert_eq!(Block::decode_bounded(&buf, 9), Err(DecodeError::TooManyRecords));
    buf.push(0);
    assert_eq!(Block::decode_bounded(&buf, u32::MAX), Err(DecodeError::Trailing));
    buf.pop();
    buf[0] = 1;
    assert_eq!(Block::decode_bounded(&buf, u32::MAX), Err(DecodeError::BadTag(1)));
}

#[test]
fn a_position_far_from_zero_packs_by_its_movement() {
    let mut b = Block::new(1, 1, 0);
    for i in 0..60u64 {
        b.push_sample(1, None, i * 1_000, Value::Position { lat_e7: 503_000_000 + 3 * i as i32, lon_e7: -12_000_000 - 2 * i as i32 });
    }
    let buf = encoded(&b);
    // Times step 1,000 ms (11 bits); positions step 3 and 2 (3-4 bits): far under 8 B a sample.
    assert!(buf.len() < 60 * 3, "{} bytes", buf.len());
    assert_eq!(round_trip(&b), b);
}

#[test]
fn an_overlong_varint_is_refused() {
    let b = Block::new(1, 1, 0);
    let mut buf = encoded(&b);
    // boot_id 1 written as 0x81 0x00 instead of 0x01.
    assert_eq!(buf[1], 0x01);
    buf.splice(1..2, [0x81, 0x00]);
    assert_eq!(Block::decode_bounded(&buf, u32::MAX), Err(DecodeError::Overflow));
}
```

Note `stable_key: 1_303_060_001` is PGN 130306, field 1.

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_block'`
Expected: FAIL to compile, "could not find `block` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod block;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/block.rs`:

```rust
//! Block codec v2 (spec 3.1, ADR 0007). A block is sealed every 5 s per class. Integer
//! sequences (times as offsets from the block's base, integers, positions, scaled floats) are
//! written as a series: the first value as a zigzag varint, then the deltas, zigzagged and bit
//! packed. A float column whose signal declares a decimal resolution (`scale`) is written as
//! integers in units of 10^scale; if any value is not finite or out of range the column is
//! written raw (XOR with the previous value, as v1). Varints must be in their shortest form,
//! so a block has exactly one encoding. A blob holds at most [`MAX_BLOB`] bytes; the encoder
//! and the decoder both refuse a longer one. Defines carry `scale` and `heartbeat_ms` (spec
//! 3.2); anchors carry validity and leap flags. Section 5 holds logbook entries (ADR 0015):
//! service, crew, laid-up periods, incidents and notes, signed and receipted like instrument
//! data.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::bitpack::{pack, unpack, unzigzag, zigzag};
use crate::error::DecodeError;
use crate::record::{AnchorSource, Gap, GapReason, Kind};
use crate::value::{Value, ValueType};
use crate::varint::{get_u64, put_u64};

pub const BLOCK_VERSION: u8 = 2;
pub const MAX_BLOCK_BYTES: usize = crate::block::MAX_BLOCK_BYTES;
pub const DEFAULT_HEARTBEAT_MS: u32 = 60_000;
/// 10^18 is the largest power of ten an i64 holds.
pub const MAX_SCALE: i8 = 18;
pub const MAX_ENTRY_TEXT: usize = 1024;
pub const MAX_ATTACHMENTS: usize = 8;
/// The longest blob value, in bytes: 16 KiB, the size of an artifact chunk (`MAX_CHUNK`).
pub const MAX_BLOB: usize = 16 * 1024;
/// Scaled integers stay within this, where an f64 is still exact.
const MAX_SCALED: f64 = 9.0e15;
const NO_SCALE: u8 = 0x80;

#[derive(Clone, Debug, PartialEq)]
pub struct Define {
    pub local_id: u32,
    pub stable_key: u64,
    pub path: String,
    pub source: u64,
    pub value_type: ValueType,
    pub unit: String,
    pub kind: Kind,
    pub scale: Option<i8>,
    pub heartbeat_ms: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Leap {
    None = 0,
    Insert = 1,
    Delete = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeAnchor {
    pub mono_ms: u64,
    pub utc_ms: u64,
    pub source: AnchorSource,
    pub quality: u8,
    pub valid: bool,
    pub leap: Leap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EntryKind {
    Note = 1,
    Service = 2,
    Crew = 3,
    LaidUpStart = 4,
    LaidUpEnd = 5,
    Incident = 6,
}

impl EntryKind {
    pub fn from_u8(v: u8) -> Option<EntryKind> {
        Some(match v {
            1 => EntryKind::Note,
            2 => EntryKind::Service,
            3 => EntryKind::Crew,
            4 => EntryKind::LaidUpStart,
            5 => EntryKind::LaidUpEnd,
            6 => EntryKind::Incident,
            _ => return None,
        })
    }
}

/// A logbook entry made on board. `utc_ms` is the time the user gave (an entry may describe
/// an earlier event); `mono_ms` is when it was entered. Attachments are SHA-256 hashes of
/// files kept elsewhere (invoices, photos).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub mono_ms: u64,
    pub utc_ms: u64,
    pub kind: EntryKind,
    pub text: String,
    pub attachments: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Column {
    pub local_id: u32,
    pub value_type: ValueType,
    pub scale: Option<i8>,
    pub samples: Vec<(u64, Value)>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Block {
    pub boot_id: u32,
    pub table_version: u32,
    pub base_mono_ms: u64,
    pub defines: Vec<Define>,
    pub anchors: Vec<TimeAnchor>,
    pub gaps: Vec<Gap>,
    pub entries: Vec<Entry>,
    pub columns: Vec<Column>,
}

fn pow10(exp: u8) -> f64 {
    let mut p = 1.0f64;
    for _ in 0..exp {
        p *= 10.0;
    }
    p
}

/// Round half away from zero, without `std`.
fn round(x: f64) -> f64 {
    if x >= 0.0 { (x + 0.5) as i64 as f64 } else { (x - 0.5) as i64 as f64 }
}

fn to_units(x: f64, scale: i8) -> Option<i64> {
    let p = pow10(scale.unsigned_abs());
    let q = if scale <= 0 { x * p } else { x / p };
    if !q.is_finite() || !(-MAX_SCALED..=MAX_SCALED).contains(&q) {
        return None;
    }
    Some(round(q) as i64)
}

fn from_units(q: i64, scale: i8) -> f64 {
    let p = pow10(scale.unsigned_abs());
    if scale <= 0 { q as f64 / p } else { q as f64 * p }
}

/// The column as scaled integers, if it declares a scale and every value fits.
fn scaled(c: &Column) -> Option<(i8, Vec<i64>)> {
    let scale = c.scale?;
    if !(-MAX_SCALE..=MAX_SCALE).contains(&scale) || !matches!(c.value_type, ValueType::F32 | ValueType::F64) {
        return None;
    }
    let units = c
        .samples
        .iter()
        .map(|(_, v)| match v {
            Value::F64(x) => to_units(*x, scale),
            Value::F32(x) => to_units(f64::from(*x), scale),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    Some((scale, units))
}

/// A series of integers: the first as a zigzag varint, then the deltas between neighbours,
/// zigzagged and bit packed. Writing the first value apart keeps a large starting value (a
/// latitude, an engine-hours counter) from widening every delta of the column.
fn put_series(out: &mut Vec<u8>, values: &[i64]) {
    let Some((first, rest)) = values.split_first() else {
        return;
    };
    put_u64(out, zigzag(*first));
    let mut prev = *first;
    let deltas: Vec<u64> = rest
        .iter()
        .map(|x| {
            let d = zigzag(x.wrapping_sub(prev));
            prev = *x;
            d
        })
        .collect();
    pack(out, &deltas);
}

fn varint_len(v: u64) -> usize {
    (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
}

/// A LEB128 varint in its shortest form only, so one block or frame has one encoding.
pub(crate) fn get_varint(buf: &[u8], pos: &mut usize) -> Result<u64, DecodeError> {
    let start = *pos;
    let v = get_u64(buf, pos)?;
    if *pos - start != varint_len(v) {
        return Err(DecodeError::Overflow);
    }
    Ok(v)
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    put_u64(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

impl Block {
    pub fn new(boot_id: u32, table_version: u32, base_mono_ms: u64) -> Self {
        Self {
            boot_id,
            table_version,
            base_mono_ms,
            ..Self::default()
        }
    }

    pub fn record_count(&self) -> u32 {
        let samples: usize = self.columns.iter().map(|c| c.samples.len()).sum();
        (self.defines.len() + self.anchors.len() + self.gaps.len() + self.entries.len() + samples) as u32
    }

    /// Append to the last column of this signal if it has the same type and scale, else
    /// start a new one.
    pub fn push_sample(&mut self, local_id: u32, scale: Option<i8>, mono_ms: u64, value: Value) {
        let value_type = value.value_type();
        match self.columns.iter().rposition(|c| c.local_id == local_id) {
            Some(i) if self.columns[i].value_type == value_type && self.columns[i].scale == scale => {
                self.columns[i].samples.push((mono_ms, value));
            }
            _ => self.columns.push(Column {
                local_id,
                value_type,
                scale,
                samples: vec![(mono_ms, value)],
            }),
        }
    }

    /// Append the block to `out`. A blob longer than [`MAX_BLOB`] is refused with
    /// `BadLength`, the error the decoder gives for it, and `out` is left as it was.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        let blob_over_cap = self
            .columns
            .iter()
            .filter(|c| c.value_type == ValueType::Blob)
            .flat_map(|c| &c.samples)
            .any(|(_, v)| matches!(v, Value::Blob(b) if b.len() > MAX_BLOB));
        if blob_over_cap {
            return Err(DecodeError::BadLength);
        }

        out.push(BLOCK_VERSION);
        put_u64(out, u64::from(self.boot_id));
        put_u64(out, u64::from(self.table_version));
        put_u64(out, self.base_mono_ms);

        put_u64(out, self.defines.len() as u64);
        for d in &self.defines {
            put_u64(out, u64::from(d.local_id));
            put_u64(out, d.stable_key);
            put_str(out, &d.path);
            put_u64(out, d.source);
            out.push(d.value_type as u8);
            put_str(out, &d.unit);
            out.push(d.kind as u8);
            out.push(d.scale.map_or(NO_SCALE, |s| s as u8));
            put_u64(out, u64::from(d.heartbeat_ms));
        }

        put_u64(out, self.anchors.len() as u64);
        for a in &self.anchors {
            put_u64(out, a.mono_ms);
            put_u64(out, a.utc_ms);
            out.push(a.source as u8);
            out.push(a.quality);
            out.push(u8::from(a.valid) | (a.leap as u8) << 1);
        }

        put_u64(out, self.gaps.len() as u64);
        for g in &self.gaps {
            out.push(g.reason as u8);
            out.push(g.lost_class);
            put_u64(out, u64::from(g.from_boot));
            put_u64(out, g.from_mono_ms);
            put_u64(out, g.to_mono_ms);
            put_u64(out, g.lost_first_seq);
            put_u64(out, g.lost_records);
        }

        // Section 5: logbook entries.
        put_u64(out, self.entries.len() as u64);
        for e in &self.entries {
            put_u64(out, e.mono_ms);
            put_u64(out, e.utc_ms);
            out.push(e.kind as u8);
            put_str(out, &e.text);
            put_u64(out, e.attachments.len() as u64);
            for a in &e.attachments {
                out.extend_from_slice(a);
            }
        }

        put_u64(out, self.columns.len() as u64);
        for c in &self.columns {
            put_u64(out, u64::from(c.local_id));
            out.push(c.value_type as u8);
            put_u64(out, c.samples.len() as u64);
            let scaled = scaled(c);
            match &scaled {
                Some((scale, _)) => {
                    out.push(1);
                    out.push(*scale as u8);
                }
                None => out.push(0),
            }
            let times: Vec<i64> = c.samples.iter().map(|(t, _)| t.wrapping_sub(self.base_mono_ms) as i64).collect();
            put_series(out, &times);
            match scaled {
                Some((_, units)) => put_series(out, &units),
                None => encode_raw(out, c),
            }
        }
        Ok(())
    }

    pub fn decode_bounded(buf: &[u8], max_records: u32) -> Result<Block, DecodeError> {
        let mut r = Reader {
            buf,
            pos: 0,
            records_left: u64::from(max_records),
        };
        let version = r.u8()?;
        if version != BLOCK_VERSION {
            return Err(DecodeError::BadTag(version));
        }
        let mut block = Block::new(r.u32()?, r.u32()?, r.u64()?);

        for _ in 0..r.records()? {
            let local_id = r.u32()?;
            let stable_key = r.u64()?;
            let path = r.string()?;
            let source = r.u64()?;
            let value_type = r.value_type()?;
            let unit = r.string()?;
            let kind = r.u8()?;
            let kind = Kind::from_u8(kind).ok_or(DecodeError::BadTag(kind))?;
            let scale = r.scale_byte()?;
            let heartbeat_ms = r.u32()?;
            block.defines.push(Define {
                local_id,
                stable_key,
                path,
                source,
                value_type,
                unit,
                kind,
                scale,
                heartbeat_ms,
            });
        }

        for _ in 0..r.records()? {
            let mono_ms = r.u64()?;
            let utc_ms = r.u64()?;
            let source = r.u8()?;
            let source = AnchorSource::from_u8(source).ok_or(DecodeError::BadTag(source))?;
            let quality = r.u8()?;
            let flags = r.u8()?;
            let leap = match (flags >> 1) & 0b11 {
                0 => Leap::None,
                1 => Leap::Insert,
                2 => Leap::Delete,
                _ => return Err(DecodeError::BadTag(flags)),
            };
            if flags & !0b111 != 0 {
                return Err(DecodeError::BadTag(flags));
            }
            block.anchors.push(TimeAnchor {
                mono_ms,
                utc_ms,
                source,
                quality,
                valid: flags & 1 == 1,
                leap,
            });
        }

        for _ in 0..r.records()? {
            let reason = r.u8()?;
            let reason = GapReason::from_u8(reason).ok_or(DecodeError::BadTag(reason))?;
            block.gaps.push(Gap {
                reason,
                lost_class: r.u8()?,
                from_boot: r.u32()?,
                from_mono_ms: r.u64()?,
                to_mono_ms: r.u64()?,
                lost_first_seq: r.u64()?,
                lost_records: r.u64()?,
            });
        }

        for _ in 0..r.records()? {
            let mono_ms = r.u64()?;
            let utc_ms = r.u64()?;
            let kind = r.u8()?;
            let kind = EntryKind::from_u8(kind).ok_or(DecodeError::BadTag(kind))?;
            let text = r.string()?;
            if text.len() > MAX_ENTRY_TEXT {
                return Err(DecodeError::BadLength);
            }
            let n = r.u64()?;
            if n > MAX_ATTACHMENTS as u64 {
                return Err(DecodeError::BadLength);
            }
            let mut attachments = Vec::with_capacity(n as usize);
            for _ in 0..n {
                let mut a = [0u8; 32];
                a.copy_from_slice(r.bytes(32)?);
                attachments.push(a);
            }
            block.entries.push(Entry {
                mono_ms,
                utc_ms,
                kind,
                text,
                attachments,
            });
        }

        for _ in 0..r.count()? {
            let local_id = r.u32()?;
            let value_type = r.value_type()?;
            let n = r.records()?;
            let scale = match r.u8()? {
                0 => None,
                1 => {
                    let s = r.u8()? as i8;
                    if !(-MAX_SCALE..=MAX_SCALE).contains(&s) || !matches!(value_type, ValueType::F32 | ValueType::F64) {
                        return Err(DecodeError::BadTag(s as u8));
                    }
                    Some(s)
                }
                other => return Err(DecodeError::BadTag(other)),
            };
            let base = block.base_mono_ms;
            let times: Vec<u64> = r.series(n)?.into_iter().map(|t| base.wrapping_add(t as u64)).collect();
            let values = match scale {
                Some(s) => r
                    .series(n)?
                    .into_iter()
                    .map(|q| match value_type {
                        ValueType::F32 => Value::F32(from_units(q, s) as f32),
                        _ => Value::F64(from_units(q, s)),
                    })
                    .collect(),
                None => decode_raw(&mut r, value_type, n)?,
            };
            block.columns.push(Column {
                local_id,
                value_type,
                scale,
                samples: times.into_iter().zip(values).collect(),
            });
        }

        if r.pos != buf.len() {
            return Err(DecodeError::Trailing);
        }
        Ok(block)
    }
}

fn encode_raw(out: &mut Vec<u8>, c: &Column) {
    match c.value_type {
        ValueType::F64 => {
            let mut prev = 0u64;
            for (_, v) in &c.samples {
                let bits = if let Value::F64(x) = v { x.to_bits() } else { 0 };
                out.extend_from_slice(&(bits ^ prev).to_le_bytes());
                prev = bits;
            }
        }
        ValueType::F32 => {
            let mut prev = 0u32;
            for (_, v) in &c.samples {
                let bits = if let Value::F32(x) = v { x.to_bits() } else { 0 };
                out.extend_from_slice(&(bits ^ prev).to_le_bytes());
                prev = bits;
            }
        }
        ValueType::I64 => {
            let ints: Vec<i64> = c.samples.iter().map(|(_, v)| if let Value::I64(x) = v { *x } else { 0 }).collect();
            put_series(out, &ints);
        }
        ValueType::Bool => {
            let bits: Vec<u64> = c.samples.iter().map(|(_, v)| u64::from(matches!(v, Value::Bool(true)))).collect();
            pack(out, &bits);
        }
        ValueType::Enum => {
            let values: Vec<u64> = c.samples.iter().map(|(_, v)| if let Value::Enum(x) = v { u64::from(*x) } else { 0 }).collect();
            pack(out, &values);
        }
        ValueType::Position => {
            let (lats, lons): (Vec<i64>, Vec<i64>) = c
                .samples
                .iter()
                .map(|(_, v)| match v {
                    Value::Position { lat_e7, lon_e7 } => (i64::from(*lat_e7), i64::from(*lon_e7)),
                    _ => (0, 0),
                })
                .unzip();
            put_series(out, &lats);
            put_series(out, &lons);
        }
        ValueType::Blob => {
            for (_, v) in &c.samples {
                let bytes: &[u8] = if let Value::Blob(b) = v { b } else { &[] };
                put_u64(out, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
        }
    }
}

fn decode_raw(r: &mut Reader<'_>, value_type: ValueType, n: usize) -> Result<Vec<Value>, DecodeError> {
    let mut values = Vec::with_capacity(n);
    match value_type {
        ValueType::F64 => {
            let mut prev = 0u64;
            for _ in 0..n {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(r.bytes(8)?);
                prev ^= u64::from_le_bytes(raw);
                values.push(Value::F64(f64::from_bits(prev)));
            }
        }
        ValueType::F32 => {
            let mut prev = 0u32;
            for _ in 0..n {
                let mut raw = [0u8; 4];
                raw.copy_from_slice(r.bytes(4)?);
                prev ^= u32::from_le_bytes(raw);
                values.push(Value::F32(f32::from_bits(prev)));
            }
        }
        ValueType::I64 => {
            for x in r.series(n)? {
                values.push(Value::I64(x));
            }
        }
        ValueType::Bool => {
            for b in unpack(r.buf, &mut r.pos, n)? {
                match b {
                    0 => values.push(Value::Bool(false)),
                    1 => values.push(Value::Bool(true)),
                    _ => return Err(DecodeError::BadTag(b as u8)),
                }
            }
        }
        ValueType::Enum => {
            for x in unpack(r.buf, &mut r.pos, n)? {
                values.push(Value::Enum(u32::try_from(x).map_err(|_| DecodeError::Overflow)?));
            }
        }
        ValueType::Position => {
            let lats = r.series(n)?;
            let lons = r.series(n)?;
            for (lat, lon) in lats.into_iter().zip(lons) {
                values.push(Value::Position {
                    lat_e7: i32::try_from(lat).map_err(|_| DecodeError::Overflow)?,
                    lon_e7: i32::try_from(lon).map_err(|_| DecodeError::Overflow)?,
                });
            }
        }
        ValueType::Blob => {
            for _ in 0..n {
                let len = r.count()?;
                if len > MAX_BLOB {
                    return Err(DecodeError::BadLength);
                }
                values.push(Value::Blob(r.bytes(len)?.to_vec()));
            }
        }
    }
    Ok(values)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    records_left: u64,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        let b = *self.buf.get(self.pos).ok_or(DecodeError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        get_varint(self.buf, &mut self.pos)
    }

    /// `n` integers written by `put_series`.
    fn series(&mut self, n: usize) -> Result<Vec<i64>, DecodeError> {
        if n == 0 {
            return Ok(Vec::new());
        }
        let first = unzigzag(self.u64()?);
        let deltas = unpack(self.buf, &mut self.pos, n - 1)?;
        let mut out = Vec::with_capacity(n);
        out.push(first);
        let mut prev = first;
        for d in deltas {
            prev = prev.wrapping_add(unzigzag(d));
            out.push(prev);
        }
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        u32::try_from(self.u64()?).map_err(|_| DecodeError::Overflow)
    }

    /// A count or length: never more than the bytes left, checked before allocating.
    fn count(&mut self) -> Result<usize, DecodeError> {
        let n = self.u64()?;
        if n > self.remaining() as u64 {
            return Err(DecodeError::BadLength);
        }
        Ok(n as usize)
    }

    /// A count of records, also held against the block's record allowance.
    fn records(&mut self) -> Result<usize, DecodeError> {
        let n = self.u64()?;
        if n > self.records_left {
            return Err(DecodeError::TooManyRecords);
        }
        // A packed column of zeros takes one byte for any count, so the allowance, not the
        // input length, bounds what is allocated.
        self.records_left -= n;
        Ok(n as usize)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.remaining() {
            return Err(DecodeError::Truncated);
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn string(&mut self) -> Result<String, DecodeError> {
        let n = self.count()?;
        core::str::from_utf8(self.bytes(n)?)
            .map(String::from)
            .map_err(|_| DecodeError::BadUtf8)
    }

    fn value_type(&mut self) -> Result<ValueType, DecodeError> {
        let tag = self.u8()?;
        ValueType::from_u8(tag).ok_or(DecodeError::BadTag(tag))
    }

    fn scale_byte(&mut self) -> Result<Option<i8>, DecodeError> {
        let b = self.u8()?;
        if b == NO_SCALE {
            return Ok(None);
        }
        let s = b as i8;
        if !(-MAX_SCALE..=MAX_SCALE).contains(&s) {
            return Err(DecodeError::BadTag(b));
        }
        Ok(Some(s))
    }
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_block && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 9 tests pass; check clean.

Callers of `decode_bounded` must pass a real allowance (the gateway's decoder passes the frame's record count, plan 3): with `u32::MAX` a hostile block of zero-width columns could ask for a huge allocation. The tests use `u32::MAX` only on blocks they built.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/v2_block.rs
git commit -m "sl-proto: block codec v2 with bit packing, decimal scaling, heartbeats, anchor flags and logbook entries"
```

---

### Task 10: Device-signed frames and the third-party check

**Files:**
- Create: `crates/sl-proto/src/v2/frame.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod frame;`)
- Test: `crates/sl-proto/tests/v2_frame.rs`

**Interfaces:**
- Consumes: `signed::{Kind, seal_one, open_one}`, `cbor`, `block::{Block, Entry, get_varint}`, `crate::record::Gap`, `crate::compress::{Compression, compress, decompress}`, `crate::ids::Class`, `crate::varint::put_u64`, `identity::IdentityCert`, `device_cert::DeviceCert`, `trust::TrustStore::device_ok`, `crate::auth::Signer`, `sha2`.
- Produces: `frame::{MAX_FRAME_BLOCKS_BYTES, MAX_FRAME_BYTES, ChainHash (= [u8; 32]), block_hash, chain_hash, SealedBlock, FrameHeader, Summary, Frame, seal, open, verify_chain, verify_chain_at}`:
  - `block_hash(&[u8]) -> ChainHash` and `chain_hash(&ChainHash, u64 /* first_seq */, u32 /* count */, &ChainHash) -> ChainHash`: SHA-256 with domain prefixes `serenlink/v2/block\0` and `serenlink/v2/chain\0`; sl-core adopts them in plan 2
  - `SealedBlock { first_seq: u64, count: u32, encoded: Vec<u8> }`
  - `FrameHeader { device_id: [u8; 16], epoch: [u8; 16], class: Class, first_seq: u64, end_seq: u64, chain_before: ChainHash, chain_after: ChainHash, compression: Compression, boot_ids: Vec<u32> }`
  - `Summary { data_utc_ms: Option<(u64, u64)>, unanchored_samples: u64, gaps: Vec<Gap>, entries: Vec<Entry> }`: what the blocks say, for a verifier's report; UTC comes only from the blocks' valid anchors
  - `Frame { header: FrameHeader, blocks: Vec<SealedBlock>, summary: Summary }`
  - `seal(&FrameHeader /* end_seq and chain_after are computed, the passed values ignored */, &[SealedBlock], &dyn Signer) -> Result<Vec<u8>, Refusal>`
  - `open(&[u8], &[u8; 32]) -> Result<Frame, Refusal>`: decodes every block with its count as the allowance, and refuses a block whose record count differs from the header's count or whose boot is not in `boot_ids`
  - `verify_chain_at(&[u8], &[u8], &[u8], &TrustStore, Option<u64> /* proven registration time */) -> Result<(Frame, DeviceCert), Refusal>` (frame, device cert, identity cert, store): refuses a device whose hardware id is outside the identity certificate's `hardware_ids` (`WrongHardware`) and a revoked device (`device_ok`)
  - `verify_chain(…)` is `verify_chain_at(…, None)`

> **Amended 2026-12-15 (#62).** `seal` refuses, as `Malformed`, the boot ids `open` refuses (spec 3.3, CDDL key 9 `[1*16 u32]`): an empty `boot_ids`, and a block whose boot is not listed, read with `block::boot_id` (`pub(crate)`, the version byte and boot id read by the same `Reader` step `Block::decode_bounded` uses, so the two cannot drift) without decoding the rest; a block that does not name its boot (wrong version, truncated, overlong varint, over `u32`) is refused too. It checks boots after the byte cap, so an oversized frame stays `TooLarge`. The code below does not include it, and its `header_claims_are_checked_against_the_blocks` can no longer make the unlisted-boot frame with `seal`: `frame.rs` and `v2_frame.rs` in the repository are the reference, where that case is signed by hand (`hand_sealed`) and the test `seal_refuses_boot_ids_open_would_refuse` covers `seal`.

> **Amended 2026-12-16 (#52).** The code below maps each sample to UTC by scanning every anchor, O(samples × anchors): at the record cap, about 8 × 10^8 anchor visits for one frame, which a gateway or verifier spends on any device owner's frame. `summarise` now sorts the valid anchors once by (boot, mono), stably, and finds each sample's anchor with one `partition_point`: O((anchors + samples) · log anchors). Which anchor a sample maps to is unchanged, ties included: the latest anchor of its boot at or before it, the last in the frame of those tied on mono; else the earliest, the first of those tied. `frame.rs` in the repository is the reference. `v2_frame.rs` keeps the code below as `reference_summary`, and checks the summary against it in `anchors_tied_on_mono_resolve_in_frame_order`, `the_summary_equals_the_reference_over_many_anchors_and_samples` and the property test `the_summary_equals_the_reference`; `a_frame_at_its_record_cap_of_anchors_and_samples_is_summarised` runs the worst case.

> **Amended 2026-12-17 (#111, owner's decision).** `IdentityCert::sign` returns a `Result` (Task 4's #111 amendment); the test code below takes its bytes without unwrapping, and `v2_frame.rs` in the repository unwraps them.

> **Amended 2026-12-18 (#122, owner's decision).** `verify_chain_at` gains a sixth parameter, `cert_registered_ms: Option<u64>`, the device certificate's proven registration time. It opens the identity with `IdentityCert::open_at` at that time (Task 7's #122 amendment), and `verify_chain` passes `None` for both times. The frame's `registered_ms` still governs device revocations. `a_third_party_checks_frame_device_identity_and_store` in `v2_frame.rs` runs an identity under an identity floor step: a certificate registered before the step stands whatever the frame's time.

> **Amended 2026-12-22 (#146, G23).** Spec 3.3 states the limits the code already enforces: 1 to 16 boot ids, and a signed frame of at most 264 KiB (`MAX_FRAME_BYTES`, the 256 KiB of blocks plus 8 KiB). Text only; no code changed.

> **Amended 2026-12-22 (#145, G10, owner's decision of 2026-12-18).** A header's boot ids are a set (spec 1.5, 3.3): `open` and `seal` refuse ids not strictly ascending as `NonCanonical`, where the #62 amendment above let `seal` take them in any order, and a listed boot id that no block uses as `Malformed`. `seal` does not sort them. The tests are `a_frames_boot_ids_are_strictly_ascending_and_all_used` and `seal_refuses_boot_ids_open_would_refuse`.

> **Amended 2026-12-22 (#145, G13, owner's decision of 2026-12-18).** Compressed blocks are exactly one zstd frame (spec 3.3). `open` reads them with `compress::decompress_one`, new and crate-internal, not `decompress`: libzstd's one-call decompression takes any number of frames, skips skippable ones, and as the `zstd` crate builds it reads the formats from before 1.0. A second, skippable or older frame, trailing bytes, and a cut or corrupt frame (reported as `TooLarge` before) are `Malformed`; output over the cap, or a stated size over it, is `TooLarge`. `decompress` keeps v1's behaviour: v1's recorder uses it. The test is `compressed_blocks_are_exactly_one_zstd_frame`.

> **Amended 2026-12-22 (#145, G14).** `open` no longer reports every block error as `Malformed`: `block_refusal` maps Task 9's `NonCanonical` to `Refusal::NonCanonical`, `UnsupportedVersion` to `Unsupported` and the rest to `Malformed`, for the framing's varints too, as spec 7 says. `seal` refuses a block that does not name its boot the same way, superseding the #62 amendment above. The test is `a_frame_refuses_a_block_for_the_reason_the_spec_gives`.

> **Amended 2026-12-22 (#132, G15).** `a_frame_refuses_a_block_for_the_reason_the_spec_gives` gains Task 9's new refusals of the same date: samples out of time order are `NonCanonical`, and two defines of one local id, a lost class of 3, a gap that ends before it starts and a column of another type than its define are `Malformed`. `block_refusal` is unchanged.

> **Amended 2026-12-22 (#66, owner's decisions of 2026-12-22).** Spec 3.5 states the rule `Anchors::to_utc` and `summarise` already implement for a sample's UTC time, the data's UTC range and the samples with none, and spec 3.3 that `open` refuses as malformed a block given a record count of 0 or of 2^32 or more. Text only; no code changed.

> **Amended 2026-12-22 (#147, G12).** `seal` decodes every block, bounded by its count, and refuses it as `open` does; a block whose count is not its records is `Malformed`. Both use one function, `checked_block`, and `block::boot_id` (#62 above) is gone. `MAX_FRAME_BYTES` is checked on the signed frame, not the payload. The code below does not include it; the tests are `seal_refuses_a_block_whose_count_is_not_its_records` and `a_frame_refuses_a_block_for_the_reason_the_spec_gives`, which now runs every case through `seal`.

> **Amended 2026-12-22 (#153, owner's decision).** A compressed frame's zstd window is at most 8 MiB (spec 3.3). `compress::decompress_one` (the #145 amendment above) reads the window byte from the frame's header before decompressing and `open` refuses a larger window as `TooLarge`; `decompress`, v1's, has no such limit. A single-segment frame has no window byte, its window being its content size, so the stated content size is read from the header too and held to the 256 KiB cap: libzstd's `ZSTD_getFrameContentSize` returns 2^64 - 1 and 2^64 - 2 for "not stated" and "error", so a header stating either passed the cap. The tests are `a_zstd_window_is_at_most_8_mib`, over every window byte, and `a_stated_content_size_over_the_cap_is_too_large`.

> **Amended 2026-12-24 (#176).** `sl-proto` needs `zstd` 0.13.6 or later, not any 0.13: it is the first with libzstd 1.6.0, whose one-call decompression refuses a block that decompresses to more than the smaller of the window and 128 KiB (RFC 8878, 3.1.1.2.4) as corrupt, so `open` refuses the frame as `Malformed`. libzstd 1.5.7 did not check there what a block decompresses to. The version is in `Cargo.toml` and not only in `Cargo.lock`, since what builds on these crates has a lockfile of its own. The tests are `a_zstd_block_is_at_most_the_window_and_128_kib` and `a_zstd_compressed_block_is_at_least_2_bytes`.

> **Amended 2026-12-25 (#213).** libzstd's `dstSize_tooSmall` does not only mean an output over `max_len`: it is also what some blocks that decompress to more than the maximum block size give, whatever room is left. `decompress` returned `BadLength` for both, so `open` refused such a frame as `TooLarge`; it is now `Malformed`. In a frame that states its size, already held to the cap, the error is always malformed: the block is over the maximum, or the output passes the stated size. One that states none is decompressed again, a block at a time, up to the first block that ends past the cap (`passes`), with the window lowered to 512 KiB so that no more is allocated than the cap needs; it is `TooLarge` only if it gets there before an error. So for a frame that is both malformed and over the cap, the first fault in the frame's order gives the reason. Which frames are refused is unchanged. The test is `a_zstd_frame_is_too_large_only_when_its_output_passes_the_cap`.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_frame.rs`:

```rust
mod common;

use common::secret;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::record::AnchorSource;
use sl_proto::v2::block::{Block, Leap, TimeAnchor};
use sl_proto::v2::cbor::{self, bytes, map, uint};
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame::{FrameHeader, SealedBlock, open, seal, verify_chain, verify_chain_at};
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::refusal::Refusal;
use sl_proto::v2::release::Roles;
use sl_proto::v2::signed::{Kind, seal_one};
use sl_proto::v2::trust::{DeviceRevocation, Thresholds, TrustStore};
use sl_proto::value::Value;

fn blocks(n: u64, first_seq: u64) -> Vec<SealedBlock> {
    (0..n)
        .scan(first_seq, |seq, i| {
            let mut b = Block::new(1, 1, i * 5_000);
            for j in 0..3u64 {
                b.push_sample(1, Some(-2), i * 5_000 + j * 1_000, Value::F64(12.5 + j as f64));
            }
            let mut encoded = Vec::new();
            b.encode(&mut encoded).unwrap();
            let sealed = SealedBlock { first_seq: *seq, count: b.record_count(), encoded };
            *seq += u64::from(sealed.count);
            Some(sealed)
        })
        .collect()
}

fn header(compression: Compression) -> FrameHeader {
    FrameHeader {
        device_id: [7; 16],
        epoch: [2; 16],
        class: Class::P1,
        first_seq: 100,
        end_seq: 0,
        chain_before: [0; 32],
        chain_after: [0; 32],
        compression,
        boot_ids: vec![1],
    }
}

#[test]
fn a_frame_round_trips_with_its_blocks_and_chain() {
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(12, 100);
    let signed = seal(&header(Compression::None), &bs, &device).unwrap();
    let f = open(&signed, &device.public_key()).unwrap();
    assert_eq!(f.blocks, bs);
    assert_eq!(f.header.first_seq, 100);
    assert_eq!(f.header.end_seq, 136);
    assert_eq!(f.header.class, Class::P1);
}

#[cfg(feature = "zstd")]
#[test]
fn a_compressed_frame_round_trips_and_is_smaller() {
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(12, 100);
    let plain = seal(&header(Compression::None), &bs, &device).unwrap();
    let packed = seal(&header(Compression::Zstd), &bs, &device).unwrap();
    assert_eq!(open(&packed, &device.public_key()).unwrap().blocks, bs);
    assert!(packed.len() < plain.len());
}

#[test]
fn blocks_that_do_not_follow_each_other_are_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let mut bs = blocks(3, 100);
    bs[2].first_seq += 1;
    assert_eq!(seal(&header(Compression::None), &bs, &device), Err(Refusal::Malformed));
    let bs = blocks(3, 101);
    assert_eq!(seal(&header(Compression::None), &bs, &device), Err(Refusal::Malformed));
}

#[test]
fn a_frame_whose_chain_does_not_match_is_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let bs = blocks(1, 100);
    let mut body = Vec::new();
    sl_proto::varint::put_u64(&mut body, u64::from(bs[0].count));
    sl_proto::varint::put_u64(&mut body, bs[0].encoded.len() as u64);
    body.extend_from_slice(&bs[0].encoded);
    let payload = cbor::encode(&map(vec![
        (1, bytes(&[7; 16])),
        (2, bytes(&[2; 16])),
        (3, uint(1)),
        (4, uint(100)),
        (5, uint(100 + u64::from(bs[0].count))),
        (6, bytes(&[0; 32])),
        (7, bytes(&[9; 32])),
        (8, uint(0)),
        (9, sl_proto::v2::coset::cbor::value::Value::Array(vec![uint(1)])),
        (10, bytes(&body)),
    ]));
    let signed = seal_one(Kind::Frame, payload, &device);
    assert_eq!(open(&signed, &device.public_key()).err(), Some(Refusal::BrokenChain));
}

#[test]
fn another_device_key_is_refused_and_every_byte_change_too() {
    let device = KeySigner::from_seed([5; 32]);
    let signed = seal(&header(Compression::None), &blocks(2, 100), &device).unwrap();
    assert_eq!(open(&signed, &KeySigner::from_seed([6; 32]).public_key()).err(), Some(Refusal::BadSignature));
    for i in 0..signed.len() {
        let mut m = signed.clone();
        m[i] ^= 0x01;
        assert!(open(&m, &device.public_key()).is_err(), "byte {i}");
    }
}

#[test]
fn too_many_block_bytes_are_refused() {
    let device = KeySigner::from_seed([5; 32]);
    let big = vec![SealedBlock { first_seq: 100, count: 1, encoded: vec![0; 256 * 1024 + 1] }];
    assert_eq!(seal(&header(Compression::None), &big, &device), Err(Refusal::TooLarge));
}

#[test]
fn a_third_party_checks_frame_device_identity_and_store() {
    let release = secret(1);
    let store = TrustStore {
        version: 1,
        fresh_until_ms: u64::MAX,
        release_keys: vec![release.public(Roles::ALL)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        revoked_devices: vec![DeviceRevocation { serial: 13, from_ms: 5_000 }],
    };
    let identity = KeySigner::from_seed([9; 32]);
    let identity_cert = |hardware_ids: Vec<String>| {
        IdentityCert { public_key: identity.public_key(), hostnames: vec!["gateway.example".into()], serial: 2, hardware_ids }
            .sign(&[&release])
    };
    let any = identity_cert(vec![]);
    let device = KeySigner::from_seed([5; 32]);
    let device_cert = |device_id: [u8; 16], serial: u64| {
        DeviceCert { public_key: device.public_key(), device_id, hardware_id: "signalk-wasm".into(), serial }.sign(&identity)
    };
    let frame = seal(&header(Compression::None), &blocks(2, 100), &device).unwrap();

    assert!(verify_chain(&frame, &device_cert([7; 16], 12), &any, &store).is_ok());
    assert_eq!(verify_chain(&frame, &device_cert([8; 16], 12), &any, &store).err(), Some(Refusal::WrongDevice));
    // Revoked from 5,000 ms: refused without a proven time, kept for data registered before.
    assert_eq!(verify_chain(&frame, &device_cert([7; 16], 13), &any, &store).err(), Some(Refusal::Revoked));
    assert!(verify_chain_at(&frame, &device_cert([7; 16], 13), &any, &store, Some(4_999)).is_ok());
    // An identity scoped to other hardware cannot vouch for this device.
    let pi_only = identity_cert(vec!["pi-linux-arm64".into()]);
    assert_eq!(verify_chain(&frame, &device_cert([7; 16], 12), &pi_only, &store).err(), Some(Refusal::WrongHardware));
}

#[test]
fn header_claims_are_checked_against_the_blocks() {
    let device = KeySigner::from_seed([5; 32]);
    // A block whose stated count is not its record count.
    let mut bs = blocks(1, 100);
    bs[0].count += 1;
    let signed = seal(&header(Compression::None), &bs, &device).unwrap();
    assert_eq!(open(&signed, &device.public_key()).err(), Some(Refusal::Malformed));
    // A block from a boot the header does not list.
    let mut h = header(Compression::None);
    h.boot_ids = vec![2];
    let signed = seal(&h, &blocks(1, 100), &device).unwrap();
    assert_eq!(open(&signed, &device.public_key()).err(), Some(Refusal::Malformed));
}

#[test]
fn the_summary_maps_samples_to_utc_by_the_anchors() {
    let device = KeySigner::from_seed([5; 32]);
    let mut b = Block::new(1, 1, 10_000);
    b.anchors.push(TimeAnchor { mono_ms: 10_000, utc_ms: 1_796_000_000_000, source: AnchorSource::Gnss, quality: 3, valid: true, leap: Leap::None });
    for t in [10_500u64, 14_000] {
        b.push_sample(1, None, t, Value::I64(1));
    }
    let mut encoded = Vec::new();
    b.encode(&mut encoded).unwrap();
    let sealed = vec![SealedBlock { first_seq: 100, count: b.record_count(), encoded }];
    let f = open(&seal(&header(Compression::None), &sealed, &device).unwrap(), &device.public_key()).unwrap();
    assert_eq!(f.summary.data_utc_ms, Some((1_796_000_000_500, 1_796_000_004_000)));
    assert_eq!(f.summary.unanchored_samples, 0);
    // The fixture's blocks carry no anchor: their samples have no UTC time.
    let f = open(&seal(&header(Compression::None), &blocks(2, 100), &device).unwrap(), &device.public_key()).unwrap();
    assert_eq!(f.summary.data_utc_ms, None);
    assert_eq!(f.summary.unanchored_samples, 6);
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_frame'`
Expected: FAIL to compile, "could not find `frame` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod frame;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/frame.rs`:

```rust
//! Frames (spec 3.3, ADR 0004–0005): the unit of upload, acknowledgement and signature. A
//! frame carries one class's contiguous sealed blocks (up to 60 s of them, plus backlog) as
//! a COSE_Sign1 signed by the device key. Its header names the device, epoch, class,
//! sequence range and the chain hash before the first block and after the last; a verifier
//! recomputes the chain from the blocks, so one signature covers content, order and
//! continuity, and the blocks' time anchors carry the timeline.
//!
//! v2 hashes are full SHA-256 with a domain prefix: the device owner chooses what is hashed,
//! so continuity across frames must not rest on a truncated hash.
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use sha2::{Digest, Sha256};

use super::block::{Block, Entry, get_varint};
use super::cbor::{self, bytes, map, uint};
use super::device_cert::DeviceCert;
use super::identity::IdentityCert;
use super::refusal::Refusal;
use super::signed::{self, Kind};
use super::trust::TrustStore;
use crate::auth::Signer;
use crate::compress::{Compression, compress, decompress};
use crate::error::DecodeError;
use crate::ids::Class;
use crate::record::Gap;
use crate::varint::put_u64;

/// The blocks of one frame, before compression.
pub const MAX_FRAME_BLOCKS_BYTES: usize = 256 * 1024;
/// A whole signed frame: the blocks, their framing, the header and the signature.
pub const MAX_FRAME_BYTES: usize = MAX_FRAME_BLOCKS_BYTES + 8 * 1024;
const MAX_BOOT_IDS: usize = 16;

pub type ChainHash = [u8; 32];

/// SHA-256 over a domain prefix and the encoded, uncompressed block.
pub fn block_hash(encoded: &[u8]) -> ChainHash {
    let mut h = Sha256::new();
    h.update(b"serenlink/v2/block\0");
    h.update(encoded);
    h.finalize().into()
}

/// Extend a class's running hash by one block; the first block chains from all zeros.
pub fn chain_hash(prev: &ChainHash, first_seq: u64, count: u32, block: &ChainHash) -> ChainHash {
    let mut h = Sha256::new();
    h.update(b"serenlink/v2/chain\0");
    h.update(prev);
    h.update(first_seq.to_le_bytes());
    h.update(count.to_le_bytes());
    h.update(block);
    h.finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBlock {
    pub first_seq: u64,
    pub count: u32,
    /// The block as sealed into the log, uncompressed.
    pub encoded: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub device_id: [u8; 16],
    pub epoch: [u8; 16],
    pub class: Class,
    pub first_seq: u64,
    pub end_seq: u64,
    pub chain_before: ChainHash,
    pub chain_after: ChainHash,
    pub compression: Compression,
    pub boot_ids: Vec<u32>,
}

/// What a frame's blocks say, for a verifier's report (spec 3.5): the data's UTC span, from
/// the blocks' valid time anchors; the gaps; and the logbook entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// The first and last sample time in UTC ms, if any block of a boot carries a valid anchor.
    pub data_utc_ms: Option<(u64, u64)>,
    /// Samples whose boot has no valid anchor in this frame, so no UTC time.
    pub unanchored_samples: u64,
    pub gaps: Vec<Gap>,
    pub entries: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub header: FrameHeader,
    pub blocks: Vec<SealedBlock>,
    pub summary: Summary,
}

/// Sign `blocks` as one frame. `header.end_seq` and `header.chain_after` are computed from
/// the blocks; the values passed in are ignored.
pub fn seal(header: &FrameHeader, blocks: &[SealedBlock], device: &dyn Signer) -> Result<Vec<u8>, Refusal> {
    if blocks.is_empty() || header.boot_ids.len() > MAX_BOOT_IDS {
        return Err(Refusal::Malformed);
    }
    let mut seq = header.first_seq;
    let mut chain = header.chain_before;
    let mut body = Vec::new();
    for b in blocks {
        if b.first_seq != seq || b.count == 0 {
            return Err(Refusal::Malformed);
        }
        chain = chain_hash(&chain, seq, b.count, &block_hash(&b.encoded));
        put_u64(&mut body, u64::from(b.count));
        put_u64(&mut body, b.encoded.len() as u64);
        body.extend_from_slice(&b.encoded);
        seq += u64::from(b.count);
    }
    if body.len() > MAX_FRAME_BLOCKS_BYTES {
        return Err(Refusal::TooLarge);
    }
    let packed = compress(header.compression, &body).map_err(|_| Refusal::Unsupported)?;
    let payload = cbor::encode(&map(vec![
        (1, bytes(&header.device_id)),
        (2, bytes(&header.epoch)),
        (3, uint(u64::from(header.class as u8))),
        (4, uint(header.first_seq)),
        (5, uint(seq)),
        (6, bytes(&header.chain_before)),
        (7, bytes(&chain)),
        (8, uint(u64::from(header.compression as u8))),
        (9, Value::Array(header.boot_ids.iter().map(|b| uint(u64::from(*b))).collect())),
        (10, bytes(&packed)),
    ]));
    if payload.len() > MAX_FRAME_BYTES {
        return Err(Refusal::TooLarge);
    }
    Ok(signed::seal_one(Kind::Frame, payload, device))
}

fn varint(buf: &[u8], pos: &mut usize) -> Result<u64, Refusal> {
    get_varint(buf, pos).map_err(|_| Refusal::Malformed)
}

/// Map `mono` to UTC by the latest valid anchor of `boot` at or before it, else the earliest.
fn to_utc(anchors: &[(u32, u64, u64)], boot: u32, mono: u64) -> Option<u64> {
    let of_boot = anchors.iter().filter(|(b, _, _)| *b == boot);
    let anchor = of_boot
        .clone()
        .filter(|(_, m, _)| *m <= mono)
        .max_by_key(|(_, m, _)| *m)
        .or_else(|| of_boot.min_by_key(|(_, m, _)| *m))?;
    let (_, anchor_mono, anchor_utc) = *anchor;
    Some(anchor_utc.wrapping_add(mono.wrapping_sub(anchor_mono)))
}

fn summarise(decoded: &[Block]) -> Summary {
    let anchors: Vec<(u32, u64, u64)> = decoded
        .iter()
        .flat_map(|b| b.anchors.iter().filter(|a| a.valid).map(move |a| (b.boot_id, a.mono_ms, a.utc_ms)))
        .collect();
    let mut summary = Summary::default();
    for b in decoded {
        for (mono, _) in b.columns.iter().flat_map(|c| c.samples.iter()) {
            match to_utc(&anchors, b.boot_id, *mono) {
                Some(utc) => {
                    let (lo, hi) = summary.data_utc_ms.unwrap_or((utc, utc));
                    summary.data_utc_ms = Some((lo.min(utc), hi.max(utc)));
                }
                None => summary.unanchored_samples += 1,
            }
        }
        summary.gaps.extend(b.gaps.iter().copied());
        summary.entries.extend(b.entries.iter().cloned());
    }
    summary
}

pub fn open(signed_frame: &[u8], device_public: &[u8; 32]) -> Result<Frame, Refusal> {
    let payload = signed::open_one(signed_frame, Kind::Frame, MAX_FRAME_BYTES, device_public)?;
    let m = cbor::decode(&payload, MAX_FRAME_BYTES, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10])?;
    let class = u8::try_from(m.u64(3)?)
        .ok()
        .and_then(Class::from_u8)
        .ok_or(Refusal::Malformed)?;
    let compression = u8::try_from(m.u64(8)?)
        .ok()
        .and_then(Compression::from_u8)
        .ok_or(Refusal::Unsupported)?;
    let boot_ids = m.array(9)?;
    if boot_ids.len() > MAX_BOOT_IDS {
        return Err(Refusal::Malformed);
    }
    let header = FrameHeader {
        device_id: cbor::fixed(m.bytes(1)?)?,
        epoch: cbor::fixed(m.bytes(2)?)?,
        class,
        first_seq: m.u64(4)?,
        end_seq: m.u64(5)?,
        chain_before: cbor::fixed(m.bytes(6)?)?,
        chain_after: cbor::fixed(m.bytes(7)?)?,
        compression,
        boot_ids: boot_ids
            .iter()
            .map(|b| u32::try_from(cbor::as_u64(b)?).map_err(|_| Refusal::Malformed))
            .collect::<Result<Vec<_>, _>>()?,
    };
    let body = decompress(compression, m.bytes(10)?, MAX_FRAME_BLOCKS_BYTES).map_err(|e| match e {
        DecodeError::Unsupported => Refusal::Unsupported,
        DecodeError::BadLength => Refusal::TooLarge,
        _ => Refusal::Malformed,
    })?;
    let mut pos = 0;
    let mut seq = header.first_seq;
    let mut chain = header.chain_before;
    let mut blocks = Vec::new();
    let mut decoded = Vec::new();
    while pos < body.len() {
        let count = u32::try_from(varint(&body, &mut pos)?)
            .ok()
            .filter(|c| *c > 0)
            .ok_or(Refusal::Malformed)?;
        let len = usize::try_from(varint(&body, &mut pos)?).map_err(|_| Refusal::Malformed)?;
        let end = pos.checked_add(len).filter(|e| *e <= body.len()).ok_or(Refusal::Malformed)?;
        let encoded = body[pos..end].to_vec();
        pos = end;
        // The header's claims are checked against the blocks themselves: each block holds
        // exactly its count of records and belongs to a boot the header lists.
        let block = Block::decode_bounded(&encoded, count).map_err(|_| Refusal::Malformed)?;
        if block.record_count() != count || !header.boot_ids.contains(&block.boot_id) {
            return Err(Refusal::Malformed);
        }
        decoded.push(block);
        chain = chain_hash(&chain, seq, count, &block_hash(&encoded));
        blocks.push(SealedBlock { first_seq: seq, count, encoded });
        seq = seq.checked_add(u64::from(count)).ok_or(Refusal::Malformed)?;
    }
    if blocks.is_empty() || seq != header.end_seq {
        return Err(Refusal::Malformed);
    }
    if chain != header.chain_after {
        return Err(Refusal::BrokenChain);
    }
    Ok(Frame {
        header,
        blocks,
        summary: summarise(&decoded),
    })
}

/// Frame ← device certificate ← identity certificate ← trust store, with no trust in
/// SerenLink's server. `registered_ms` is the frame's proven registration time, if any
/// (evidence, Task 12): device revocations take effect from their stated time only when the
/// time is proven.
pub fn verify_chain_at(
    frame: &[u8],
    device_cert: &[u8],
    identity_cert: &[u8],
    store: &TrustStore,
    registered_ms: Option<u64>,
) -> Result<(Frame, DeviceCert), Refusal> {
    let identity = IdentityCert::open(identity_cert, store, None, None)?;
    let device = DeviceCert::open(device_cert, &identity.public_key)?;
    if !identity.hardware_ids.is_empty() && !identity.hardware_ids.contains(&device.hardware_id) {
        return Err(Refusal::WrongHardware);
    }
    if !store.device_ok(device.serial, registered_ms) {
        return Err(Refusal::Revoked);
    }
    let f = open(frame, &device.public_key)?;
    if f.header.device_id != device.device_id {
        return Err(Refusal::WrongDevice);
    }
    Ok((f, device))
}

pub fn verify_chain(
    frame: &[u8],
    device_cert: &[u8],
    identity_cert: &[u8],
    store: &TrustStore,
) -> Result<(Frame, DeviceCert), Refusal> {
    verify_chain_at(frame, device_cert, identity_cert, store, None)
}
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_frame && cargo test -p sl-proto --features zstd --test v2_frame && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 8 tests pass without zstd, 9 with it; check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/v2_frame.rs
git commit -m "sl-proto: device-signed frames and the third-party verification chain"
```

---

### Task 11: The RFC 9162 Merkle tree

**Files:**
- Create: `crates/sl-proto/src/v2/merkle.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod merkle;`)
- Test: `crates/sl-proto/tests/v2_merkle.rs`

**Interfaces:**
- Consumes: `sha2`.
- Produces: `merkle::{Hash (= [u8; 32]), MAX_PROOF_HASHES (= 64), leaf_hash(&[u8]) -> Hash, node_hash(&Hash, &Hash) -> Hash, empty_root() -> Hash, root_from_inclusion(&Hash, u64, u64, &[Hash]) -> Option<Hash>, verify_inclusion(&Hash, u64, u64, &[Hash], &Hash) -> bool, verify_consistency(u64, &Hash, u64, &Hash, &[Hash]) -> bool, MemTree}`; `MemTree::{new, push(&mut self, &[u8]) -> u64, size(&self) -> u64, root(&self) -> Hash, root_at(&self, u64) -> Option<Hash>, inclusion_proof(&self, u64, u64) -> Option<Vec<Hash>>, consistency_proof(&self, u64, u64) -> Option<Vec<Hash>>}`.

The algorithms are RFC 9162 §2.1 (`SEC/D63_RFC-9162-Certificate-Transparency-2.md` 2.1.1–2.1.4.2); the verification loops below follow its numbered steps exactly.

> **Amended 2026-12-16 (#55, owner's decision of 2026-12-15, from the review of #13).** Two edge cases no real log reaches. `MAX_PROOF_HASHES` (64) bounds inclusion proofs, and its doc comment now says so; a consistency proof may hold one hash more, 65, as RFC 9162 2.1.4.2 allows (old size 2^63 + 1 to new size 2^64 − 1 needs 65), under a private `MAX_CONSISTENCY_HASHES`. With `old_size` 0, `verify_consistency` refuses an `old_root` other than `empty_root()`, equal sizes included (`0 → 0` needs both roots to be `empty_root()`); before, any old root passed with an empty proof. The interfaces are unchanged; the anchor's consistency path stays bounded at 64 hashes by the CDDL (`hashes` in `receipt.rs`). The code below does not include it; `merkle.rs` in the repository is the reference, and the tests are `a_consistency_proof_may_hold_one_hash_more_than_an_inclusion_proof` (a 65-hash proof for 2^63 + 1 → 2^64 − 1, its roots built from the tree's shape), `an_inclusion_proof_holds_at_most_64_hashes` and `the_empty_tree_has_one_root` in `v2_merkle.rs`. Task 15's verifier follows (its amendment of the same date).

> **Amended 2026-12-22 (#144, G18).** `MAX_CONSISTENCY_HASHES` is `pub`: the anchor's consistency path is now bounded by it, 65 hashes (Task 12's amendment of the same date), no longer by 64 as the #55 amendment above says.

- [ ] **Step 1: Write the failing test**

Create `crates/sl-proto/tests/v2_merkle.rs`:

```rust
use sl_proto::v2::merkle::{MemTree, empty_root, leaf_hash, node_hash, verify_consistency, verify_inclusion};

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
        node_hash(&node_hash(&node_hash(&l(0), &l(1)), &node_hash(&l(2), &l(3))), &l(4))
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
            assert!(verify_inclusion(&leaf, i, size, &path, &root), "leaf {i} of {size}");
            assert!(!verify_inclusion(&leaf, (i + 1) % size.max(2), size, &path, &root) || size == 1);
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
    assert!(!verify_inclusion(&leaf_hash(&3u64.to_le_bytes()), 4, 4, &path, &t.root()));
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
            assert!(verify_consistency(old, &old_root, new, &new_root, &proof), "{old} -> {new}");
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
    assert!(!verify_consistency(4, &honest.root_at(4).unwrap(), 8, &rewritten.root(), &proof));
}
```

- [ ] **Step 2: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_merkle'`
Expected: FAIL to compile, "could not find `merkle` in `v2`".

- [ ] **Step 3: Write the code**

Add `pub mod merkle;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/merkle.rs`:

```rust
//! The transparency log's Merkle tree (spec 3.5): RFC 9162 §2.1 over SHA-256, the verifiable
//! data structure RFC9162_SHA256 of RFC 9942. Leaves hash as SHA-256(0x00 || entry), nodes as
//! SHA-256(0x01 || left || right), so a leaf can never pass for a node. The verifiers follow
//! RFC 9162's numbered algorithms step by step. `MemTree` is the in-memory reference that the
//! gateway's stored log is tested against.
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

/// 2^64 leaves need 64 hashes; no proof is longer.
pub const MAX_PROOF_HASHES: usize = 64;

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
/// consistent with every tree.
pub fn verify_consistency(old_size: u64, old_root: &Hash, new_size: u64, new_root: &Hash, proof: &[Hash]) -> bool {
    if old_size > new_size || proof.len() > MAX_PROOF_HASHES {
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
        let (old, new) = (usize::try_from(old_size).ok()?, usize::try_from(new_size).ok()?);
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
```

- [ ] **Step 4: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_merkle && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 5 tests pass; check clean.

- [ ] **Step 5: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/v2_merkle.rs
git commit -m "sl-proto: RFC 9162 Merkle tree with inclusion and consistency proofs"
```

---

### Task 12: Checkpoints, receipts and evidence

**Files:**
- Create: `crates/sl-proto/src/v2/receipt.rs`
- Modify: `crates/sl-proto/src/v2/mod.rs` (add `pub mod receipt;`)
- Modify: `crates/sl-proto/tests/common/mod.rs` (a shared world: keys, certificates, frames)
- Test: `crates/sl-proto/tests/v2_evidence.rs`

**Interfaces:**
- Consumes: `merkle::{Hash, MAX_PROOF_HASHES, leaf_hash, root_from_inclusion, verify_consistency}`, `signed::{FORMAT, FORMAT_LABEL, Kind, check_body, canonical, canonical_protected, from_tagged}`, `frame::{verify_chain_at, Frame, FrameHeader, MAX_FRAME_BYTES}`, `device_cert::DeviceCert`, `trust::TrustStore::log_keys`, `release::{ReleaseKey::valid_at, ReleaseSecret}`, `alg::Alg`, `cbor`.
- Produces: `receipt::{RECEIPTS_LABEL (394), VDS_LABEL (395), VDP_LABEL (396), INCLUSION_PROOFS (-1), RFC9162_SHA256 (1), TREE_SIZE_LABEL (-65_539), CHECKPOINT_MS_LABEL (-65_540), REGISTERED_MS_LABEL (-65_541), MAX_RECEIPT_BYTES, MAX_RECEIPTS, MAX_STATEMENT_BYTES, MAX_ANCHOR_BYTES, MIN_TSA_TOKENS, MAX_TSA_TOKENS, Subject, LogEntry, Checkpoint, AnchorReport, KeyProtection, Evidence, receipt, attach, anchor, verify_evidence}`:
  - `Subject { Genesis, Frame { device_id, epoch, class: u8, first_seq, end_seq }, DeviceCert { device_id, serial } }`
  - `LogEntry { object_hash: [u8; 32], registered_ms: u64, subject: Subject }`; `genesis(u64)`, `for_frame(&[u8], &FrameHeader, u64)`, `for_device_cert(&[u8], &DeviceCert, u64)`, `to_bytes(&self) -> Vec<u8>` (`[kind, hash, ms, subject…]`: 0 genesis, 1 frame, 2 device certificate), `leaf_hash(&self) -> Hash`. The subject lets a monitor find two frames for one sequence range or two certificates for one device; the gateway refuses such duplicates (plan 3)
  - `Checkpoint { tree_size: u64, checkpoint_ms: u64, root: Hash }`; `sign(&self, &ReleaseSecret, Alg) -> Vec<u8>`, `open(&[u8], &TrustStore) -> Result<Checkpoint, Refusal>`, `imprint(&self) -> [u8; 32]` (what RFC 3161 authorities sign). A checkpoint outside its log key's window is `Stale`
  - `receipt(&[u8] /* signed checkpoint */, u64 /* leaf index */, &[Hash]) -> Result<Vec<u8>, Refusal>`
  - `attach(&[u8] /* signed frame or device certificate */, u64 /* registered_ms */, &[Vec<u8>]) -> Result<Vec<u8>, Refusal>`: a transparent statement
  - `anchor(&[Vec<u8>] /* both halves of a daily checkpoint */, &[Hash] /* consistency proof */, &[Vec<u8>] /* RFC 3161 tokens */) -> Vec<u8>`; `AnchorReport { checkpoint: Checkpoint, imprint: [u8; 32], tsa_tokens: Vec<Vec<u8>> }`. Tokens are carried, not verified, by this `no_std` library (spec 9)
  - `KeyProtection::Software`: the only grade until attestation exists (ADR 0013)
  - `Evidence { frame: Frame, device: DeviceCert, registered_ms: u64, device_cert_registered_ms: u64, leaf_index: u64, checkpoint: Checkpoint, anchor: Option<AnchorReport>, key_protection: KeyProtection }` with `lag_ms(&self) -> Option<i64>`
  - `verify_evidence(&[u8] /* frame statement */, &[u8] /* device certificate statement */, &[u8] /* identity cert */, Option<&[u8]> /* anchor */, &TrustStore /* from open_pinned */) -> Result<Evidence, Refusal>`. It checks: both halves of one log key, one checkpoint, for each statement; `registered_ms <= checkpoint_ms`; the device certificate logged under the same checkpoint no later than the frame; revocation at the frame's registration time; an anchor that is a later, consistent checkpoint signed by both halves
- Test helpers in `tests/common/mod.rs` (identity seed `[11; 32]`, distinct from the log key's `[9; 32]`): `DEVICE_ID`, `World { release, log, store, identity, identity_cert, device, device_cert }`, `world() -> World`, `sealed_blocks(u64, u64) -> Vec<SealedBlock>`, `signed_frame(&World, u64, u64) -> Vec<u8>`.

> **Amended 2026-12-15 (review of #56, owner's decision).** The code below was tightened as it landed; `receipt.rs` and `v2_evidence.rs` in the repository are the reference. Evidence carries exactly two receipts, the Ed25519 half then the SLH-DSA half of one log key (`MAX_RECEIPTS = 2`; one half alone is `ThresholdNotMet`, the other order `NonCanonical`); an anchor's two checkpoints follow the same rule; an anchor carries at least `MIN_TSA_TOKENS = 2` tokens; the device certificate's leaf index must be below the frame's; `lag_ms` is `None` when the difference does not fit an `i64`. A checkpoint's header holds only its labels, `crit` once each and in order (#61, Task 4's amendment); the test is `a_checkpoint_header_holds_only_its_labels_with_crit_in_order`.

> **Amended 2026-12-15 (#36, note 3).** coset writes the labels added to a header's `rest` (by `body_header` or any `HeaderBuilder::value`) in call order, and `canonical_protected` refuses a header out of deterministic order, so a kind that adds its labels out of that order refuses its own output: add them in ascending deterministic-CBOR order (Global Constraints), as `Checkpoint::protected` does.

> **Amended 2026-12-15 (#71).** Checkpoints, receipts and statements are parsed with `signed::from_tagged` (Task 4's amendment), and the inclusion proof is read with `cbor::read`, so each is bounded at `MAX_DEPTH` before anything recurses over it. The code below includes it; the tests are `a_receipt_proof_nested_beyond_the_bound_is_malformed` and `a_statement_nested_beyond_the_bound_is_malformed` in `v2_evidence.rs` in the repository.

> **Amended 2026-12-17 (#111, owner's decision).** `IdentityCert::sign` returns a `Result` (Task 4's #111 amendment); the test helper `world` below takes its bytes without unwrapping, and `tests/common/mod.rs` in the repository unwraps them.

> **Amended 2026-12-18 (#122, owner's decision).** `verify_evidence` passes the device certificate's receipted registration time to `verify_chain_at` (Task 10's #122 amendment), so the identity floor counts from it. The test is `an_identity_floor_counts_from_the_device_certificates_registration` in `v2_evidence.rs`.

> **Amended 2026-12-22 (#138, owner's decisions of 2026-12-22).** A listed identity revocation counts from the same registration time (Task 5's #138 amendment). The test is `a_listed_identity_revocation_counts_from_the_device_certificates_registration` in `v2_evidence.rs`.

> **Amended 2026-12-22 (#146, G17 and G23).** Spec 3.5 states what `receipt.rs` already enforces: a receipt pair and an anchor's two checkpoints carry the Ed25519 half first and the SLH-DSA half second (the other order is `NonCanonical`), and an anchor holds two to four RFC 3161 tokens. Text only; no code changed.

> **Amended 2026-12-22 (#144, G16, owner's decision of 2026-12-18).** Spec 3.5 and 7 now name the caps `receipt.rs` already enforces: `MAX_RECEIPT_BYTES` (16 KiB, for a signed checkpoint too), `MAX_STATEMENT_BYTES` (303,184 bytes) and `MAX_ANCHOR_BYTES` (64 KiB), over which the refusal is `TooLarge`. No code changed. The test is `receipts_statements_and_anchors_are_capped` in `v2_evidence.rs`.

> **Amended 2026-12-22 (#144, G18).** An anchor's consistency path holds up to 65 hashes, as `verify_consistency` allows (Task 11's #55 amendment), not 64: `hashes` takes its bound, `MAX_PROOF_HASHES` for an inclusion path and `MAX_CONSISTENCY_HASHES` here; a 66th is `Malformed`. `MAX_ANCHOR_BYTES` still holds one: both checkpoints and 65 hashes leave room for four time-stamp tokens of 13 KiB. The code below does not include it; the test is `an_anchors_consistency_path_holds_up_to_65_hashes` in `v2_evidence.rs`.

> **Amended 2026-12-22 (#144, G19).** Leaf 0 is the genesis entry's: `open_receipt` refuses an inclusion proof whose leaf index is 0 as `Malformed`, since evidence carries receipts for frames and device certificates only, and spec 3.5 and 7 say so. Before, a certificate at leaf 0 passed. `receipt` still writes such a receipt (#147). The code below does not include it; the test is `a_frame_or_certificate_at_leaf_0_is_refused` in `v2_evidence.rs`.

> **Amended 2026-12-22 (#66, owner's decisions of 2026-12-22).** Spec 3.5 states the lag as `Evidence::lag_ms` already gives it: signed, and none without a UTC range or when it does not fit an `i64`. Text only; no code changed.

> **Amended 2026-12-22 (#147, G25 and G19).** `attach` refuses one receipt alone as `ThresholdNotMet`, and a receipt or a statement over its cap as `TooLarge`. `anchor` returns `Result<Vec<u8>, Refusal>`, not the `Vec<u8>` above: it refuses, as `Malformed`, other than two checkpoints, more than `MAX_CONSISTENCY_HASHES` hashes and other than two to four tokens, and, as `TooLarge`, a checkpoint or an anchor over its cap. `receipt` refuses leaf 0 as `Malformed`, which the G19 amendment above left to this one, and a receipt over its cap as `TooLarge`. None of them opens a receipt or a checkpoint: that takes the log's entry and the trust store, so `verify_evidence` alone checks the halves' keys, order and signatures. The code below does not include it; the tests that need what these now refuse build it by hand (`hand_attached`, `hand_anchor`) in `v2_evidence.rs`.

- [ ] **Step 1: Extend the test helpers**

Replace `crates/sl-proto/tests/common/mod.rs` with:

```rust
#![allow(dead_code)]
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::compress::Compression;
use sl_proto::ids::Class;
use sl_proto::v2::block::Block;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame::{self, FrameHeader, SealedBlock};
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::release::{ReleaseSecret, Roles};
use sl_proto::v2::trust::{Thresholds, TrustStore};
use sl_proto::value::Value;

/// A release key from fixed seeds, distinct per `n`.
pub fn secret(n: u8) -> ReleaseSecret {
    ReleaseSecret::from_seeds(&[n; 32], &[n.wrapping_add(100); 48])
}

pub const DEVICE_ID: [u8; 16] = [7; 16];

/// One release key (every role), one log key, a server identity and a device, all certified.
pub struct World {
    pub release: ReleaseSecret,
    pub log: ReleaseSecret,
    pub store: TrustStore,
    pub identity: KeySigner,
    pub identity_cert: Vec<u8>,
    pub device: KeySigner,
    pub device_cert: Vec<u8>,
}

pub fn world() -> World {
    let release = secret(1);
    let log = secret(9);
    let store = TrustStore {
        version: 1,
        fresh_until_ms: 2_000_000_000_000,
        release_keys: vec![release.public(Roles::ALL), log.public(Roles::LOG)],
        thresholds: Thresholds::ONE,
        min_identity_serial: 1,
        revoked_identity_serials: vec![],
        min_full_version: 2,
        appliance_tls_root: None,
        revoked_devices: vec![],
    };
    // Not [9; 32]: that is the log key's Ed25519 seed, and the vectors must tell them apart.
    let identity = KeySigner::from_seed([11; 32]);
    let identity_cert = IdentityCert {
        public_key: identity.public_key(),
        hostnames: vec!["gateway.example".into()],
        serial: 2,
        hardware_ids: vec![],
    }
    .sign(&[&release]);
    let device = KeySigner::from_seed([5; 32]);
    let device_cert = DeviceCert {
        public_key: device.public_key(),
        device_id: DEVICE_ID,
        hardware_id: "signalk-wasm".into(),
        serial: 3,
    }
    .sign(&identity);
    World { release, log, store, identity, identity_cert, device, device_cert }
}

/// `n` sealed blocks of three scaled samples each, numbered from `first_seq`.
pub fn sealed_blocks(n: u64, first_seq: u64) -> Vec<SealedBlock> {
    let mut seq = first_seq;
    (0..n)
        .map(|i| {
            let mut b = Block::new(1, 1, i * 5_000);
            for j in 0..3u64 {
                b.push_sample(1, Some(-2), i * 5_000 + j * 1_000, Value::F64(12.5 + j as f64));
            }
            let mut encoded = Vec::new();
            b.encode(&mut encoded).unwrap();
            let sealed = SealedBlock { first_seq: seq, count: b.record_count(), encoded };
            seq += u64::from(sealed.count);
            sealed
        })
        .collect()
}

/// A frame of `n` blocks from `first_seq`, signed by the world's device.
pub fn signed_frame(w: &World, first_seq: u64, n: u64) -> Vec<u8> {
    let header = FrameHeader {
        device_id: DEVICE_ID,
        epoch: [2; 16],
        class: Class::P1,
        first_seq,
        end_seq: 0,
        chain_before: [0; 32],
        chain_after: [0; 32],
        compression: Compression::None,
        boot_ids: vec![1],
    };
    frame::seal(&header, &sealed_blocks(n, first_seq), &w.device).unwrap()
}
```

- [ ] **Step 2: Write the failing test**

Create `crates/sl-proto/tests/v2_evidence.rs`:

```rust
mod common;

use common::{World, secret, signed_frame, world};
use sl_proto::v2::alg::Alg;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::frame;
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::merkle::{MemTree, verify_consistency};
use sl_proto::v2::receipt::{Checkpoint, KeyProtection, LogEntry, anchor, attach, receipt, verify_evidence};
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

fn receipts(log: &ReleaseSecret, cp: &Checkpoint, tree: &MemTree, index: u64, algs: &[Alg]) -> Vec<Vec<u8>> {
    let path = tree.inclusion_proof(index, cp.tree_size).unwrap();
    algs.iter().map(|a| receipt(&cp.sign(log, *a), index, &path).unwrap()).collect()
}

fn checkpoint(tree: &MemTree) -> Checkpoint {
    Checkpoint { tree_size: tree.size(), checkpoint_ms: T0 + 60_000, root: tree.root() }
}

/// Frame `i` and the device certificate as transparent statements.
fn bundle(w: &World, log: &ReleaseSecret, frames: &[Vec<u8>], tree: &MemTree, i: usize, ms: u64, algs: &[Alg]) -> (Vec<u8>, Vec<u8>) {
    let cp = checkpoint(tree);
    let frame_ev = attach(&frames[i], ms, &receipts(log, &cp, tree, i as u64 + 2, algs)).unwrap();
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
        assert_eq!(verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(), Some(Refusal::ThresholdNotMet));
    }
}

#[test]
fn a_log_key_the_store_does_not_list_is_refused() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &secret(8), &frames, &tree, 2, registered(2), &BOTH);
    assert_eq!(verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(), Some(Refusal::BadSignature));
}

#[test]
fn a_checkpoint_outside_its_log_keys_window_is_refused() {
    let mut w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let log = w.store.release_keys.iter_mut().find(|k| k.roles == Roles::LOG).unwrap();
    log.valid_until_ms = Some(T0 + 59_999);
    assert_eq!(verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(), Some(Refusal::Stale));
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
    assert_eq!(verify_evidence(&swapped, &c, &w.identity_cert, None, &w.store).err(), Some(Refusal::BadSignature));
    // Frame 2 claiming a later registration.
    let later = attach(&frames[2], registered(2) + 1, &r).unwrap();
    assert_eq!(verify_evidence(&later, &c, &w.identity_cert, None, &w.store).err(), Some(Refusal::BadSignature));
}

#[test]
fn a_registration_after_its_checkpoint_is_refused() {
    let w = world();
    // The gateway claims frame 2 was registered after the checkpoint that includes it.
    let late = |i: usize| if i == 2 { T0 + 100_000 } else { registered(i) };
    let (frames, tree) = log_of_frames(&w, late);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, late(2), &BOTH);
    assert_eq!(verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(), Some(Refusal::Malformed));
}

#[test]
fn the_device_certificate_must_be_in_the_same_checkpoint() {
    let w = world();
    let (frames, tree) = log_of_frames(&w, registered);
    let (f, _) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let early = Checkpoint { tree_size: 2, checkpoint_ms: T0 + 1_000, root: tree.root_at(2).unwrap() };
    let c = attach(&w.device_cert, CERT_MS, &receipts(&w.log, &early, &tree, 1, &BOTH)).unwrap();
    assert_eq!(verify_evidence(&f, &c, &w.identity_cert, None, &w.store).err(), Some(Refusal::Malformed));
}

#[test]
fn an_anchor_must_be_a_later_consistent_checkpoint() {
    let w = world();
    let (frames, mut tree) = log_of_frames(&w, registered);
    let (f, c) = bundle(&w, &w.log, &frames, &tree, 2, registered(2), &BOTH);
    let from = checkpoint(&tree);
    tree.push(&LogEntry::genesis(T0 + 70_000).to_bytes());
    let daily = Checkpoint { tree_size: tree.size(), checkpoint_ms: T0 + 86_400_000, root: tree.root() };
    let signed: Vec<Vec<u8>> = BOTH.iter().map(|a| daily.sign(&w.log, *a)).collect();
    let proof = tree.consistency_proof(from.tree_size, daily.tree_size).unwrap();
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
    let forged = Checkpoint { tree_size: other.size(), checkpoint_ms: T0 + 86_400_000, root: other.root() };
    let signed: Vec<Vec<u8>> = BOTH.iter().map(|a| forged.sign(&w.log, *a)).collect();
    let a = anchor(&signed, &other.consistency_proof(7, 8).unwrap(), &[b"token".to_vec()]);
    assert_eq!(verify_evidence(&f, &c, &w.identity_cert, Some(&a), &w.store).err(), Some(Refusal::BrokenChain));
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
        assert!(verify_evidence(&m, &c, &w.identity_cert, None, &w.store).is_err(), "byte {i}");
    }
}

#[test]
fn a_device_keeps_a_checkpoint_and_checks_the_next_is_consistent() {
    let w = world();
    let (_, mut tree) = log_of_frames(&w, registered);
    let old = Checkpoint { tree_size: tree.size(), checkpoint_ms: T0, root: tree.root() };
    assert_eq!(Checkpoint::open(&old.sign(&w.log, Alg::Ed25519), &w.store), Ok(old));
    assert_eq!(Checkpoint::open(&old.sign(&secret(8), Alg::Ed25519), &w.store), Err(Refusal::BadSignature));
    tree.push(&LogEntry::genesis(T0 + 9_000).to_bytes());
    let new = Checkpoint { tree_size: tree.size(), checkpoint_ms: T0 + 10_000, root: tree.root() };
    let proof = tree.consistency_proof(old.tree_size, new.tree_size).unwrap();
    assert!(verify_consistency(old.tree_size, &old.root, new.tree_size, &new.root, &proof));
    assert!(!verify_consistency(old.tree_size, &[0; 32], new.tree_size, &new.root, &proof));
}
```

- [ ] **Step 3: Run it to see it fail**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_evidence'`
Expected: FAIL to compile, "could not find `receipt` in `v2`".

- [ ] **Step 4: Write the code**

Add `pub mod receipt;` to `crates/sl-proto/src/v2/mod.rs`.

Create `crates/sl-proto/src/v2/receipt.rs`:

```rust
//! The transparency log's objects (spec 3.5, ADR 0012): log entries, signed checkpoints, COSE
//! Receipts of inclusion (RFC 9942 §5.2.1, VDS RFC9162_SHA256), evidence and anchors.
//!
//! - A **log entry** names what was registered, when, and its subject: a frame's device,
//!   epoch, class and sequence range, or a device certificate's device and serial. A monitor
//!   holding the log can therefore find two frames for one range, or two certificates for one
//!   device.
//! - A **checkpoint** is the log's root at a size, signed by one half of a log key within the
//!   key's validity window; a **receipt** is that checkpoint with its root detached and an
//!   inclusion proof added, so one signature serves every entry at that size.
//! - **Evidence** is a frame and its device certificate, each carrying two receipts (both
//!   halves of one log key, same checkpoint) and its registration time in the unprotected
//!   header, as RFC 9943 builds a transparent statement; plus the identity certificate and,
//!   once anchored, an **anchor**: the daily checkpoint, a consistency proof to it, and the
//!   RFC 3161 tokens over it. Without an anchor the times are SerenLink's claim.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use coset::cbor::value::Value;
use coset::{CoseSign1, CoseSign1Builder, Header, HeaderBuilder, Label, RegisteredLabelWithPrivate, TaggedCborSerializable};
use sha2::{Digest, Sha256};

use super::alg::Alg;
use super::cbor::{self, bytes, uint};
use super::device_cert::DeviceCert;
use super::frame::{self, Frame, FrameHeader};
use super::merkle::{self, Hash, MAX_PROOF_HASHES};
use super::refusal::Refusal;
use super::release::ReleaseSecret;
use super::signed::{self, FORMAT, FORMAT_LABEL, Kind};
use super::trust::TrustStore;

pub const RECEIPTS_LABEL: i64 = 394;
pub const VDS_LABEL: i64 = 395;
pub const VDP_LABEL: i64 = 396;
pub const INCLUSION_PROOFS: i64 = -1;
pub const RFC9162_SHA256: u64 = 1;
pub const TREE_SIZE_LABEL: i64 = -65_539;
pub const CHECKPOINT_MS_LABEL: i64 = -65_540;
pub const REGISTERED_MS_LABEL: i64 = -65_541;
/// An SLH-DSA receipt with a full-length proof is about 10 KB.
pub const MAX_RECEIPT_BYTES: usize = 16 * 1024;
pub const MAX_RECEIPTS: usize = 4;
pub const MAX_STATEMENT_BYTES: usize = frame::MAX_FRAME_BYTES + MAX_RECEIPTS * (MAX_RECEIPT_BYTES + 8) + 64;
pub const MAX_ANCHOR_BYTES: usize = 64 * 1024;
pub const MAX_TSA_TOKENS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subject {
    Genesis,
    Frame {
        device_id: [u8; 16],
        epoch: [u8; 16],
        class: u8,
        first_seq: u64,
        end_seq: u64,
    },
    DeviceCert {
        device_id: [u8; 16],
        serial: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// SHA-256 of the object exactly as signed: tagged, unprotected header empty.
    pub object_hash: [u8; 32],
    pub registered_ms: u64,
    pub subject: Subject,
}

impl LogEntry {
    /// Index 0 of every log, so every real entry's inclusion path is non-empty, as RFC 9942's
    /// inclusion proof requires.
    pub fn genesis(start_ms: u64) -> Self {
        Self {
            object_hash: [0; 32],
            registered_ms: start_ms,
            subject: Subject::Genesis,
        }
    }

    pub fn for_frame(signed_frame: &[u8], header: &FrameHeader, registered_ms: u64) -> Self {
        Self {
            object_hash: Sha256::digest(signed_frame).into(),
            registered_ms,
            subject: Subject::Frame {
                device_id: header.device_id,
                epoch: header.epoch,
                class: header.class as u8,
                first_seq: header.first_seq,
                end_seq: header.end_seq,
            },
        }
    }

    pub fn for_device_cert(signed_cert: &[u8], cert: &DeviceCert, registered_ms: u64) -> Self {
        Self {
            object_hash: Sha256::digest(signed_cert).into(),
            registered_ms,
            subject: Subject::DeviceCert {
                device_id: cert.device_id,
                serial: cert.serial,
            },
        }
    }

    /// `[kind, object_hash, registered_ms, subject…]`: kind 0 genesis, 1 frame, 2 device
    /// certificate.
    pub fn to_bytes(&self) -> Vec<u8> {
        let head = |kind: u64| vec![uint(kind), bytes(&self.object_hash), uint(self.registered_ms)];
        let fields = match self.subject {
            Subject::Genesis => head(0),
            Subject::Frame { device_id, epoch, class, first_seq, end_seq } => {
                let mut f = head(1);
                f.extend([bytes(&device_id), bytes(&epoch), uint(class.into()), uint(first_seq), uint(end_seq)]);
                f
            }
            Subject::DeviceCert { device_id, serial } => {
                let mut f = head(2);
                f.extend([bytes(&device_id), uint(serial)]);
                f
            }
        };
        cbor::encode(&Value::Array(fields))
    }

    pub fn leaf_hash(&self) -> Hash {
        merkle::leaf_hash(&self.to_bytes())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub tree_size: u64,
    pub checkpoint_ms: u64,
    pub root: Hash,
}

fn rest_u64(h: &Header, label: i64) -> Result<u64, Refusal> {
    match h.rest.iter().find(|(l, _)| *l == Label::Int(label)).map(|(_, v)| v) {
        Some(v) => cbor::as_u64(v),
        None => Err(Refusal::Malformed),
    }
}

impl Checkpoint {
    fn protected(&self, kid: [u8; 16], alg: Alg) -> Header {
        // coset writes alg, crit, content type and kid, then these in insertion order:
        // 395 before the negative labels, which go by ascending magnitude.
        let mut h = HeaderBuilder::new()
            .content_type(String::from(Kind::Receipt.content_type()))
            .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(FORMAT_LABEL))
            .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(TREE_SIZE_LABEL))
            .add_critical_label(RegisteredLabelWithPrivate::PrivateUse(CHECKPOINT_MS_LABEL))
            .key_id(kid.to_vec())
            .value(VDS_LABEL, uint(RFC9162_SHA256))
            .value(FORMAT_LABEL, uint(FORMAT))
            .value(TREE_SIZE_LABEL, uint(self.tree_size))
            .value(CHECKPOINT_MS_LABEL, uint(self.checkpoint_ms))
            .build();
        h.alg = Some(alg.to_cose());
        h
    }

    /// Signed with one half of the log key, root attached: what the gateway hands a device.
    pub fn sign(&self, log: &ReleaseSecret, alg: Alg) -> Vec<u8> {
        CoseSign1Builder::new()
            .protected(self.protected(log.kid(), alg))
            .payload(self.root.to_vec())
            .create_signature(b"", |tbs| log.sign(alg, tbs))
            .build()
            .to_tagged_vec()
            .expect("encoding a COSE_Sign1 cannot fail")
    }

    /// A checkpoint signed by either half of a log key `store` lists (a device's check).
    pub fn open(signed_checkpoint: &[u8], store: &TrustStore) -> Result<Checkpoint, Refusal> {
        Self::open_half(signed_checkpoint, store).map(|(cp, _, _)| cp)
    }

    fn open_half(signed_checkpoint: &[u8], store: &TrustStore) -> Result<(Checkpoint, [u8; 16], Alg), Refusal> {
        let s = parse(signed_checkpoint)?;
        if !s.unprotected.is_empty() {
            return Err(Refusal::Malformed);
        }
        let root: Hash = cbor::fixed(s.payload.as_deref().ok_or(Refusal::Malformed)?)?;
        check(&s, &root, store)
    }

    /// What the time-stamping authorities sign: SHA-256 of `[tree_size, checkpoint_ms, root]`.
    pub fn imprint(&self) -> [u8; 32] {
        let statement = Value::Array(vec![uint(self.tree_size), uint(self.checkpoint_ms), bytes(&self.root)]);
        Sha256::digest(cbor::encode(&statement)).into()
    }
}

fn parse(bytes_: &[u8]) -> Result<CoseSign1, Refusal> {
    if bytes_.len() > MAX_RECEIPT_BYTES {
        return Err(Refusal::TooLarge);
    }
    let s: CoseSign1 = signed::from_tagged(bytes_)?;
    signed::canonical(&s, bytes_)?;
    signed::canonical_protected(&s.protected)?;
    Ok(s)
}

/// Check a checkpoint's protected header and its signature over `root`, by a log key the
/// store lists, within that key's validity window.
fn check(s: &CoseSign1, root: &Hash, store: &TrustStore) -> Result<(Checkpoint, [u8; 16], Alg), Refusal> {
    let h = &s.protected.header;
    signed::check_body(h, Kind::Receipt, &[TREE_SIZE_LABEL, CHECKPOINT_MS_LABEL], &[VDS_LABEL])?;
    if rest_u64(h, VDS_LABEL)? != RFC9162_SHA256 {
        return Err(Refusal::Unsupported);
    }
    let alg = h.alg.as_ref().and_then(Alg::from_cose).ok_or(Refusal::UnknownAlgorithm)?;
    let kid = <[u8; 16]>::try_from(h.key_id.as_slice()).map_err(|_| Refusal::Malformed)?;
    let key = store.log_keys().find(|k| k.kid() == kid).ok_or(Refusal::BadSignature)?;
    let mut detached = s.clone();
    detached.payload = None;
    if !key.verify(alg, &detached.tbs_detached_data(root, b""), &s.signature) {
        return Err(Refusal::BadSignature);
    }
    let cp = Checkpoint {
        tree_size: rest_u64(h, TREE_SIZE_LABEL)?,
        checkpoint_ms: rest_u64(h, CHECKPOINT_MS_LABEL)?,
        root: *root,
    };
    if !key.valid_at(cp.checkpoint_ms) {
        return Err(Refusal::Stale);
    }
    Ok((cp, kid, alg))
}

/// A receipt that entry `leaf_index` is in the tree `signed_checkpoint` signs.
pub fn receipt(signed_checkpoint: &[u8], leaf_index: u64, path: &[Hash]) -> Result<Vec<u8>, Refusal> {
    let mut s = parse(signed_checkpoint)?;
    let size = rest_u64(&s.protected.header, TREE_SIZE_LABEL)?;
    if leaf_index >= size || path.is_empty() || path.len() > MAX_PROOF_HASHES {
        return Err(Refusal::Malformed);
    }
    let proof = cbor::encode(&Value::Array(vec![
        uint(size),
        uint(leaf_index),
        Value::Array(path.iter().map(|h| bytes(h)).collect()),
    ]));
    s.payload = None;
    s.unprotected = HeaderBuilder::new()
        .value(
            VDP_LABEL,
            Value::Map(vec![(Value::Integer(INCLUSION_PROOFS.into()), Value::Array(vec![Value::Bytes(proof)]))]),
        )
        .build();
    s.to_tagged_vec().map_err(|_| Refusal::Malformed)
}

fn hashes(v: &Value) -> Result<Vec<Hash>, Refusal> {
    let list = cbor::as_array(v)?;
    if list.len() > MAX_PROOF_HASHES {
        return Err(Refusal::Malformed);
    }
    list.iter().map(|h| cbor::fixed::<32>(cbor::as_bytes(h)?)).collect()
}

/// Open a receipt for `entry`: the checkpoint, the leaf index, the key id and the half used.
fn open_receipt(bytes_: &[u8], entry: &LogEntry, store: &TrustStore) -> Result<(Checkpoint, u64, [u8; 16], Alg), Refusal> {
    let s = parse(bytes_)?;
    if s.payload.is_some() {
        return Err(Refusal::Malformed);
    }
    let mut u = s.unprotected.clone();
    let rest = core::mem::take(&mut u.rest);
    if !u.is_empty() {
        return Err(Refusal::Malformed);
    }
    let proof_bytes = match rest.as_slice() {
        [(Label::Int(VDP_LABEL), Value::Map(vdp))] => match vdp.as_slice() {
            [(Value::Integer(k), Value::Array(proofs))]
                if i64::try_from(*k).ok() == Some(INCLUSION_PROOFS) && proofs.len() == 1 =>
            {
                cbor::as_bytes(&proofs[0])?
            }
            _ => return Err(Refusal::Malformed),
        },
        _ => return Err(Refusal::Malformed),
    };
    let proof = cbor::read(&mut &proof_bytes[..])?;
    if cbor::encode(&proof) != proof_bytes {
        return Err(Refusal::NonCanonical);
    }
    let [size, index, path] = cbor::as_array(&proof)? else {
        return Err(Refusal::Malformed);
    };
    let (size, index) = (cbor::as_u64(size)?, cbor::as_u64(index)?);
    let path = hashes(path)?;
    if path.is_empty() {
        return Err(Refusal::Malformed);
    }
    let root = merkle::root_from_inclusion(&entry.leaf_hash(), index, size, &path).ok_or(Refusal::Malformed)?;
    let (cp, kid, alg) = check(&s, &root, store)?;
    if cp.tree_size != size {
        return Err(Refusal::Malformed);
    }
    Ok((cp, index, kid, alg))
}

/// Receipts for one entry: both halves of one log key, all from one checkpoint taken no
/// earlier than the registration.
fn open_receipts(receipts: &[Value], entry: &LogEntry, store: &TrustStore) -> Result<(Checkpoint, u64), Refusal> {
    let mut seen: Option<(Checkpoint, u64)> = None;
    let mut halves: Vec<([u8; 16], Alg)> = Vec::new();
    for r in receipts {
        let (cp, index, kid, alg) = open_receipt(cbor::as_bytes(r)?, entry, store)?;
        if seen.is_some_and(|prev| prev != (cp, index)) {
            return Err(Refusal::Malformed);
        }
        seen = Some((cp, index));
        halves.push((kid, alg));
    }
    let both = halves
        .iter()
        .any(|(k, a)| *a == Alg::Ed25519 && halves.contains(&(*k, Alg::SlhDsaSha2_128s)));
    if !both {
        return Err(Refusal::ThresholdNotMet);
    }
    let (cp, index) = seen.ok_or(Refusal::Malformed)?;
    if entry.registered_ms > cp.checkpoint_ms {
        return Err(Refusal::Malformed);
    }
    Ok((cp, index))
}

/// A signed object as evidence: its receipts and registration time in the unprotected header.
pub fn attach(signed_object: &[u8], registered_ms: u64, receipts: &[Vec<u8>]) -> Result<Vec<u8>, Refusal> {
    let mut s: CoseSign1 = signed::from_tagged(signed_object)?;
    if !s.unprotected.is_empty() || receipts.is_empty() || receipts.len() > MAX_RECEIPTS {
        return Err(Refusal::Malformed);
    }
    s.unprotected = HeaderBuilder::new()
        .value(RECEIPTS_LABEL, Value::Array(receipts.iter().map(|r| Value::Bytes(r.clone())).collect()))
        .value(REGISTERED_MS_LABEL, uint(registered_ms))
        .build();
    s.to_tagged_vec().map_err(|_| Refusal::Malformed)
}

/// Split a transparent statement into the object as signed, its receipts and its time.
fn detach(statement: &[u8]) -> Result<(Vec<u8>, Vec<Value>, u64), Refusal> {
    if statement.len() > MAX_STATEMENT_BYTES {
        return Err(Refusal::TooLarge);
    }
    let mut s: CoseSign1 = signed::from_tagged(statement)?;
    signed::canonical(&s, statement)?;
    let mut u = core::mem::take(&mut s.unprotected);
    let rest = core::mem::take(&mut u.rest);
    if !u.is_empty() {
        return Err(Refusal::Malformed);
    }
    let (receipts, registered_ms) = match rest.as_slice() {
        [(Label::Int(RECEIPTS_LABEL), Value::Array(r)), (Label::Int(REGISTERED_MS_LABEL), ms)] => (r.clone(), cbor::as_u64(ms)?),
        _ => return Err(Refusal::Malformed),
    };
    if receipts.is_empty() || receipts.len() > MAX_RECEIPTS {
        return Err(Refusal::Malformed);
    }
    let signed_object = s.to_tagged_vec().map_err(|_| Refusal::Malformed)?;
    Ok((signed_object, receipts, registered_ms))
}

/// The anchor: the daily checkpoint signed by both halves of one log key, a consistency proof
/// from an evidence checkpoint to it, and RFC 3161 time-stamp tokens over its `imprint`.
pub fn anchor(signed_checkpoints: &[Vec<u8>], consistency: &[Hash], tsa_tokens: &[Vec<u8>]) -> Vec<u8> {
    cbor::encode(&cbor::map(vec![
        (1, Value::Array(signed_checkpoints.iter().map(|c| Value::Bytes(c.clone())).collect())),
        (2, Value::Array(consistency.iter().map(|h| bytes(h)).collect())),
        (3, Value::Array(tsa_tokens.iter().map(|t| Value::Bytes(t.clone())).collect())),
    ]))
}

/// A verified anchor. The time-stamp tokens are CMS signatures this `no_std` library does
/// not check: a full verifier checks each against `imprint` and its authority's certificate
/// before reporting their time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorReport {
    pub checkpoint: Checkpoint,
    pub imprint: [u8; 32],
    pub tsa_tokens: Vec<Vec<u8>>,
}

fn open_anchor(bytes_: &[u8], from: &Checkpoint, store: &TrustStore) -> Result<AnchorReport, Refusal> {
    let m = cbor::decode(bytes_, MAX_ANCHOR_BYTES, &[1, 2, 3])?;
    let signed = m.array(1)?;
    if signed.len() != 2 {
        return Err(Refusal::Malformed);
    }
    let a = Checkpoint::open_half(cbor::as_bytes(&signed[0])?, store)?;
    let b = Checkpoint::open_half(cbor::as_bytes(&signed[1])?, store)?;
    if a.0 != b.0 || a.1 != b.1 || a.2 == b.2 {
        return Err(Refusal::ThresholdNotMet);
    }
    let checkpoint = a.0;
    let path = hashes(m.req(2)?)?;
    if checkpoint.checkpoint_ms < from.checkpoint_ms
        || !merkle::verify_consistency(from.tree_size, &from.root, checkpoint.tree_size, &checkpoint.root, &path)
    {
        return Err(Refusal::BrokenChain);
    }
    let tokens = m.array(3)?;
    if tokens.is_empty() || tokens.len() > MAX_TSA_TOKENS {
        return Err(Refusal::Malformed);
    }
    Ok(AnchorReport {
        checkpoint,
        imprint: checkpoint.imprint(),
        tsa_tokens: tokens.iter().map(|t| cbor::as_bytes(t).map(<[u8]>::to_vec)).collect::<Result<_, _>>()?,
    })
}

/// How the device key is protected (ADR 0013). Only verified attestation can raise it; none
/// exists yet, so every device is reported as software-held, whatever hardware id it claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyProtection {
    Software,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub frame: Frame,
    pub device: DeviceCert,
    pub registered_ms: u64,
    pub device_cert_registered_ms: u64,
    pub leaf_index: u64,
    pub checkpoint: Checkpoint,
    pub anchor: Option<AnchorReport>,
    pub key_protection: KeyProtection,
}

impl Evidence {
    /// Registration time minus the last sample's UTC time: how long after the data the log
    /// saw it. `None` if the frame has no anchored samples.
    pub fn lag_ms(&self) -> Option<i64> {
        let (_, last) = self.frame.summary.data_utc_ms?;
        Some(self.registered_ms as i64 - last as i64)
    }
}

/// What an insurer runs (spec goal 1). `frame` and `device_cert` are transparent statements;
/// `store` must come from a pinned root (`TrustStore::open_pinned`), never from the evidence.
pub fn verify_evidence(
    frame: &[u8],
    device_cert: &[u8],
    identity_cert: &[u8],
    anchor: Option<&[u8]>,
    store: &TrustStore,
) -> Result<Evidence, Refusal> {
    let (signed_frame, frame_receipts, registered_ms) = detach(frame)?;
    let (signed_cert, cert_receipts, cert_ms) = detach(device_cert)?;
    let (frame, device) = frame::verify_chain_at(&signed_frame, &signed_cert, identity_cert, store, Some(registered_ms))?;
    let entry = LogEntry::for_frame(&signed_frame, &frame.header, registered_ms);
    let (checkpoint, leaf_index) = open_receipts(&frame_receipts, &entry, store)?;
    // The device's certificate was in the log before the frame, under the same checkpoint.
    let cert_entry = LogEntry::for_device_cert(&signed_cert, &device, cert_ms);
    let (cert_checkpoint, _) = open_receipts(&cert_receipts, &cert_entry, store)?;
    if cert_checkpoint != checkpoint || cert_ms > registered_ms {
        return Err(Refusal::Malformed);
    }
    let anchor = match anchor {
        Some(a) => Some(open_anchor(a, &checkpoint, store)?),
        None => None,
    };
    Ok(Evidence {
        frame,
        device,
        registered_ms,
        device_cert_registered_ms: cert_ms,
        leaf_index,
        checkpoint,
        anchor,
        key_protection: KeyProtection::Software,
    })
}
```

`Frame` and `FrameHeader` (Task 10) derive `PartialEq, Eq`, which `Evidence` needs; `DeviceCert` (Task 7) does too.

- [ ] **Step 5: Run the tests and the no_std check**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_evidence && cargo test -p sl-proto --test v2_frame && cargo check --no-default-features -p sl-proto -p sl-core'`
Expected: 10 evidence tests pass (about a minute in a debug build: the byte-change test flips every byte of the first 1,500 and every 37th after, each copy running SLH-DSA verifications); the frame tests still pass; check clean.

- [ ] **Step 6: Commit**

```bash
git add crates/sl-proto/src/v2 crates/sl-proto/tests/common crates/sl-proto/tests/v2_evidence.rs
git commit -m "sl-proto: log checkpoints, COSE receipts and evidence verification"
```

---

### Task 13: CDDL schema and committed vectors

**Files:**
- Create: `crates/sl-proto/cddl/serenlink-v2.cddl`, `crates/sl-proto/cddl/check.sh`
- Create: `crates/sl-proto/tests/v2_vectors.rs`
- Create: `crates/sl-proto/vectors/README.md` and the generated `crates/sl-proto/vectors/*`

**Interfaces:**
- Consumes: everything in `v2`; `tests/common::{world, signed_frame}`.
- Produces: the committed vector files listed in the README (Step 4), read by Task 15's Python verifier: `trust-store.cose` and its pin `trust-store.pin`, `identity-cert.cose`, `device-cert.evidence.cose`, `evidence.cose`, `anchor.cbor` (and the others).

> **Amended 2026-12-16 (#58).** `tests/v2_vectors.rs` in the repository is the reference for Step 2. Every vector a library decoder reads also opens through it, so a vector the library refuses cannot be committed. Each opens to what it was built from: the trust store against its pin, equal to `common::world`'s; the release manifest (`Manifest::open`), equal to `manifest()`; both certificates, equal to what `world` certifies under its keys; the frame (`frame::open`, since a frame's payload has no decoder of its own), with `signed_frame`'s header; the checkpoint (`Checkpoint::open`), whose root is that of genesis and the two log entry files, which are in turn the entries of the committed certificate and frame; and `block.bin` (`Block::decode_bounded` up to `MAX_FRAME_RECORDS`, equal to the block built and re-encoding to its bytes; the CDDL check does not cover it). Each `*.payload.cbor` decodes with its object's `from_payload` to what `open` returns, and is the payload of its signed file; `checkpoint.protected.cbor` is the checkpoint's protected header. Regeneration takes `SL_REGEN_VECTORS=1` only (the code below took any value, `0` included), and writes every file once per process, in `dir()`, before any test in it reads one: the code below wrote in `committed_vectors_match` while the evidence test read the same files in parallel. Under nextest each test is its own process and rewrites the set with the same bytes, so each file is written aside and renamed into place, whole; a failed write or rename removes its side file. Step 3's run now has 10 tests pass, not 3.

> **Amended 2026-12-17 (#111, owner's decision).** `TrustStore::sign` and `Manifest::sign` return a `Result` (Task 4's #111 amendment); the code below takes their bytes without unwrapping, and `v2_vectors.rs` in the repository unwraps them. The vectors' bytes are unchanged.

> **Amended 2026-12-17 (#109 and #119, owner's decisions).** The `trust-store` rule gains `? 10 => [1*32 device-floor-step]`, with `device-floor-step = [serial: uint .ge 1, from-ms: uint]` (Task 5's #109 amendment). It is optional, so the committed vectors are unchanged. CDDL cannot state that the steps ascend in both serial and `from-ms`, nor that a store lists no revocation its own floor or `min_identity_serial` already makes, so a comment notes both. The schema below does not include it; `serenlink-v2.cddl` in the repository is the reference.

> **Amended 2026-12-18 (#105 and #123).** The `release-key` rule states Task 5's #73 rules as far as CDDL can. Its roles, key 3, become a group choice `key-roles`: `3 => 32` with `? 4 => uint .ge 1` and `? 5 => uint`, or `3 => 1..31` with neither, so a window on a key without the `log` role and an explicit `valid_from` of 0 are refused, as the decoder and the Python verifier refuse them; the `roles` rule goes. CDDL cannot state that a window's `valid_until` is not before its `valid_from`, that the revocation lists (keys 6 and 9) ascend strictly by serial, nor that revocation only grows from a store to its successor, so comments note them. The committed vectors carry no window, so they are unchanged. The schema below does not include it; `serenlink-v2.cddl` in the repository is the reference.

> **Amended 2026-12-18 (#122, owner's decision).** The `trust-store` rule gains `? 11 => [1*32 identity-floor-step]`, with `identity-floor-step = [serial: uint .ge 1, from-ms: uint .ge 1]` (Task 5's #122 amendment). It is optional, so the committed vectors are unchanged. Every step is from 1 ms at least, since the first is and they ascend. A comment notes what CDDL cannot state: the first step above `min_identity_serial`, and the steps ascending. `serenlink-v2.cddl` in the repository is the reference.

> **Amended 2026-12-22 (#138, owner's decisions of 2026-12-22).** Key 6 of the `trust-store` rule is `[0*64 identity-revocation]`, with `identity-revocation = [serial: uint, from-ms: uint]` (Task 5's #138 amendment). The committed vectors are unchanged. A comment notes that a store refuses one its identity floor covers.

- [ ] **Step 1: Write the schema**

Create `crates/sl-proto/cddl/serenlink-v2.cddl`:

```cddl
; SerenLink format v2: the payloads of signed objects and the transparency log's
; structures (spec docs/specs/2026-12-04-format-and-trust-v2-design.md
; sections 1.5, 3.3 and 3.5). Encoded as deterministic CBOR (RFC 8949 section 4.2.1).
; In every map, keys below 1000 must be understood; keys from 1000 are optional and
; ignored when unknown (the `extensions` group).

serenlink-v2 = trust-store / release-manifest / identity-cert / device-cert /
               frame / log-entry / inclusion-proof / checkpoint-protected / anchor

extensions = ( * (uint .ge 1000) => any )

; Fields the decoders hold to 32 bits.
u32 = uint .le 4294967295

trust-store = {
  1 => uint,                        ; version, strictly increasing
  2 => uint,                        ; fresh_until, UTC ms
  3 => [1*6 release-key],           ; release keys and log keys
  4 => thresholds,
  5 => uint,                        ; min_identity_serial
  6 => [0*64 uint],                 ; revoked identity certificate serials
  7 => u32,                         ; min_full_version
  ? 8 => bstr .size (1..2048),      ; appliance TLS root, DER
  9 => [0*256 device-revocation],
  extensions
}

; Device certificates have their own serial space. Frames registered before
; from-ms keep their standing.
device-revocation = [serial: uint, from-ms: uint]

release-key = {
  1 => bstr .size 32,               ; Ed25519 public key
  2 => bstr .size 32,               ; SLH-DSA-SHA2-128s public key
  3 => roles,
  ? 4 => uint,                      ; valid from, UTC ms (log keys)
  ? 5 => uint,                      ; valid until, UTC ms (log keys)
  extensions
}

; Bits: 1 trust, 2 firmware, 4 tables, 8 config, 16 identity; 32 is the log key, alone.
roles = 1..31 / 32

thresholds = {
  1 => threshold,                   ; trust
  2 => threshold,                   ; firmware
  3 => threshold,                   ; tables
  4 => threshold,                   ; config
  5 => threshold,                   ; identity
  extensions
}
threshold = 1..6

hardware-id = tstr .size (1..64)

release-manifest = {
  manifest-kind,
  2 => u32,                         ; version
  3 => hardware-id,
  4 => uint .ge 1,                  ; body size
  5 => bstr .size 32,               ; SHA-256 of the body
  6 => [0*16 u32],                  ; protocol versions the firmware speaks
  extensions
}

; Key 1, the kind, with key 7, fresh_until (UTC ms): configuration and tables must
; carry it; firmware and trust may.
manifest-kind = (
  (1 => 1..2, 7 => uint) //
  (1 => 3..4, ? 7 => uint)
)

identity-cert = {
  1 => bstr .size 32,               ; identity public key, Ed25519
  2 => [1*8 tstr .size (1..253)],   ; hostnames
  3 => uint,                        ; serial
  4 => [0*16 hardware-id],          ; scope; empty means any
  extensions
}

device-cert = {
  1 => bstr .size 32,               ; device public key, Ed25519
  2 => bstr .size 16,               ; device id
  3 => hardware-id,
  4 => uint,                        ; serial
  extensions
}

frame = {
  1 => bstr .size 16,               ; device id
  2 => bstr .size 16,               ; epoch
  3 => 0..2,                        ; class
  4 => uint,                        ; first sequence number
  5 => uint,                        ; end sequence number
  6 => bstr .size 32,               ; chain hash before the first block
  7 => bstr .size 32,               ; chain hash after the last block
  8 => 0..1,                        ; compression: none, zstd
  9 => [1*16 u32],                  ; boot ids covered; every block's boot is listed
  10 => bstr .ne h'',               ; blocks: (varint count, varint length, block)*, at least one
  extensions
}

; SHA-256 of the object exactly as signed, and the UTC ms the gateway committed it.
log-entry = genesis-entry / frame-entry / device-cert-entry
; Genesis is index 0 only, and its object hash is 32 zero bytes (spec 3.5).
genesis-entry = [0, object-hash: h'0000000000000000000000000000000000000000000000000000000000000000',
                 registered-ms: uint]
frame-entry = [1, object-hash: bstr .size 32, registered-ms: uint,
               device-id: bstr .size 16, epoch: bstr .size 16, class: 0..2,
               first-seq: uint, end-seq: uint]
device-cert-entry = [2, object-hash: bstr .size 32, registered-ms: uint,
                     device-id: bstr .size 16, serial: uint]

inclusion-proof = [                 ; RFC 9942 section 5.2
  tree-size: uint,
  leaf-index: uint,
  inclusion-path: [1*64 bstr .size 32],
]

; A checkpoint's protected header (RFC 9942 section 5.2.1, plus SerenLink's labels).
; Labels in the order coset writes them, which is deterministic CBOR order.
checkpoint-protected = {
  1 => -19 / -65537,                ; alg: Ed25519, SLH-DSA-SHA2-128s
  2 => [-65538, -65539, -65540],    ; crit: format, tree size, checkpoint time
  3 => "application/x.serenlink.receipt+cbor",
  4 => bstr .size 16,               ; kid
  395 => 1,                         ; vds: RFC9162_SHA256
  -65538 => 2,                      ; format
  -65539 => uint,                   ; tree size
  -65540 => uint,                   ; checkpoint time, UTC ms
}

; The daily anchor (spec 3.5): the checkpoint signed by both halves of one log key,
; a consistency proof from an evidence checkpoint to it, and RFC 3161 tokens over
; SHA-256 of [tree-size, checkpoint-ms, root].
anchor = {
  1 => [2*2 bstr],                  ; COSE_Sign1 checkpoints, root attached: Ed25519, then SLH-DSA
  2 => [0*64 bstr .size 32],        ; consistency path
  3 => [2*4 bstr],                  ; RFC 3161 time-stamp tokens, DER: two authorities at least
  extensions
}
```

- [ ] **Step 2: Write the vector test**

Create `crates/sl-proto/tests/v2_vectors.rs`:

```rust
//! The committed vectors (ADR 0014). Run with SL_REGEN_VECTORS=1 to rewrite them after an
//! intended format change; the diff is then part of the review.
mod common;

use std::path::PathBuf;

use common::{signed_frame, world};
use sha2::{Digest, Sha256};
use sl_proto::artifact::ArtifactKind;
use sl_proto::record::{AnchorSource, Gap, GapReason, Kind as SignalKind};
use sl_proto::v2::alg::Alg;
use sl_proto::v2::block::{Block, Define, Entry, EntryKind, Leap, TimeAnchor};
use sl_proto::v2::coset::cbor::value::Value as Cbor;
use sl_proto::v2::coset::{CoseSign, CoseSign1, TaggedCborSerializable};
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::merkle::MemTree;
use sl_proto::v2::receipt::{Checkpoint, LogEntry, anchor, attach, receipt, verify_evidence};
use sl_proto::v2::trust::TrustStore;
use sl_proto::value::{Value, ValueType};

const T0: u64 = 1_796_000_000_000;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

fn payload_multi(cose: &[u8]) -> Vec<u8> {
    CoseSign::from_tagged_slice(cose).unwrap().payload.unwrap()
}

fn payload_one(cose: &[u8]) -> Vec<u8> {
    CoseSign1::from_tagged_slice(cose).unwrap().payload.unwrap()
}

fn proof_of(receipt_bytes: &[u8]) -> Vec<u8> {
    let r = CoseSign1::from_tagged_slice(receipt_bytes).unwrap();
    let Cbor::Map(vdp) = &r.unprotected.rest[0].1 else { panic!("no vdp") };
    let Cbor::Array(proofs) = &vdp[0].1 else { panic!("no proofs") };
    let Cbor::Bytes(p) = &proofs[0] else { panic!("proof not bytes") };
    p.clone()
}

fn block() -> Vec<u8> {
    let mut b = Block::new(3, 1, 1_000_000);
    b.defines.push(Define {
        local_id: 1,
        stable_key: 1_303_060_001,
        path: "environment.wind.speedApparent".into(),
        source: 7,
        value_type: ValueType::F64,
        unit: "m/s".into(),
        kind: SignalKind::Linear,
        scale: Some(-2),
        heartbeat_ms: 60_000,
    });
    b.anchors.push(TimeAnchor { mono_ms: 1_000_100, utc_ms: T0, source: AnchorSource::Gnss, quality: 3, valid: true, leap: Leap::None });
    b.gaps.push(Gap { reason: GapReason::PowerOff, lost_class: 0, from_boot: 2, from_mono_ms: 10, to_mono_ms: 20, lost_first_seq: 0, lost_records: 0 });
    b.entries.push(Entry {
        mono_ms: 1_000_200,
        utc_ms: T0 - 86_400_000,
        kind: EntryKind::Service,
        text: "Engine serviced: oil, filters, impeller".into(),
        attachments: vec![Sha256::digest(b"invoice").into()],
    });
    for i in 0..5u64 {
        let t = 1_000_000 + i * 2_000;
        b.push_sample(1, Some(-2), t, Value::F64(5.25 + i as f64 / 4.0));
        b.push_sample(2, None, t, Value::F32(i as f32 * 0.5));
        b.push_sample(3, None, t, Value::I64(-(i as i64) * 1_000));
        b.push_sample(4, None, t, Value::Bool(i % 2 == 0));
        b.push_sample(5, None, t, Value::Enum(i as u32));
        b.push_sample(6, None, t, Value::Position { lat_e7: 503_000_000 + i as i32, lon_e7: -12_000_000 - i as i32 });
        b.push_sample(7, None, t, Value::Blob(vec![i as u8; 3]));
    }
    let mut out = Vec::new();
    b.encode(&mut out).unwrap();
    out
}

fn vectors() -> Vec<(&'static str, Vec<u8>)> {
    let w = world();
    let manifest = Manifest {
        kind: ArtifactKind::Firmware,
        version: 5,
        hardware_id: "signalk-wasm".into(),
        size: 5,
        sha256: Sha256::digest(b"image").into(),
        protocol_versions: vec![2],
        fresh_until_ms: None,
    };
    let frame = signed_frame(&w, 100, 3);
    let identity = IdentityCert::open(&w.identity_cert, &w.store, None, None).unwrap();
    let cert = DeviceCert::open(&w.device_cert, &identity.public_key).unwrap();
    let header = sl_proto::v2::frame::open(&frame, &cert.public_key).unwrap().header;
    // The log: genesis, the device certificate, the frame.
    let mut tree = MemTree::new();
    tree.push(&LogEntry::genesis(T0).to_bytes());
    let cert_entry = LogEntry::for_device_cert(&w.device_cert, &cert, T0 + 500);
    tree.push(&cert_entry.to_bytes());
    let entry = LogEntry::for_frame(&frame, &header, T0 + 1_000);
    tree.push(&entry.to_bytes());
    let cp = Checkpoint { tree_size: 3, checkpoint_ms: T0 + 60_000, root: tree.root() };
    let both = [Alg::Ed25519, Alg::SlhDsaSha2_128s];
    let receipts_for = |index: u64| -> Vec<Vec<u8>> {
        let path = tree.inclusion_proof(index, 3).unwrap();
        both.iter().map(|a| receipt(&cp.sign(&w.log, *a), index, &path).unwrap()).collect()
    };
    let frame_receipts = receipts_for(2);
    let cert_receipts = receipts_for(1);
    // The daily anchor: a later frame of the same device, the anchored checkpoint and a
    // consistency proof. Not a second genesis entry: spec 3.5 puts genesis at index 0 only.
    // The tokens are placeholders, not real RFC 3161 tokens; spec 3.5 asks for two.
    let mut later = tree.clone();
    let next = signed_frame(&w, 109, 1);
    let next_header = sl_proto::v2::frame::open(&next, &cert.public_key).unwrap().header;
    later.push(&LogEntry::for_frame(&next, &next_header, T0 + 70_000).to_bytes());
    let daily = Checkpoint { tree_size: 4, checkpoint_ms: T0 + 86_400_000, root: later.root() };
    let anchor_bytes = anchor(
        &both.iter().map(|a| daily.sign(&w.log, *a)).collect::<Vec<_>>(),
        &later.consistency_proof(3, 4).unwrap(),
        &[b"placeholder a, not an RFC 3161 token".to_vec(), b"placeholder b, not an RFC 3161 token".to_vec()],
    );
    let trust_store = w.store.sign(&[&w.release]);
    let pin = Sha256::digest(&trust_store).iter().map(|b| format!("{b:02x}")).collect::<String>() + "\n";
    let release_manifest = manifest.sign(&[&w.release]);
    let checkpoint = cp.sign(&w.log, Alg::Ed25519);
    vec![
        ("trust-store.payload.cbor", payload_multi(&trust_store)),
        ("trust-store.pin", pin.into_bytes()),
        ("trust-store.cose", trust_store),
        ("release-manifest.payload.cbor", payload_multi(&release_manifest)),
        ("release-manifest.cose", release_manifest),
        ("identity-cert.payload.cbor", payload_multi(&w.identity_cert)),
        ("identity-cert.cose", w.identity_cert.clone()),
        ("device-cert.payload.cbor", payload_one(&w.device_cert)),
        ("device-cert.cose", w.device_cert.clone()),
        ("device-cert.evidence.cose", attach(&w.device_cert, T0 + 500, &cert_receipts).unwrap()),
        ("block.bin", block()),
        ("frame.payload.cbor", payload_one(&frame)),
        ("frame.cose", frame.clone()),
        ("log-entry.frame.cbor", entry.to_bytes()),
        ("log-entry.device-cert.cbor", cert_entry.to_bytes()),
        ("checkpoint.cose", checkpoint.clone()),
        ("checkpoint.protected.cbor", CoseSign1::from_tagged_slice(&checkpoint).unwrap().protected.original_data.unwrap()),
        ("inclusion-proof.cbor", proof_of(&frame_receipts[0])),
        ("evidence.cose", attach(&frame, T0 + 1_000, &frame_receipts).unwrap()),
        ("anchor.cbor", anchor_bytes),
    ]
}

#[test]
fn committed_vectors_match() {
    let regen = std::env::var_os("SL_REGEN_VECTORS").is_some();
    for (name, bytes) in vectors() {
        let path = dir().join(name);
        if regen {
            std::fs::create_dir_all(dir()).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            continue;
        }
        let committed = std::fs::read(&path).unwrap_or_else(|e| panic!("{name}: {e}; run with SL_REGEN_VECTORS=1"));
        assert!(committed == bytes, "{name} differs from the committed vector");
    }
}

#[test]
fn generation_is_deterministic() {
    assert_eq!(vectors(), vectors());
}

#[test]
fn the_evidence_vector_verifies_from_the_files_and_the_pin_alone() {
    let read = |n: &str| std::fs::read(dir().join(n)).unwrap();
    let pin_hex = String::from_utf8(read("trust-store.pin")).unwrap();
    let pin: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&pin_hex[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let store = TrustStore::open_pinned(&[&read("trust-store.cose")], &pin).unwrap();
    let v = verify_evidence(
        &read("evidence.cose"),
        &read("device-cert.evidence.cose"),
        &read("identity-cert.cose"),
        Some(&read("anchor.cbor")),
        &store,
    )
    .unwrap();
    assert_eq!(v.registered_ms, T0 + 1_000);
    assert_eq!(v.leaf_index, 2);
    assert_eq!(v.anchor.unwrap().checkpoint.tree_size, 4);
}
```

- [ ] **Step 3: Generate the vectors and run the tests**

Run: `nix develop -c bash -c 'SL_REGEN_VECTORS=1 cargo test -p sl-proto --test v2_vectors committed_vectors_match && cargo test -p sl-proto --test v2_vectors'`
Expected: the first run writes 20 files to `crates/sl-proto/vectors/`; then 3 tests pass, one of them verifying the evidence from the files and the pin alone. If `generation_is_deterministic` fails, a signer is randomised: stop and report, because vectors must be reproducible (the slh-dsa crate's `Signer::sign` is the deterministic FIPS 205 variant; check that it is not `try_sign_with_rng`).

- [ ] **Step 4: Write the vector README and the CDDL check**

Create `crates/sl-proto/vectors/README.md`:

```markdown
# Format v2 test vectors

Generated by `tests/v2_vectors.rs` from fixed seeds (`tests/common/mod.rs`): release key
seeds `[1; 32]` / `[101; 48]`, log key `[9; 32]` / `[109; 48]`, server identity `[11; 32]`,
device `[5; 32]`, times from 1_796_000_000_000 ms. They are test keys: never trust them.

The test root's pin, SHA-256 of `trust-store.cose`, is in `trust-store.pin`:

    0a856039c9cbd6276cf60d8c5335aed0152c1bfaa82e9c21614b1d860c8366d0

A verifier takes the pin from SerenLink's published root (spec 3.5), never from the evidence.

| File | What |
|---|---|
| `trust-store.cose` | COSE_Sign: trust store with one release key (all roles) and one log key |
| `trust-store.pin` | SHA-256 of `trust-store.cose`, hex |
| `release-manifest.cose` | COSE_Sign: firmware manifest for `signalk-wasm` |
| `identity-cert.cose` | COSE_Sign: server identity certificate for `gateway.example` |
| `device-cert.cose` | COSE_Sign1: device certificate, issued by the identity key |
| `device-cert.evidence.cose` | the device certificate with both receipts and its registration time |
| `block.bin` | block codec v2: a define, an anchor, a gap, a service entry, every value type |
| `frame.cose` | COSE_Sign1: a frame of three blocks, signed by the device |
| `log-entry.frame.cbor` | the frame's log entry `[1, SHA-256, registered_ms, device, epoch, class, first_seq, end_seq]` |
| `log-entry.device-cert.cbor` | the certificate's log entry `[2, SHA-256, registered_ms, device, serial]` |
| `checkpoint.cose` | COSE_Sign1: Ed25519 checkpoint of the three-entry log, root attached |
| `checkpoint.protected.cbor` | that checkpoint's protected header alone, for CDDL validation |
| `inclusion-proof.cbor` | RFC 9942 inclusion proof of the frame `[3, 2, [hash]]` |
| `evidence.cose` | the frame with Ed25519 and SLH-DSA receipts and its registration time |
| `anchor.cbor` | daily anchor: a four-entry checkpoint (Ed25519 then SLH-DSA), consistency proof, two placeholder tokens |
| `*.payload.cbor` | each signed object's payload alone, for CDDL validation |

The anchor's tokens are placeholders, not RFC 3161 tokens: verifiers list tokens and do not
check them yet (spec 9).

Regenerate only for an intended format change: `SL_REGEN_VECTORS=1 cargo test -p sl-proto --test v2_vectors`.
Validate against the schema: `sl-proto/cddl/check.sh` (needs the `cddl` tool).
Check from Python: `tools/verify_evidence.py sl-proto/vectors $(cat sl-proto/vectors/trust-store.pin)`.
```

> **Amended 2026-12-18 (#95).** `check.sh` lists each vector's rule once, in an array `checks`, and before validating anything fails on a `vectors/*.cbor` file without a line there, or a line without its file, so a new vector cannot go unchecked. It runs under the flake's pinned nixpkgs, as CI's `cddl` job and AGENTS.md run it: `nix shell --inputs-from . nixpkgs#cddl -c crates/sl-proto/cddl/check.sh` replaces `nix-shell -p cddl --run ...` here, in Step 5 and in Task 16 Step 3, and the vectors README names that command. On a failure it sets the tool's `CDDL_UNUSED_OK` and drops Ruby's and Bundler's warnings about the gem environment, so only what the tool says of the vector is shown. The script below does not include it; `check.sh` in the repository is the reference.

> **Amended 2026-12-22 (#139 and #146).** The CDDL comments state the trust-store refusals CDDL cannot express (a window ending before it starts, a log key without a window being unbounded, a shared half, thresholds outside 1 to the holders, count caps) and #114's rules for `any`. Comments only; the rules and the committed vectors are unchanged.

> **Amended 2026-12-22 (#144, G18).** The `anchor` rule's consistency path is `[0*65 bstr .size 32]`, as Task 12's amendment of the same date. No committed vector changes.

> **Amended 2026-12-22 (#144, G19).** A comment on the `inclusion-proof` rule says leaf 0 is refused for a frame or device certificate (Task 12's amendment of the same date). The rule and the committed vectors are unchanged.

> **Amended 2026-12-22 (#145, G10, owner's decision of 2026-12-18).** A CDDL comment states the rule for the lists that act as sets (hostnames, scope, protocol versions, boot ids), which CDDL cannot. No committed vector changes: each holds at most one entry per list.

> **Amended 2026-12-22 (#145, G13, owner's decision of 2026-12-18).** A CDDL comment on the frame's key 10 says compressed blocks are exactly one zstd frame.

> **Amended 2026-12-22 (#132).** A CDDL comment on the frame's key 10 says a block is not CBOR and that its layout is in spec 3.1. No rule and no committed vector changes; `block.bin` was walked byte by byte against the spec's text.

> **Amended 2026-12-23 (#148, gap G4 of #146).** The schema gains rules for what Step 1 left out: the five body protected headers, the signer's, the COSE_Sign and COSE_Sign1 envelopes, the unprotected headers of receipts and evidence, and an anchor's two checkpoints, which were `bstr`. Every `*.cose` vector is now validated, whole; no vector changes. `.cbor` holds each byte string's content to its rule. The integers of a header are written `uint .eq 2`, since the pinned tool lets the float 2.0 match a bare `2`. A COSE_Sign signature is any byte string, because a signer with an unknown key is ignored once its headers are checked (spec 1.2); a comment lists what CDDL cannot state of headers and envelopes. `check.sh` fails on anything in `vectors/` that is neither in `checks` nor in its list of files that are not CBOR items. It also builds instances by hand, right ones and ones broken in one place, and requires the first accepted and the second refused; they are generated there, not committed. The script and schema below do not include this; the files in the repository are the reference.

> **Amended 2026-12-24 (#210).** The bare integers left as values are `uint .eq N` too, since the pinned tool took their floats: the log key's roles (`3 => uint .eq 32`) and the kinds of the three log entries (0, 1 and 2). The rule is the same; ranges and map keys already refused floats. `check.sh` builds a broken instance for each, and breaks `crit` label by label: a body's of one unknown label alone, a checkpoint's without each of its labels and with an unknown label in place of each. No committed vector changes. Step 1's schema and the script below do not include this; the files in the repository are the reference.

Create `crates/sl-proto/cddl/check.sh`:

```bash
#!/usr/bin/env bash
# Validate each committed payload vector against its rule in serenlink-v2.cddl with the
# reference `cddl` tool (RFC 8610). Run: nix-shell -p cddl --run sl-proto/cddl/check.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
vectors="$here/../vectors"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

check() {
  local rule=$1 file=$2
  { printf 'root = %s\n\n' "$rule"; cat "$here/serenlink-v2.cddl"; } > "$tmp/schema.cddl"
  if cddl "$tmp/schema.cddl" validate "$vectors/$file" > "$tmp/out" 2>&1; then
    echo "ok    $file ($rule)"
  else
    echo "FAIL  $file ($rule)"; cat "$tmp/out"; exit 1
  fi
}

check trust-store trust-store.payload.cbor
check release-manifest release-manifest.payload.cbor
check identity-cert identity-cert.payload.cbor
check device-cert device-cert.payload.cbor
check frame frame.payload.cbor
check log-entry log-entry.frame.cbor
check log-entry log-entry.device-cert.cbor
check inclusion-proof inclusion-proof.cbor
check checkpoint-protected checkpoint.protected.cbor
check anchor anchor.cbor
```

Then `chmod +x crates/sl-proto/cddl/check.sh`.

- [ ] **Step 5: Validate the vectors against the schema**

Run: `nix-shell -p cddl --run crates/sl-proto/cddl/check.sh`
Expected: ten `ok` lines (the checkpoint's protected header and the anchor included). Also prove the check can fail: `nix-shell -p cddl --run 't=$(mktemp) && cp crates/sl-proto/vectors/device-cert.payload.cbor "$t" && printf "\xa1\x01\x00" > crates/sl-proto/vectors/device-cert.payload.cbor; crates/sl-proto/cddl/check.sh; cp "$t" crates/sl-proto/vectors/device-cert.payload.cbor'` must print `FAIL  device-cert.payload.cbor`, and `git status` must then show no change to the vectors. If the tool rejects the schema's syntax rather than a vector, fix the schema (not the vectors) until all ten pass.

- [ ] **Step 6: Commit**

```bash
git add crates/sl-proto/cddl crates/sl-proto/vectors crates/sl-proto/tests/v2_vectors.rs
git commit -m "sl-proto: CDDL schema and committed v2 vectors"
```

---

### Task 14: Decoders never panic: property tests and fuzz targets

**Files:**
- Modify: `crates/sl-proto/Cargo.toml` (`proptest` dev-dependency)
- Modify: `Cargo.toml` (exclude the fuzz crate)
- Create: `crates/sl-proto/tests/v2_properties.rs`
- Create: `crates/sl-proto/fuzz/Cargo.toml`, `crates/sl-proto/fuzz/.gitignore`, `crates/sl-proto/fuzz/Cargo.lock` (committed: fuzz builds are reproducible), `crates/sl-proto/fuzz/fuzz_targets/{payloads,block,signed,frame_payload,evidence}.rs`

**Interfaces:**
- Consumes: every decoder in `v2`: `cbor::decode`, `TrustStore::from_payload`, `Manifest::from_payload`, `IdentityCert::from_payload`, `DeviceCert::from_payload`, `bitpack::unpack`, `block::Block::decode_bounded`, `signed::{open_multi, open_one}`, `frame::open`, `receipt::{Checkpoint::open, verify_evidence}`.
- Produces: no API.

- [ ] **Step 1: Add the dependency and exclusion**

In `crates/sl-proto/Cargo.toml` under `[dev-dependencies]` add `proptest = "1"`. In `Cargo.toml`, in `[workspace]`, add `exclude = ["crates/sl-proto/fuzz"]`.

- [ ] **Step 2: Write the property tests**

Create `crates/sl-proto/tests/v2_properties.rs`:

```rust
//! No decoder panics on any input, and the codec round-trips what it should (ADR 0014).
mod common;

use std::sync::LazyLock;

use proptest::prelude::*;
use sl_proto::auth::Signer as _;
use sl_proto::v2::bitpack::unpack;
use sl_proto::v2::block::Block;
use sl_proto::v2::device_cert::DeviceCert;
use sl_proto::v2::identity::IdentityCert;
use sl_proto::v2::manifest::Manifest;
use sl_proto::v2::receipt::{Checkpoint, verify_evidence};
use sl_proto::v2::release::Roles;
use sl_proto::v2::signed::{Kind, open_multi, open_one, seal_one};
use sl_proto::v2::trust::TrustStore;
use sl_proto::value::Value;

/// Built once: each world costs SLH-DSA key generation and signing.
static WORLD: LazyLock<common::World> = LazyLock::new(common::world);

// The committed vectors: a real evidence statement whose certificate and anchor the tests replace.
const STORE: &[u8] = include_bytes!("../vectors/trust-store.cose");
const DEVICE: &[u8] = include_bytes!("../vectors/device-cert.evidence.cose");
const IDENTITY: &[u8] = include_bytes!("../vectors/identity-cert.cose");
const FRAME: &[u8] = include_bytes!("../vectors/evidence.cose");
const FRAME_PAYLOAD: &[u8] = include_bytes!("../vectors/frame.payload.cbor");
static VECTOR_STORE: LazyLock<TrustStore> =
    LazyLock::new(|| TrustStore::open_baseline(STORE).expect("vector store"));

fn bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..1024)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    #[test]
    fn payload_decoders_never_panic(b in bytes()) {
        let _ = TrustStore::from_payload(&b);
        let _ = Manifest::from_payload(&b);
        let _ = IdentityCert::from_payload(&b);
        let _ = DeviceCert::from_payload(&b);
    }

    #[test]
    fn block_and_bitpack_decoders_never_panic(b in bytes(), n in 0usize..512) {
        let _ = Block::decode_bounded(&b, 10_000);
        let _ = unpack(&b, &mut 0, n);
    }

    #[test]
    fn signed_object_decoders_never_panic(b in bytes()) {
        let w = &*WORLD;
        let device = w.device.public_key();
        let _ = open_multi(&b, Kind::TrustStore, 64 * 1024, &w.store.release_keys, Roles::TRUST, 1);
        let _ = open_one(&b, Kind::DeviceCert, 1024, &device);
        let _ = sl_proto::v2::frame::open(&b, &device);
        let _ = Checkpoint::open(&b, &w.store);
        let _ = verify_evidence(&b, &w.device_cert, &w.identity_cert, None, &w.store);
    }

    // A device signs whatever payload it likes: the frame payload decoder must be total too.
    #[test]
    fn device_signed_frame_payloads_never_panic(b in bytes()) {
        let w = &*WORLD;
        let signed = seal_one(Kind::Frame, b, &w.device);
        let _ = sl_proto::v2::frame::open(&signed, &w.device.public_key());
    }

    #[test]
    fn a_mutated_device_signed_frame_payload_never_panics(i in any::<prop::sample::Index>(), x in 1u8..=255) {
        let w = &*WORLD;
        let mut payload = FRAME_PAYLOAD.to_vec();
        let at = i.index(payload.len());
        payload[at] ^= x;
        let signed = seal_one(Kind::Frame, payload, &w.device);
        let _ = sl_proto::v2::frame::open(&signed, &w.device.public_key());
    }

    #[test]
    fn a_mutated_valid_block_never_panics(i in any::<prop::sample::Index>(), x in 1u8..=255) {
        let mut b = Block::new(1, 1, 0);
        for t in 0..20u64 {
            b.push_sample(1, Some(-2), t * 1000, Value::F64(t as f64 / 3.0));
            b.push_sample(2, None, t * 1000, Value::Position { lat_e7: t as i32, lon_e7: -(t as i32) });
            b.push_sample(3, None, t * 1000, Value::Blob(vec![t as u8; 2]));
        }
        let mut buf = Vec::new();
        b.encode(&mut buf).unwrap();
        let at = i.index(buf.len());
        buf[at] ^= x;
        let _ = Block::decode_bounded(&buf, 10_000);
    }

    #[test]
    fn integer_and_position_columns_round_trip(
        samples in proptest::collection::vec((any::<u64>(), any::<i64>(), any::<i32>(), any::<i32>(), any::<u32>()), 1..200)
    ) {
        let mut b = Block::new(1, 1, 0);
        for (t, v, lat, lon, e) in &samples {
            b.push_sample(1, None, *t, Value::I64(*v));
            b.push_sample(2, None, *t, Value::Position { lat_e7: *lat, lon_e7: *lon });
            b.push_sample(3, None, *t, Value::Enum(*e));
        }
        let mut buf = Vec::new();
        b.encode(&mut buf).unwrap();
        prop_assert_eq!(Block::decode_bounded(&buf, u32::MAX).unwrap(), b);
    }

    #[test]
    fn scaled_floats_stay_within_half_their_resolution(
        values in proptest::collection::vec(-1.0e6f64..1.0e6, 1..200),
        scale in -4i8..=2,
    ) {
        let mut b = Block::new(1, 1, 0);
        for (i, v) in values.iter().enumerate() {
            b.push_sample(1, Some(scale), i as u64, Value::F64(*v));
        }
        let mut buf = Vec::new();
        b.encode(&mut buf).unwrap();
        let back = Block::decode_bounded(&buf, u32::MAX).unwrap();
        let half = 10f64.powi(i32::from(scale)) / 2.0;
        for ((_, got), want) in back.columns[0].samples.iter().zip(&values) {
            let Value::F64(got) = got else { panic!("not F64") };
            prop_assert!((got - want).abs() <= half * (1.0 + 1e-9) + want.abs() * 1e-15, "{} vs {}", got, want);
        }
    }
}

proptest! {
    // Fewer cases: past the frame, every case verifies hybrid (SLH-DSA) signatures. The fuzz
    // target `evidence` covers this ground at scale.
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn evidence_parts_never_panic(b in bytes()) {
        // A valid frame statement, so the device certificate and the anchor are reached.
        let store = &*VECTOR_STORE;
        let _ = verify_evidence(FRAME, &b, IDENTITY, None, store);
        let _ = verify_evidence(FRAME, DEVICE, IDENTITY, Some(&b), store);
    }
}

/// The inputs the properties mutate are valid, so the decoders behind them are reached.
#[test]
fn the_mutated_inputs_start_valid() {
    let w = &*WORLD;
    let signed = seal_one(Kind::Frame, FRAME_PAYLOAD.to_vec(), &w.device);
    sl_proto::v2::frame::open(&signed, &w.device.public_key()).expect("vector payload opens");
    verify_evidence(FRAME, DEVICE, IDENTITY, None, &VECTOR_STORE)
        .expect("vector evidence verifies");
}
```

- [ ] **Step 3: Run them**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_properties'`
Expected: 10 tests pass in under half a minute (the signed world and the vector store are built once, in a `LazyLock`; the evidence property runs 256 cases, since each verifies SLH-DSA signatures). A failure prints a minimal failing input: that is a real decoder bug; fix the decoder in its module (with a regression test in that module's test file), never the property.

- [ ] **Step 4: Write the fuzz crate**

Create `crates/sl-proto/fuzz/Cargo.toml`:

```toml
[package]
name = "sl-proto-fuzz"
version = "0.0.0"
publish = false
edition = "2024"

[package.metadata]
cargo-fuzz = true

[dependencies]
libfuzzer-sys = "0.4"
sl-proto = { path = "..", features = ["zstd"] }

# Its own workspace: never built with the main workspace.
[workspace]
members = ["."]

[[bin]]
name = "payloads"
path = "fuzz_targets/payloads.rs"
test = false
doc = false
bench = false

[[bin]]
name = "block"
path = "fuzz_targets/block.rs"
test = false
doc = false
bench = false

[[bin]]
name = "signed"
path = "fuzz_targets/signed.rs"
test = false
doc = false
bench = false

[[bin]]
name = "frame_payload"
path = "fuzz_targets/frame_payload.rs"
test = false
doc = false
bench = false

[[bin]]
name = "evidence"
path = "fuzz_targets/evidence.rs"
test = false
doc = false
bench = false
```

Create `crates/sl-proto/fuzz/.gitignore`:

```
target
corpus
artifacts
coverage
```

Create `crates/sl-proto/fuzz/fuzz_targets/payloads.rs`:

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use sl_proto::v2::{device_cert::DeviceCert, identity::IdentityCert, manifest::Manifest, trust::TrustStore};

fuzz_target!(|data: &[u8]| {
    let _ = TrustStore::from_payload(data);
    let _ = Manifest::from_payload(data);
    let _ = IdentityCert::from_payload(data);
    let _ = DeviceCert::from_payload(data);
});
```

Create `crates/sl-proto/fuzz/fuzz_targets/block.rs`:

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use sl_proto::v2::block::Block;

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = Block::decode_bounded(data, 100_000) {
        // Whatever decodes must re-encode to a block that decodes, with the same record count
        // (not full equality: a raw NaN sample is not equal to itself).
        let mut again = Vec::new();
        b.encode(&mut again).expect("a decoded block re-encodes");
        let back = Block::decode_bounded(&again, u32::MAX).expect("re-encoded block decodes");
        assert_eq!(back.record_count(), b.record_count());
    }
});
```

Create `crates/sl-proto/fuzz/fuzz_targets/signed.rs`:

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::v2::release::{ReleaseKey, Roles};
use sl_proto::v2::signed::{Kind, open_multi, open_one};

fuzz_target!(|data: &[u8]| {
    let key = ReleaseKey { ed25519: [1; 32], slh_dsa: [2; 32], roles: Roles::ALL, valid_from_ms: 0, valid_until_ms: None };
    let _ = open_multi(data, Kind::TrustStore, 64 * 1024, core::slice::from_ref(&key), Roles::TRUST, 1);
    let device = KeySigner::from_seed([5; 32]).public_key();
    let _ = open_one(data, Kind::DeviceCert, 1024, &device);
    let _ = sl_proto::v2::frame::open(data, &device);
});
```

Create `crates/sl-proto/fuzz/fuzz_targets/frame_payload.rs`:

```rust
#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use sl_proto::auth::{KeySigner, Signer as _};
use sl_proto::v2::signed::{Kind, seal_one};

// A device signs whatever payload it likes, so the fuzzer signs its input as the device would:
// that reaches the frame payload decoder behind the signature check.
static DEVICE: LazyLock<KeySigner> = LazyLock::new(|| KeySigner::from_seed([5; 32]));

fuzz_target!(|data: &[u8]| {
    let signed = seal_one(Kind::Frame, data.to_vec(), &*DEVICE);
    let _ = sl_proto::v2::frame::open(&signed, &DEVICE.public_key());
});
```

Create `crates/sl-proto/fuzz/fuzz_targets/evidence.rs`:

```rust
#![no_main]
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use sl_proto::v2::receipt::{Checkpoint, verify_evidence};
use sl_proto::v2::trust::TrustStore;

// The committed vectors give the fuzzer a real store, certificates and evidence to mutate.
const STORE: &[u8] = include_bytes!("../../vectors/trust-store.cose");
const DEVICE: &[u8] = include_bytes!("../../vectors/device-cert.evidence.cose");
const IDENTITY: &[u8] = include_bytes!("../../vectors/identity-cert.cose");
const FRAME: &[u8] = include_bytes!("../../vectors/evidence.cose");
// Opened once: it verifies a hybrid signature, which would dominate every run.
static STORE_OPEN: LazyLock<TrustStore> =
    LazyLock::new(|| TrustStore::open_baseline(STORE).expect("vector store"));

fuzz_target!(|data: &[u8]| {
    let store = &*STORE_OPEN;
    let _ = Checkpoint::open(data, store);
    let _ = verify_evidence(data, DEVICE, IDENTITY, None, store);
    let _ = verify_evidence(FRAME, data, IDENTITY, None, store);
    let _ = verify_evidence(FRAME, DEVICE, IDENTITY, Some(data), store);
});
```

- [ ] **Step 5: Run each fuzz target for a minute**

Seed the evidence and frame payload corpora with the real vectors first: `mkdir -p crates/sl-proto/fuzz/corpus/evidence crates/sl-proto/fuzz/corpus/frame_payload && cp crates/sl-proto/vectors/evidence.cose crates/sl-proto/vectors/device-cert.evidence.cose crates/sl-proto/vectors/checkpoint.cose crates/sl-proto/vectors/anchor.cbor crates/sl-proto/fuzz/corpus/evidence/ && cp crates/sl-proto/vectors/frame.payload.cbor crates/sl-proto/fuzz/corpus/frame_payload/`.

Run: `cd crates/sl-proto/fuzz && for t in payloads block signed frame_payload evidence; do nix-shell -p cargo-fuzz cargo rustc --run "RUSTC_BOOTSTRAP=1 cc-progress -l fuzz-$t -- cargo fuzz run $t -- -max_total_time=60" || break; done`
Expected: each target ends with `Done N runs in 60 second(s)` and no crash. A crash writes `artifacts/<target>/crash-*`: reproduce it as a regression test in the decoder's test file, fix the decoder, re-run. If cargo-fuzz refuses the toolchain even with `RUSTC_BOOTSTRAP=1`, or the sanitized build fails to link (the nixpkgs rustc ships no ASan runtime, `librustc-stable_rt.asan.a`), add `--sanitizer none` to `cargo fuzz run` and note it in the commit message.

- [ ] **Step 6: Commit**

```bash
git add Cargo.toml Cargo.lock crates/sl-proto/Cargo.toml crates/sl-proto/tests/v2_properties.rs crates/sl-proto/fuzz/Cargo.toml crates/sl-proto/fuzz/Cargo.lock crates/sl-proto/fuzz/.gitignore crates/sl-proto/fuzz/fuzz_targets
git commit -m "sl-proto: no-panic property tests and fuzz targets for every v2 decoder"
```

---

### Task 15: The independent Python verifier

**Files:**
- Create: `tools/verify_evidence.py`
- Create: `tools/test_verify_evidence.py`

**Interfaces:**
- Consumes: the committed vectors `crates/sl-proto/vectors/{trust-store.cose, trust-store.pin, identity-cert.cose, device-cert.evidence.cose, evidence.cose, anchor.cbor}` (Task 13). Nothing from the Rust code.
- Produces: a command that prints the trust store version it used and the verified frame's facts and exits 0, or prints `REFUSED: <reason>` and exits 1 on any failure (never a traceback).

It is written from the spec, not from the Rust: COSE Sig_structure (RFC 9052 §4.4), deterministic CBOR (every map and header re-encodes to its bytes), RFC 9162 inclusion and consistency, the frame's chain hashes (decompressing zstd frames), the trust store's pin, roles, thresholds and successors, per-signer headers, the identity's hardware scope, device revocation at registration time, log key windows, and the anchor. Known difference, stated in its docstring: `cryptography`'s Ed25519 verify is not strict, so it may accept a signature Rust refuses, never the reverse; RFC 3161 tokens are listed, not verified.

> **Amended 2026-12-15 (review of #17, owner's decision).** The code below landed first as written and was then hardened; `tools/verify_evidence.py` and `tools/test_verify_evidence.py` in the repository are the reference. The reviews (two Claude reviewers, Copilot CLI) found that the code below accepts what the spec and CDDL refuse, or crashes: a negative leaf index in a receipt's unsigned proof reached the root and made "certificate logged before the frame" always true; `true` and `2.0` passed for integers; maps inside tags (cbor2's `frozendict`) skipped the bytewise key-order check; a frame with no blocks, a block count of 2^32 or more, proof hashes not 32 bytes and data after the zstd frame passed; signer headers could carry more than `alg` and `kid`; unsigned bytes raised uncaught exceptions. The verifier now checks each field's type and range where it reads it (the CDDL's bounds; extension values from key 1000 stay unchecked, as the CDDL says), header labels are integers or text, a signer's header is exactly a known `alg` and a 16-byte `kid` in ascending (`kid`, `alg`) order (spec 1.2), the trust store meets spec 1.5 (1 to 6 keys, thresholds between 1 and the keys holding the role, a log key holds no other role, no shared halves, a key window that does not end before it starts) and the caps of spec 7 (trust store 32 KiB, identity certificate 10 KiB, device certificate 1 KiB, blocks 256 KiB), a zstd payload is one zstd frame, and any exception is a refusal. It prints the trust store version it used, since a successor store left out of DIR cannot be noticed. Its docstring lists the differences that remain. Left to later issues: decoding blocks against the header and the 65,536 record cap of spec 3.3 (#65), the facts spec 3.5 asks a verifier to report (#66), RFC 3161 verification (#67), running the tools tests in CI (#68).

> **Amended 2026-12-15 (#36).** The verifier holds a body's protected header to the labels spec 1.2 lists for its kind (a COSE_Sign1's `alg` and `kid`, a checkpoint's `vds`, tree size and time), checks `format` before them, and refuses a `crit` that repeats a label or is not in deterministic order; the tests are in `BodyHeader` in `tools/test_verify_evidence.py`.

> **Amended 2026-12-15 (#70).** The verifier holds every payload, and the anchor, to spec 1.2's nesting bound, `MAX_DEPTH` = 16, counted as the spec counts (and Task 2's decoder): `nesting` reads the bytes before cbor2 decodes them, since cbor2 turns bignums of any size, and some other tags, into Python types that would hide levels; it refuses an indefinite length, which deterministic CBOR never has. The tests are in `Nesting` in `tools/test_verify_evidence.py`: 16 levels pass and 17 are refused, for arrays, maps and tags, empty containers, map keys, bignums of 16 and 17 bytes, a trust store's extension, and truncated or indefinite-length bytes; `test_anchor_nesting` in `Vectors` runs an anchor 16 and 17 deep through the command.

> **Amended 2026-12-16 (#73).** The verifier holds trust stores to Task 5's #73 rules: `parse_store` refuses an explicit `valid_from` of 0, a window on a key without the `log` role, and revocation lists not strictly ascending by serial; `check_successor`, which `pinned_store` runs on each successor in DIR, refuses one that is not newer or revokes less (a falling `min_identity_serial`, a revoked identity serial dropped at or above the new minimum, a device revocation dropped or moved later). The tests are in `Store` and `Successor` in `tools/test_verify_evidence.py`; `Successor` calls `check_successor` on parsed stores, since a signed successor would need the release key's secret.

> **Amended 2026-12-16 (#100, owner's decision).** Spec 1.2 now says a value under an ignored key is any well-formed and valid CBOR: a bignum holds a byte string, and its size is not limited. The verifier already read bignums so (cbor2 refuses a tag 2 or 3 over anything else, and reads any size), and Task 2's decoder now follows it; the verifier is unchanged. The tests are in `Bignums` in `tools/test_verify_evidence.py`.

> **Amended 2026-12-16 (#55).** `consistent` follows Task 11's amendment of the same date: a proof of up to `MAX_PATH + 1` (65) hashes, and with first size 0 a first root of SHA-256 of nothing only (before, it refused size 0 outright). The anchor's path stays bounded at `MAX_PATH` by `proof_path`, as the CDDL says, and no evidence reaches size 0, so the command's results are unchanged. The tests are in `Merkle` in `tools/test_verify_evidence.py`, the same cases as `v2_merkle.rs`.

> **Amended 2026-12-17 (#109 and #119, owner's decisions).** The verifier follows Task 5's #109 amendment. `parse_store` takes the optional key 10, the device floor, a list of 1 to `MAX_FLOOR_STEPS` (= 32) steps `[serial, from_ms]`. It refuses anything else, an empty floor, a step at serial 0, steps not strictly ascending in both serial and `from_ms`, a device revocation the floor covers, and a revoked identity serial below `min_identity_serial`. `floor_from` and `covers` give a serial's floor time and whether a revocation is covered. `check_successor` refuses a successor whose floor revokes the top serial of some current step's range later than that step does, or that drops a device revocation its own floor does not cover. The new `device_ok(store, serial, registered)`, which `main` now uses, refuses a certificate the floor reaches when it was registered at or after its step's `from_ms`. The tests are in `tools/test_verify_evidence.py`: `test_device_floor_empty_or_at_serial_zero`, `test_device_floor_steps_not_ascending_in_serial_and_time`, `test_device_floor_over_the_cap`, `test_device_floor_not_a_list_of_pairs_of_uints` and `test_a_revocation_the_store_already_covers` in `Store`; `test_device_floor_falls_or_moves_later`, `test_each_old_steps_range_is_revoked_no_later`, `test_a_device_revocation_leaves_only_when_the_new_floor_covers_it` and `test_the_floor_and_list_checks_are_pointwise` (2,000 seeded random cases against the pointwise rule) in `Successor`; `Device`; and `Floor`. `Floor` runs the committed evidence through `main` under its store with floor steps added, patching `pinned_store`, since a signed successor would need the release key's secret.

> **Amended 2026-12-18 (#114, owner's decision).** The verifier follows Task 2's #114 amendment. `canonical` decodes with cbor2's `semantic_decoders` set to `Opaque`, which keeps every tag but 2 and 3 as a `CBORTag` over its content, so the bytes are checked against a re-encoding that writes the tag as read: cbor2 left to itself refused `0(1)` and `4(0)`, and decoded `1(1)` to a datetime and `55799(0)` to its content, which do not re-encode to their bytes. `deterministic` refuses `undefined` and any simple value but false, true and null; a NaN other than `f97e00` was already refused, as cbor2's canonical mode writes every NaN so. The docstring's known difference on tags cbor2 decodes itself is gone. The tests are in `IgnoredValues` in `tools/test_verify_evidence.py`, the same values as Task 2's.

> **Amended 2026-12-18 (#122, owner's decision).** The verifier follows Task 5's #122 amendment.

> **Amended 2026-12-22 (#41, owner's decision of 2026-12-15).** The verifier's cap for an identity certificate is 32 KiB, not 10 KiB (`MAX_IDENTITY_CERT` in `tools/verify_evidence.py`, and the refusal text), as Task 7's amendment of the same date. The code above still says 10 KiB; the repository's verifier is the reference.

> **Amended 2026-12-22 (#146).** The verifier already enforces what spec 1.5, 3.3 and 3.5 now state (trust store refusals and caps, certificate limits, boot ids, the 264 KiB frame, receipt and checkpoint order, 2 to 4 tokens); it changed only for #41's 32 KiB identity cap. It does not read release manifests, so their limits are enforced in Rust only.
>
> - `parse_store` takes the optional key 11, the identity floor: a list of 1 to `MAX_IDENTITY_FLOOR_STEPS` (= 32) steps `[serial, from_ms]`, parsed by `parse_floor`, which key 10 now shares. It refuses an empty floor, a first step not above `min_identity_serial` or from 0, and steps not strictly ascending.
> - `identity_steps` gives `[[min_identity_serial, 0]] ++ identity_floor`.
> - `check_successor` refuses a successor whose identity floor revokes the top serial of some current step's range later than that step does.
> - The new `identity_ok(store, serial, registered)` checks the identity at the device certificate's registration time. `main` now runs it after the certificate's receipts, in place of the minimum-and-list check.
>
> The tests are in `tools/test_verify_evidence.py`:
>
> - in `Store`: `test_identity_floor_empty_not_above_the_minimum_or_from_zero`, `test_identity_floor_steps_not_ascending_in_serial_and_time`, `test_identity_floor_over_the_cap` and `test_identity_floor_not_a_list_of_pairs_of_uints`;
> - in `Successor`: `test_identity_floor_falls_or_moves_later`, `test_each_old_identity_steps_range_is_revoked_no_later` and `test_the_identity_floor_check_is_pointwise` (2,000 seeded random cases);
> - `Identity`;
> - `IdentityFloor`, which runs the committed evidence through `main` under its store with identity floor steps added. A step from after the certificate's registration keeps the evidence, even one from the frame's registration.

> **Amended 2026-12-22 (#144, G1).** The verifier follows Task 4's #144 amendment. `body_header` checks `format` ("unsupported format N", or "format is not an integer") before the content type, `crit` and the other labels; `untag` runs it on every COSE object and `header` on the header it is given. The test is `test_another_format_is_refused_before_anything_else_in_the_header` in `BodyHeader`, the same headers as Task 4's.

> **Amended 2026-12-22 (#138, owner's decisions of 2026-12-22).** The verifier follows Task 5's #138 amendment: `parse_store` takes key 6 as pairs and refuses one the identity floor covers, `check_successor` refuses one dropped uncovered or moved later, `identity_ok` holds it to its `from_ms`, and `MAX_TRUST_STORE` is 34 KiB. The tests are in `Store`, `Successor` (`test_the_identity_floor_check_is_pointwise` now covers the list too), `Identity` and `IdentityFloor`.

> **Amended 2026-12-22 (#144, G3).** What cbor2 cannot read (text not UTF-8, `false` in two bytes, a bignum over an integer) is `Refused`: `canonical` and `deterministic`, the only callers of `cbor2.loads` and `cbor2.dumps`, turn cbor2's errors into it, where only `main` did before. `canonical` runs `nesting` itself, so the bound of 16 levels holds for a whole COSE object, each protected header and an inclusion proof too, as Task 2's `cbor::read` holds them, not only for payloads and the anchor; spec 1.2 and 7 now say so. Nothing accepted before is refused: the deepest COSE object the format defines is 5 levels. The tests are `OnlyRefused` and `test_a_whole_cose_object_and_each_header_is_bounded` in `Nesting`; the Rust side's are those of Task 4's and Task 12's #71 amendments.

> **Amended 2026-12-22 (#144, G16, owner's decision of 2026-12-18).** The verifier enforces Task 12's caps before it reads anything: `MAX_RECEIPT` (an anchor's checkpoints included), `MAX_STATEMENT` and `MAX_ANCHOR`; the docstring's known difference on them is gone. The anchor's checks moved from `main` to `open_anchor`. The tests are in `Caps`.

> **Amended 2026-12-22 (#144, G18).** An anchor's consistency path holds up to `MAX_CONSISTENCY_PATH` (65) hashes, not 64 as the #55 amendment above says. The test is `test_an_anchors_consistency_path_holds_up_to_65_hashes` in `Merkle`, the same proof as Task 12's.

> **Amended 2026-12-22 (#144, G19).** `receipts_for` refuses a frame or device certificate at leaf 0 ("leaf 0 is the genesis entry's"). The test is `LeafZero`.

> **Amended 2026-12-22 (#140).** The verifier accepts, under an ignored key, a map whose keys Python counts as equal though CBOR does not (1 and `true`, 0 and `false`, 1 and 1.0), as spec 1.2 and Task 2's `decode` do: cbor2 put such a map in a dict, which dropped an entry, so it was refused as not deterministic. `read` now decodes arrays, maps and tags from the bytes and leaves cbor2 the integers, strings, bignums, floats and simple values; a map no dict can hold becomes `Pairs`, which is not a `dict`, so it is accepted as an ignored value and never read as one of the format's own maps. `Opaque` (the #114 amendment above) is gone, as `read` keeps every tag as read. Keys out of order or repeated are refused as before. The tests are `test_a_map_whose_keys_python_counts_as_equal`, `test_such_a_map_still_has_its_keys_in_order_and_once_each` and `test_such_a_map_never_passes_for_a_map_the_format_reads` in `IgnoredValues`.

> **Amended 2026-12-22 (#145, G10, owner's decision of 2026-12-18).** The verifier refuses hostnames, a scope or boot ids not strictly ascending ("not in deterministic encoding: … not strictly ascending") and a boot id no block uses. It reads no release manifest. The checks on the two payloads move from `main` into `parse_identity` and `parse_frame`, so the tests (`OrderedSets`, `test_a_listed_boot_no_block_uses`) can reach them without signing.

> **Amended 2026-12-22 (#145, G13, owner's decision of 2026-12-18).** The verifier already refused anything after a zstd frame; it now checks the frame's magic number first, so a skippable frame before it is refused for what it is, and its docstring no longer lists the rule as a known difference. The test is `test_zstd_is_exactly_one_frame`, the same cases as Task 10's.

> **Amended 2026-12-22 (#145, G14).** The verifier's messages make Task 10's distinction: "not in deterministic encoding: …" (`one_encoding`) for a second encoding in a block, its framing or an ordered set, "unsupported block version N" and "unsupported compression id N", and anything else is malformed. The test is `Reasons`, the same cases as Task 10's but for column order, which the verifier does not check yet (#135).

> **Amended 2026-12-22 (#135, #132 and #48).** The verifier refuses a block column with a lower `local_id` than the column before it as "not in deterministic encoding", right after reading it and before the rest of the column's header, as Task 9's #121 amendment has the Rust do. It holds blocks to Task 9's #132 rules, each at the same point as the Rust: two defines of one local id, a lost class over 2, a gap within the block's boot that ends before it starts and a column of another type than its define are malformed, and a column's samples out of time order are "not in deterministic encoding". Spec 3.1 now states the byte layout, so the docstring no longer lists the block codec as a known difference. The tests are `test_columns_in_local_id_order`, `test_a_columns_order_is_refused_before_the_rest_of_its_header_is_read`, `test_one_define_for_a_local_id`, `test_a_gaps_lost_class_is_a_class_id`, `test_a_gap_within_the_blocks_boot_does_not_end_before_it_starts`, `test_a_column_has_its_defines_value_type` and `test_a_columns_samples_in_time_order` in `Blocks`, and new cases in `Reasons`.

> **Amended 2026-12-22 (#66, owner's decisions of 2026-12-22).** The verifier reports the data facts of spec 3.5, "What a verifier reports", from the blocks `check_blocks` decodes, so its docstring no longer lists them as a known difference.
>
> - `summarise` dates each sample by the rule spec 3.5 now states and gives the UTC range, the samples with no UTC time, the gaps and the logbook entries; `lag_ms` gives the lag, `None` without a range or outside a signed 64-bit integer.
> - `data_lines` writes them, and `main` prints the whole report at once, after the last check. Step 2's expected output is therefore no longer five fact lines but the lines `trust store`, `device`, `hardware`, `key`, `frame`, `registered`, `anchor`, one `token` per time-stamp token, `data`, `unanchored`, `lag`, `gaps`, one `gap` each, `entries`, one `entry` each with an `attachment` line per hash, `limits` (nothing prevents a live false feed into a software-key device), then `OK`. The committed evidence has no anchor, gap or entry: no UTC range, 9 of 9 samples with no UTC time, no lag.
> - Times print in ms and, up to the year 9999, as UTC.
> - Text the device chose (an entry's text, the hardware id) goes through `quoted`, and a refusal's reason through `printable`: line ends, control characters, ANSI escapes, bidirectional and other characters that do not print are escaped. A refusal could name a signer's algorithm given as text, line ends included, and so print a line of the evidence's choosing after `REFUSED`.
>
> The tests are `Summary` (the rule and the lag, worked out by hand, and the block vector), `Report`, and in `Vectors` `test_vectors_verify`, `test_without_an_anchor` and `test_a_refusal_cannot_forge_a_line`.

> **Amended 2026-12-22 (#153, owner's decision).** `unzstd` refuses a zstd window over 8 MiB ("zstd window over 8 MiB"), read from the frame's header: python-zstandard's own limit is 128 MiB, and it cannot read the largest windows a window byte can state. It reads the stated content size from the header too, for the same reason as Task 10, instead of `zstandard.get_frame_parameters`. The tests are `test_a_zstd_window_is_at_most_8_mib` and `test_a_stated_content_size_over_the_cap_is_too_large`, the same cases as Task 10's.

> **Amended 2026-12-23 (#175).** The verifier refuses any byte after a zstd frame that states no content size, as spec 3.3 says; the #145, G13 amendment above was wrong that it already did. python-zstandard 0.25.0's `allow_extra_data=False` notices such bytes only when the output fills its buffer exactly, so in practice only when the header states the size, and it does not read past the header of a frame that states a size of 0. `zstd_frame_end` now finds the frame's end from its block headers (RFC 8878, 3.1.1), and `unzstd` refuses data after it ("data after the zstd frame") or a frame cut before it ("a cut zstd frame"), both malformed, before decompressing. An output over 256 KiB that the header does not state is refused as "zstd frame over 256 KiB", over a size cap (spec 7) as when it is stated, not as "bad zstd payload"; `unzstd` reads the frame as a stream, to at most one byte past the cap, to tell the two apart. The tests are `test_zstd_is_exactly_one_frame`, now on frames with and without a stated size and a checksum and cut at every byte, the new `test_a_zstd_frame_ends_with_its_last_block`, and `test_zstd_output_over_256_kib`.

> **Amended 2026-12-24 (#176).** `zstd_frame_end` refuses a raw or RLE block over the smaller of the window and 128 KiB (RFC 8878, 3.1.1.2.4) and a compressed block of fewer than 2 bytes (3.1.1.3), both malformed, as Task 10's #176 amendment has the Rust do. python-zstandard 0.25.0 (libzstd 1.5.7) accepted the first in a frame that states its content size and the second in one that does not. Those two checks do not depend on the libzstd a reader has installed. A compressed block over the limit, by its own size or by what it decompresses to, is left to libzstd. 1.5.7 does not check the second when it decodes in one pass, as it does when a frame states its content size and the output has room for it, so `unzstd` reads one byte first; it then compares the output with the stated size itself, which libzstd does not do in parts if the last block is empty. The tests are `test_a_zstd_block_is_at_most_the_window_and_128_kib` and `test_a_zstd_compressed_block_is_at_least_2_bytes`, the same cases as Task 10's but for the signed frame, and new cases in `test_a_zstd_frame_ends_with_its_last_block` for the stated size.

> **Amended 2026-12-25 (#208).** `open_sign` skipped a signer whose key it does not know before it looked at the signature, so one that is `null`, text or a number passed, which the Rust and the CDDL refuse. It now checks first, of every signer, that it is an array of three whose signature is a byte string, after the body's `format` but before its content type and before any signer's header, where the Rust refuses it as `Malformed`. The length of an unknown signer's signature is still not checked, as in the Rust and the CDDL. The code below does not include it. The tests are `test_a_signer_it_does_not_know_still_has_a_byte_string_signature` in `Vectors`, three new ones in `Signers`, and `an_unknown_signers_signature_is_a_byte_string` in Task 4's `v2_signed.rs`.

- [ ] **Step 1: Write the verifier**

Create `tools/verify_evidence.py`:

```python
#!/usr/bin/env python3
"""Verify SerenLink v2 evidence without SerenLink's code (spec 3.5, ADR 0014).

    uv run --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 \
        --with zstandard==0.25.0 python -I tools/verify_evidence.py DIR PIN

DIR holds trust-store.cose (the pinned root; later stores as trust-store.1.cose, .2, ...),
identity-cert.cose, device-cert.evidence.cose, evidence.cose and, if anchored, anchor.cbor.
PIN is the SHA-256 (hex) of trust-store.cose, obtained from SerenLink out of band: never
from the evidence itself.

Written from the spec, not the Rust. Known difference: Ed25519 here is `cryptography`'s
verify, which is not the strict verification the Rust side uses, so it can accept a few
signatures Rust refuses, never the reverse. RFC 3161 tokens are listed, not verified.
"""
import hashlib
import sys
from pathlib import Path

import cbor2
import slhdsa
import zstandard
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ED25519, SLH_DSA = -19, -65537
FORMAT, TREE_SIZE, CHECKPOINT_MS, REGISTERED_MS = -65538, -65539, -65540, -65541
RECEIPTS, VDS, VDP = 394, 395, 396
ROLE_TRUST, ROLE_IDENTITY, ROLE_LOG = 1, 16, 32
MAX_PATH = 64
CONTENT = {
    k: f"application/x.serenlink.{k}+cbor"
    for k in ("trust-store", "identity-cert", "device-cert", "frame", "receipt")
}


class Refused(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


def kid(*parts):
    return hashlib.sha256(b"".join(parts)).digest()[:16]


def verify(alg, ed, slh, msg, sig):
    if alg == ED25519:
        try:
            Ed25519PublicKey.from_public_bytes(ed).verify(sig, msg)
            return True
        except InvalidSignature:
            return False
    if alg == SLH_DSA:
        return slhdsa.PublicKey.from_digest(slh, slhdsa.sha2_128s).verify_pure(msg, sig, b"")
    raise Refused(f"unknown algorithm {alg}")


def head(major, n):
    if n < 24:
        return bytes([major << 5 | n])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * size):
            return bytes([major << 5 | ai]) + n.to_bytes(size, "big")


def deterministic(item):
    """The RFC 8949 §4.2.1 encoding of a decoded item. cbor2's canonical mode sorts map keys
    length-first (RFC 7049), so maps are written in the order read, their keys checked bytewise."""
    if isinstance(item, dict):
        keys = [deterministic(k) for k in item]
        need(all(a < b for a, b in zip(keys, keys[1:])), "map keys not in deterministic order")
        return head(5, len(item)) + b"".join(k + deterministic(v) for k, v in zip(keys, item.values()))
    if isinstance(item, (list, tuple)):
        return head(4, len(item)) + b"".join(deterministic(i) for i in item)
    if isinstance(item, cbor2.CBORTag):
        return head(6, item.tag) + deterministic(item.value)
    return cbor2.dumps(item, canonical=True)


def canonical(data):
    """Decode, refusing anything that is not deterministic CBOR (sorted keys included)."""
    item = cbor2.loads(data)
    need(deterministic(item) == data, "not deterministic CBOR")
    return item


def untag(data, tag):
    item = canonical(data)
    need(isinstance(item, cbor2.CBORTag) and item.tag == tag, f"not COSE tag {tag}")
    return item.value


def header(protected, kind, extra_crit=()):
    h = canonical(protected)
    need(h.get(3) == CONTENT[kind], f"content type is not {kind}")
    need(set(h.get(2, [])) == {FORMAT, *extra_crit}, "unexpected critical labels")
    need(h.get(FORMAT) == 2, "format is not 2")
    return h


def payload_map(raw, known):
    m = canonical(raw)
    need(isinstance(m, dict), "payload is not a map")
    need(all(k in known or k >= 1000 for k in m), "unknown critical payload key")
    return m


def open_sign(data, kind, keys, role, threshold):
    protected, unprotected, payload, signatures = untag(data, 98)
    need(unprotected == {}, "unprotected header not empty")
    header(protected, kind)
    halves = {}
    for sp, su, sig in signatures:
        need(su == {}, "signer's unprotected header not empty")
        h = canonical(sp)
        need(2 not in h, "critical label in a signer's header")
        key = next((k for k in keys if kid(k["ed"], k["slh"]) == h.get(4)), None)
        if key is None:
            continue
        tbs = cbor2.dumps(["Signature", protected, sp, b"", payload])
        need(verify(h[1], key["ed"], key["slh"], tbs, sig), f"bad {kind} signature")
        if key["roles"] & role == role:
            halves.setdefault(h[4], set()).add(h[1])
    met = sum(1 for algs in halves.values() if algs == {ED25519, SLH_DSA})
    need(met >= threshold, f"{kind}: threshold not met")
    return payload


def open_sign1(data, kind, public):
    protected, unprotected, payload, sig = untag(data, 18)
    need(unprotected == {}, "unprotected header not empty")
    h = header(protected, kind)
    need(h.get(1) == ED25519 and h.get(4) == kid(public), f"{kind}: wrong key")
    tbs = cbor2.dumps(["Signature1", protected, b"", payload])
    need(verify(ED25519, public, None, tbs, sig), f"bad {kind} signature")
    return payload


def parse_store(signed):
    s = payload_map(untag(signed, 98)[2], range(1, 10))
    keys = [
        {"ed": k[1], "slh": k[2], "roles": k[3], "from": k.get(4, 0), "until": k.get(5)}
        for k in s[3]
    ]
    return s, keys


def open_store(signed, keys, threshold):
    open_sign(signed, "trust-store", keys, ROLE_TRUST, threshold)
    return parse_store(signed)


def pinned_store(d, pin):
    first = (d / "trust-store.cose").read_bytes()
    need(hashlib.sha256(first).hexdigest() == pin.lower(), "trust store does not match the pin")
    store, keys = parse_store(first)
    open_store(first, keys, store[4][1])
    n = 1
    while (d / f"trust-store.{n}.cose").exists():
        nxt = (d / f"trust-store.{n}.cose").read_bytes()
        new_store, new_keys = parse_store(nxt)
        open_sign(nxt, "trust-store", keys, ROLE_TRUST, store[4][1])  # the old threshold
        open_sign(nxt, "trust-store", new_keys, ROLE_TRUST, new_store[4][1])  # and its own
        need(new_store[1] > store[1], "successor store is not newer")
        store, keys = new_store, new_keys
        n += 1
    return store, keys


def node(a, b):
    return hashlib.sha256(b"\x01" + a + b).digest()


def inclusion_root(leaf, index, size, path):
    """RFC 9162 2.1.3.2, steps 1 to 5."""
    need(index < size, "leaf index not below tree size")
    need(1 <= len(path) <= MAX_PATH, "inclusion path length")
    fn, sn, r = index, size - 1, leaf
    for p in path:
        need(sn != 0, "inclusion path too long")
        if fn & 1 or fn == sn:
            r = node(p, r)
            while not fn & 1 and fn != 0:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = node(r, p)
        fn, sn = fn >> 1, sn >> 1
    need(sn == 0, "inclusion path too short")
    return r


def consistent(first, first_hash, second, second_hash, path):
    """RFC 9162 2.1.4.2."""
    if first == second:
        return not path and first_hash == second_hash
    if first == 0 or first > second or not path or len(path) > MAX_PATH:
        return False
    if first & (first - 1) == 0:
        path = [first_hash] + list(path)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node(c, fr), node(c, sr)
            while not fn & 1 and fn != 0:
                fn, sn = fn >> 1, sn >> 1
        else:
            sr = node(sr, c)
        fn, sn = fn >> 1, sn >> 1
    return fr == first_hash and sr == second_hash and sn == 0


def varint(buf, pos):
    value = shift = 0
    start = pos
    while True:
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not b & 0x80:
            break
        shift += 7
    need(pos - start == max(1, (value.bit_length() + 6) // 7), "overlong varint")
    return value, pos


def sha(prefix, *parts):
    return hashlib.sha256(prefix + b"".join(parts)).digest()


def check_chain(frame):
    need(frame[8] in (0, 1), "unknown compression")
    blocks = frame[10] if frame[8] == 0 else zstandard.ZstdDecompressor().decompress(frame[10], max_output_size=256 * 1024)
    pos, seq, chain = 0, frame[4], frame[6]
    while pos < len(blocks):
        count, pos = varint(blocks, pos)
        length, pos = varint(blocks, pos)
        need(count > 0 and pos + length <= len(blocks), "bad block framing")
        block = sha(b"serenlink/v2/block\0", blocks[pos:pos + length])
        pos += length
        chain = sha(b"serenlink/v2/chain\0", chain, seq.to_bytes(8, "little"), count.to_bytes(4, "little"), block)
        seq += count
    need(seq == frame[5], "end sequence does not match the blocks")
    need(chain == frame[7], "chain hash does not match the blocks")


def open_checkpoint_sig(protected, sig, root, log_keys):
    h = header(protected, "receipt", (TREE_SIZE, CHECKPOINT_MS))
    need(h.get(VDS) == 1, "not RFC9162_SHA256")
    key = next((k for k in log_keys if kid(k["ed"], k["slh"]) == h[4]), None)
    need(key is not None, "not signed by a listed log key")
    need(verify(h[1], key["ed"], key["slh"], cbor2.dumps(["Signature1", protected, b"", root]), sig), "bad checkpoint signature")
    need(key["from"] <= h[CHECKPOINT_MS] and (key["until"] is None or h[CHECKPOINT_MS] <= key["until"]), "log key outside its window")
    return h[4], h[1], (h[TREE_SIZE], h[CHECKPOINT_MS], root)


def receipts_for(statement, entry, log_keys):
    """Receipts in a transparent statement: exactly both halves of one log key, Ed25519 first, one checkpoint."""
    protected, unprotected, payload, sig = untag(statement, 18)
    need(set(unprotected) == {RECEIPTS, REGISTERED_MS}, "statement header incomplete")
    signed = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, sig]))
    need(len(unprotected[RECEIPTS]) == 2, "evidence needs exactly two receipts")
    halves, seen = [], set()
    for receipt in unprotected[RECEIPTS]:
        rp, ru, rpayload, rsig = untag(receipt, 18)
        need(rpayload is None, "receipt payload not detached")
        need(set(ru) == {VDP} and set(ru[VDP]) == {-1} and len(ru[VDP][-1]) == 1, "receipt proofs")
        proof = ru[VDP][-1][0]
        size, index, path = canonical(proof)
        leaf = hashlib.sha256(b"\x00" + cbor2.dumps(entry(signed, unprotected[REGISTERED_MS]))).digest()
        root = inclusion_root(leaf, index, size, path)
        k, alg, cp = open_checkpoint_sig(rp, rsig, root, log_keys)
        need(cp[0] == size, "proof size differs from the checkpoint")
        halves.append((k, alg))
        seen.add((cp, index))
    need(len(seen) == 1, "receipts disagree")
    need(halves[0][0] == halves[1][0] and [a for _, a in halves] == [ED25519, SLH_DSA], "receipts are not Ed25519 then SLH-DSA of one log key")
    (cp, index), registered = seen.pop(), unprotected[REGISTERED_MS]
    need(registered <= cp[1], "registered after its checkpoint")
    return signed, registered, cp, index


def main(d, pin):
    read = lambda n: (d / n).read_bytes()  # noqa: E731
    store, keys = pinned_store(d, pin)
    log_keys = [k for k in keys if k["roles"] == ROLE_LOG]

    identity = payload_map(open_sign(read("identity-cert.cose"), "identity-cert", keys, ROLE_IDENTITY, store[4][5]), range(1, 5))
    need(identity[3] >= store[5] and identity[3] not in store[6], "identity certificate revoked")

    def cert_entry(signed, ms):
        c = payload_map(open_sign1(signed, "device-cert", identity[1]), range(1, 5))
        return [2, hashlib.sha256(signed).digest(), ms, c[2], c[4]]

    signed_cert, cert_ms, cert_cp, cert_index = receipts_for(read("device-cert.evidence.cose"), cert_entry, log_keys)
    device = payload_map(untag(signed_cert, 18)[2], range(1, 5))
    need(not identity[4] or device[3] in identity[4], "device hardware outside the identity's scope")

    def frame_entry(signed, ms):
        f = payload_map(open_sign1(signed, "frame", device[1]), range(1, 11))
        return [1, hashlib.sha256(signed).digest(), ms, f[1], f[2], f[3], f[4], f[5]]

    signed_frame, registered, cp, index = receipts_for(read("evidence.cose"), frame_entry, log_keys)
    frame = payload_map(untag(signed_frame, 18)[2], range(1, 11))
    need(frame[1] == device[2], "frame from another device")
    check_chain(frame)
    need(cert_cp == cp and cert_ms <= registered and cert_index < index, "device certificate not logged before the frame")
    for serial, from_ms in store[9]:
        need(serial != device[4] or registered < from_ms, "device certificate revoked")

    anchored = "none: times are SerenLink's claim"
    if (d / "anchor.cbor").exists():
        a = payload_map(read("anchor.cbor"), range(1, 4))
        need(len(a[1]) == 2, "anchor needs both halves")
        sigs = []
        for signed in a[1]:
            p, u, root, sig = untag(signed, 18)
            need(u == {}, "anchor checkpoint header not empty")
            sigs.append(open_checkpoint_sig(p, sig, root, log_keys))
        need(sigs[0][0] == sigs[1][0] and sigs[0][2] == sigs[1][2] and [sigs[0][1], sigs[1][1]] == [ED25519, SLH_DSA], "anchor halves disagree")
        need(2 <= len(a[3]) <= 4 and all(isinstance(t, bytes) for t in a[3]), "anchor needs two to four time-stamp tokens")
        size, ms, root = sigs[0][2]
        need(ms >= cp[1] and consistent(cp[0], cp[2], size, root, a[2]), "anchor not consistent with the evidence")
        anchored = f"checkpoint {size} at {ms} ms; {len(a[3])} RFC 3161 token(s), not verified here"

    print(f"device       {device[2].hex()}  hardware {device[3]}  serial {device[4]}  key: software-held (no attestation)")
    print(f"frame        class {frame[3]}  sequence {frame[4]}..{frame[5]}")
    print(f"registered   {registered} ms  (leaf {index} of {cp[0]}, checkpoint {cp[1]} ms); certificate {cert_ms} ms")
    print(f"anchor       {anchored}")
    print("OK")


if __name__ == "__main__":
    try:
        main(Path(sys.argv[1]), sys.argv[2])
    except (Refused, cbor2.CBORError, KeyError, IndexError, TypeError, ValueError) as e:
        print(f"REFUSED: {type(e).__name__}: {e}")
        sys.exit(1)
```

- [ ] **Step 2: Run it on the committed vectors**

Run: `cc-progress -l pyverify -- uv run -q --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 --with zstandard==0.25.0 python -I tools/verify_evidence.py crates/sl-proto/vectors $(cat crates/sl-proto/vectors/trust-store.pin)`
Expected: five fact lines (trust store, device, frame, registered, anchor) then `OK` (the pure-Python SLH-DSA verifications take a few seconds each). If a signature fails, compare one side at a time: the Ed25519 halves first (the `cryptography` library is the reference), then SLH-DSA (`verify_pure` is FIPS 205 pure SLH-DSA with an empty context, which is what the `slh-dsa` crate's `Signer` produces). A mismatch is a finding about the Rust code or the spec: fix the side that disagrees with the RFC, regenerate the vectors (Task 13 Step 3) and re-run both.

- [ ] **Step 3: Show it refuses a changed record**

Run: `d=$(mktemp -d) && cp crates/sl-proto/vectors/* "$d" && python3 -c "import sys;p=sys.argv[1];b=bytearray(open(p,'rb').read());b[-70]^=1;open(p,'wb').write(b)" "$d/evidence.cose" && uv run -q --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 --with zstandard==0.25.0 python -I tools/verify_evidence.py "$d" $(cat crates/sl-proto/vectors/trust-store.pin); echo "exit $?"; uv run -q --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 --with zstandard==0.25.0 python -I tools/verify_evidence.py crates/sl-proto/vectors 00; echo "exit $?"`
Expected: a `REFUSED: …` line and `exit 1`, twice (the changed record, then the wrong pin).

- [ ] **Step 4: Run the tests**

Run: `uv run -q --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 --with zstandard==0.25.0 python -I -m unittest discover -s tools`
Expected: `OK`. The tests change copies of the vectors in their unsigned parts (receipt proofs, receipt headers, registration time, successor stores) and build unsigned trust stores, signer lists and frames to probe each check above.

- [ ] **Step 5: Commit**

```bash
git add tools/verify_evidence.py tools/test_verify_evidence.py
git commit -m "tools: independent Python verifier for v2 evidence"
```

---

### Task 16: Whole-workspace verification and the public guard

**Files:**
- Modify: none, unless a check fails.

- [ ] **Step 1: Run every test, with and without zstd**

Run: `nix develop -c bash -c 'cargo test && cargo test --features sl-core/zstd'`
Expected: all pass, v1 tests included (v1 is untouched).

- [ ] **Step 2: The no_std check and clippy**

Run: `nix develop -c bash -c 'cargo check --no-default-features -p sl-proto -p sl-core && cargo clippy -p sl-proto --all-targets -- -D warnings'`
Expected: no errors, no warnings. Fix any clippy finding in `src/v2/` and re-run before going on.

- [ ] **Step 3: The executable definition still agrees**

Run: `nix develop -c bash -c 'cargo test -p sl-proto --test v2_vectors' && nix-shell -p cddl --run crates/sl-proto/cddl/check.sh && uv run -q --with cbor2==6.3.0 --with cryptography==51.0.1 --with slh-dsa==0.2.5 --with zstandard==0.25.0 python -I tools/verify_evidence.py crates/sl-proto/vectors $(cat crates/sl-proto/vectors/trust-store.pin)`
Expected: vectors match, ten CDDL `ok` lines, the Python verifier prints `OK`.

- [ ] **Step 4: The public guard**

Run: `scripts/check-public.sh` (CI runs the same script with the private patterns from the `PUBLIC_GUARD_PATTERNS` secret).
Expected: nothing private reported. Test fixtures use `gateway.example`, which is reserved for documentation.

- [ ] **Step 5: Record the plan's completion**

No commit if nothing changed. If Step 2, 3 or 4 required fixes, commit them:

```bash
git add crates/sl-proto tools
git commit -m "sl-proto: v2 clippy and public-guard fixes"
```

---

## Self-review notes

- **Spec coverage (plan 1's share):** 1.1 envelope, tagged (Task 4); 1.2 headers, must-understand by `crit` and by key range, empty unprotected headers (Tasks 2, 4); 1.3 algorithms (Task 1); 1.4 hybrid rule and thresholds (Tasks 3–4); 1.5 objects, the trust store's log keys and the 32 KiB cap (Tasks 5–7); 1.6 library (Task 1; `no_std` verified before writing); 3.1 codec and logbook entries (Tasks 8–9); 3.3 frames and the third-party chain (Task 10); 3.5 the log's tree, checkpoints, receipts and evidence (Tasks 11–12); 7 refusal codes (Task 1) and receipt refusals (Task 12); 8 testing: CDDL and vectors (Task 13), property tests and fuzzing (Task 14), the independent verifier (Task 15), Merkle proofs for every leaf and size pair (Task 11), byte-change refusal for signed objects, frames and evidence (Tasks 4, 10, 12); the RFC 8032 Ed25519 vector (Task 1).
- **Review 2026-12-10 (Copilot CLI and a Claude reviewer)** is folded in: pinned root and TUF successor rule (Task 5), log key windows (Tasks 3, 12), separate identity and device revocation with effective time (Task 5), manifest anti-rollback and the 32 KiB Trust cap (Task 6), strict varints and the series codec (Task 9), 32-byte domain-separated chain hashes, header claims checked against the blocks, identity hardware scope (Task 10), typed log entries, logged device certificates, time ordering, anchors and the software-key grade (Task 12), per-signer header and canonical protected-header checks (Task 4), distinct seeds and the pin in the vectors (Task 13), a shared world for the property tests (Task 14), and a Python verifier that checks the same rules (Task 15).
- **Not here, by design:** 2 session messages; 3.2 record on change; 3.4 device key generation; 3.5's storage, registration at commit, the device's consistency check over the wire, checkpoint cadence, RFC 3161 anchoring and the public checkpoint repository; 4 evolution; 5 hardware ids on the wire; 6 migration. They are plans 2–6.
- **Spec amendments** (cap 32 KiB, payload key range, receipts, entries, tagging) are in the spec and ADRs 0012–0015 as of 2026-12-10, not made by this plan.
- **Assumptions the plan checks rather than trusts:** coset's header label order (Global Constraints; a vector diff shows any change); SLH-DSA signing is deterministic (Task 13 Step 3); Rust and Python SLH-DSA agree on pure FIPS 205 with an empty context (Task 15 Step 2); the CDDL tool accepts the schema (Task 13 Step 5); cargo-fuzz runs on the stable toolchain with `RUSTC_BOOTSTRAP=1` (Task 14 Step 5).
