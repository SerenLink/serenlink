# 0014. Executable format definition

Date: 2026-12-10. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

Agents write most of the code, and third parties (insurers, certifiers, the appliance firmware) must implement the formats without reading our Rust. Prose specs drift from code; agents miss edge cases that tools find.

## Options

- Prose spec and Rust tests only.
- Add machine-checkable definitions: CDDL schemas (RFC 8610), committed test vectors, property tests and fuzzing for every decoder, and a second, independent verifier.

## Decision

Every CBOR payload has a CDDL rule in `crates/sl-proto/cddl/`; committed vectors in `crates/sl-proto/vectors/` are regenerated only on purpose and validated by the reference `cddl` tool; every decoder has a no-panic property test and a cargo-fuzz target; an independent Python verifier (`tools/verify_evidence.py`) must accept the evidence vector.

## Consequences

A format change shows up as a vector diff in review. The Python verifier proves the format is defined by the spec, not the Rust code. Fuzzing needs the nightly-only sanitizer flags (run with RUSTC_BOOTSTRAP=1).
