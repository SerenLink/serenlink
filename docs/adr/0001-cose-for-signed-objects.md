# 0001. COSE for signed objects

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

Signed objects (trust store, manifests, certificates, frames) must be verifiable by third parties such as insurers and certifiers, must make old devices refuse rules they do not understand, and must carry algorithm ids. Today they are protobuf bodies with a bare Ed25519 signature; prost drops unknown fields silently.

## Options

- A: keep protobuf, add a format version, a critical-tag list and signature lists. Least work; no standard verifier.
- B: COSE (RFC 9052) over deterministic CBOR for signed objects; protobuf for session messages; custom block codec.
- C: one custom TLV with a must-understand bit per tag. Uniform; every parser bug and the whole bus factor are ours.

## Decision

B. The owner expects insurance verification and certifications, so standard tooling matters; COSE has a standard `crit` header and multi-signer structure, and ML-DSA in COSE is already a standard (RFC 9964).

## Consequences

Two encodings on devices (CBOR for signed objects, protobuf for messages). SLH-DSA's COSE id is still a draft: a private-use id until then. Firmware manifests could later follow SUIT (RFC 9019/9124).
