# 0002. Hybrid release keys: Ed25519 + SLH-DSA-SHA2-128s

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

Release keys are fixed in devices for a 10-year appliance life; a quantum computer that forges Ed25519 within that life would let an attacker sign anything. Measured: SLH-DSA-128s public key 32 B, signature 7,856 B, verify 0.1 ms native; ML-DSA-65 needs 57 KiB of verify stack. Both RustCrypto crates are pre-1.0 and unaudited.

## Options

- Ed25519 only.
- SLH-DSA only.
- Hybrid Ed25519 + SLH-DSA, both required.
- Hybrid Ed25519 + ML-DSA-65.

## Decision

Hybrid Ed25519 + SLH-DSA-SHA2-128s, both signatures required per release key. SLH-DSA rests only on the hash function; the hybrid guards mainly against bugs in a young crate.

## Consequences

Trust store cap 12 to 32 KiB (three hybrid signatures and a full payload), identity certificate cap 1 to 10 KiB. Signing takes 0.1–0.5 s, offline. Session auth, device keys and configuration stay Ed25519 (rotatable).
