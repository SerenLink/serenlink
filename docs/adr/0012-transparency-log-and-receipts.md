# 0012. Transparency log and receipts

Date: 2026-12-10. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

The record's value is evidence in a dispute between a policyholder and an insurer (research 2026-12-10: no policy requires a log; they ask for maintenance evidence, cruising-area and laid-up compliance, and proofs of a claim). Device signatures alone prove only that a key signed the data, not when: a policyholder holding a Pi's key could sign a made-up record after an incident, and the server could drop or alter frames unnoticed.

## Options

- Device signatures only.
- The server countersigns each frame on arrival (RFC 9338).
- The server registers each frame in an append-only Merkle log and issues COSE Receipts (RFC 9942, the SCITT shape of RFC 9943), anchored daily outside SerenLink.

## Decision

The gateway is a transparency service. Each committed frame is registered in an RFC 9162 Merkle tree (VDS RFC9162_SHA256) as a typed entry: [kind, SHA-256 of the object, registration time, subject], the subject naming the frame's device, epoch, class and sequence range. Device certificates are registered the same way at pairing, as Certificate Transparency logs certificates, and evidence must show the certificate receipted under the frame's checkpoint, registered first. The log signs its root every 10 s with the Ed25519 half of a hybrid log key and every hour with both halves. Receipts are COSE Receipts built on demand from a checkpoint. A device keeps its newest checkpoint and checks consistency on every session. Once a day the hybrid checkpoint is timestamped by two RFC 3161 time-stamping authorities and appended to a public checkpoint repository. Log keys are listed in the trust store with a LOG role and no other, and a validity window that bounds the checkpoints they may sign. A verifier starts from a pinned trust root published out of band, never from the evidence.

## Consequences

Evidence shows when a frame existed (its registration time). Against the policyholder that holds once receipted. Against SerenLink it holds only once the frame's checkpoint is anchored and the anchor's time-stamps are verified; before that the registration time is SerenLink's claim, and a verifier reports which case applies (review 2026-12-10). RFC 3161 token verification is not in the `no_std` library; it comes with the authorities' choice (plan 3). A monitor can find a duplicate frame or a second certificate for a device from the entries' subjects. The server keeps the log's entries (hashes and times) for the log's lifetime, even for deleted data. One SLH-DSA signature an hour, not per frame. A live false feed into a software-key device is not prevented (ADR 0013).
