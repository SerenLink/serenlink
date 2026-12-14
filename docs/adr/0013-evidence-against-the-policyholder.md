# 0013. Evidence against the policyholder, graded

Date: 2026-12-10. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

The threat model of 2026-12-03 ("opportunistic") covered outsiders. In a claim dispute the party with motive and physical access is the policyholder, who owns the device.

## Options

- Treat all devices alike.
- Grade evidence by what protects the device key and by upload lag, and report the grade.
- Refuse evidence from software-key devices.

## Decision

A verifier reports, with every verified frame: the hardware id; the key's protection, which is software-held for every device until verified attestation exists (the hardware id is the device's own claim and cannot raise the grade; review 2026-12-10); the data's UTC range from its valid time anchors; the lag between that and its registration time; whether the record is anchored; and the logbook entries. Gaps (power off, no data, breaks in the chain between frames) are shown, never hidden. Revoking a device takes effect from a stated time, so frames registered before a key was reported lost keep their standing.

## Consequences

Honest claims about what the record proves. A software-key device stops after-the-fact fabrication only through receipts; it cannot stop a live false feed. The appliance spec must protect its key (secure boot, flash encryption, hedged signing).
