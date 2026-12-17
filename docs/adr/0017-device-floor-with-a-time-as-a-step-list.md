# 0017. Device revocations compact under a floor of timed steps

Date: 2026-12-17. Status: accepted. Spec: `docs/specs/2026-12-04-format-and-trust-v2-design.md`
section 1.5.

## Context

Device certificates have no expiry (ADR 0011), and revocation only grows from a store to its
successor. With `revoked_devices` capped at 256 entries, a fleet could revoke 256 devices in its
whole life, and then no later store could revoke another without a format change. Identity
certificates already compact under `min_identity_serial`. A device revocation takes effect from a
stated time, so frames registered before it keep their standing (ADR 0013). A floor that refuses
a certificate whatever its registration time would withdraw the standing of every frame ever
receipted from the devices below it.

## Options

- A: a minimum serial with no time, like `min_identity_serial`. Simplest; withdraws the
  standing of every frame below it.
- B: one floor `[serial, from_ms]`, every certificate below `serial` revoked from `from_ms`. Keeps
  standing once; its time can only move earlier, so later raises withdraw standing.
- C: a list of steps `[serial, from_ms]`, strictly ascending in both, a serial revoked from the
  `from_ms` of the first step above it. Each compaction keeps its own time; up to 32 steps to
  carry, and a merge at the cap loses a bounded range.

## Decision

C. The trust store carries `device_floor`, a list of 1 to 32 steps `[serial, from_ms]`, strictly
ascending in serial and in `from_ms`, optional (key 10). A successor's floor revokes every serial
the current floor revokes, from the same time or earlier. Two adjacent steps may merge into the
higher serial at the lower time, which is growth; an operator does so when the list is full. A
store that lists a revocation its own floor or `min_identity_serial` already makes is refused as
non-canonical. Device serials are assigned in ascending order at pairing, unique across every
identity, so a lower serial is an older certificate.

## Consequences

The minimum serial with no time breaks ADR 0013. A single floor keeps standing once, but its
`from_ms` can only move earlier, so the first floor's time would hold for the fleet's whole life:
every later raise would withdraw the standing of devices retired after it, which is the usual
case, and the cap would bind again. Steps let each compaction carry its own time; only a merge at
the cap loses standing, over one bounded range of serials and times that the operator chooses.
The listed revocations stay one encoding of a store. The change was cheap before format 2 ships;
afterwards it would need a format bump on every device.
