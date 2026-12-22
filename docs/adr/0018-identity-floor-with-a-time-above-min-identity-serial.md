# 0018. The identity floor has timed steps above `min_identity_serial`

Date: 2026-12-18. Status: accepted. Spec: `docs/specs/2026-12-04-format-and-trust-v2-design.md`
section 1.5. Follows ADR 0017.

## Context

An identity certificate below `min_identity_serial` is refused, whatever the time. So raising the
minimum, the only way to compact identity revocations, withdraws the standing of every device
certificate the identity ever signed, and with them every frame those devices ever registered.
ADR 0013 says a revocation takes effect from a stated time, and ADR 0017 gave the device floor
timed steps for that reason. Key 5 is required, and the committed trust-store vector carries it
(`min_identity_serial` = 1).

## Options

- A: keep key 5 and add an optional key 11, `identity_floor`, with timed steps above the
  minimum. The two keys are read as one list, `[[min_identity_serial, 0]] ++ identity_floor`.
- B: make key 5 itself the step list, as key 10 is. One field, but the committed vector would
  no longer decode and would have to be regenerated, with its pin.
- C: give key 5 a single `from_ms` in a new key. This is ADR 0017's option B, rejected there:
  the first time would hold for the floor's whole life.

On the time the step is compared with:

- the device certificate's receipted registration time (the type 2 log entry);
- the frame's registration time, as for a device revocation.

## Decision

A, with the device certificate's registration time (the owner, 2026-12-18, #122).

- **Shape.** The trust store carries `identity_floor`, optional (key 11): a list of 1 to 32
  steps `[serial, from_ms]`. It reads with the minimum as `[[min_identity_serial, 0]] ++
  identity_floor`, under ADR 0017's rules. An identity serial is revoked from the `from_ms` of
  the first step above it. The minimum's step, from 0, revokes whatever the time, even data
  with no proven time, as the minimum always has.
- **One encoding.** The first timed step must be above the minimum and from 1 ms at least.
  Otherwise it would revoke nothing more, or would be the minimum written another way.
- **Successors.** For each current step, the minimum's included, the successor revokes the
  step's top serial from the same time or earlier. So the minimum never falls, raising it over
  a step is growth, and so is merging two steps.
- **Which time.** An identity signs device certificates, not frames. The step is therefore
  compared with the receipted registration time of the device certificate the identity
  signed, and `verify_chain_at` takes that time as well as the frame's. With no proven time,
  an identity in a timed step is refused.

## Consequences

Retiring an identity keeps the standing of the devices it paired before the step's time,
including their later frames. A certificate registered from that time loses it. That is what
ADR 0013 asks, without a format bump and without changing the committed vectors.

The costs:

- Two keys describe one floor.
- A listed identity revocation still has no time, so it withdraws everything (#138). Since
  2026-12-22 it has one (ADR 0023).
- A merge at the cap loses standing over one range, as for devices.
- A store with every list and both floors full is about 33,277 bytes signed, over ADR 0002's
  32 KiB. The trust store's cap is 33 KiB, so a full store still fits (the owner, 2026-12-18).
  ADR 0023 raises it to 34 KiB.
