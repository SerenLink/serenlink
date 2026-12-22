# 0023. A listed identity revocation has a time

Date: 2026-12-22. Status: accepted. Spec: `docs/specs/2026-12-04-format-and-trust-v2-design.md`
section 1.5. Follows ADR 0018.

## Context

ADR 0018 gave the identity floor timed steps, but `revoked_identity_serials` (key 6) stayed a list
of bare serials. Listing one identity therefore withdrew the standing of every device certificate
it ever signed, whatever its registration time. That is against the principle of ADR 0013, which
ADR 0018 applied to identities. The committed trust-store vector carries key 6 as an empty list.

## Options

- A: key 6 becomes `[[serial, from_ms]]`, the shape of `revoked_devices`. An empty list has the
  same bytes, so the committed vector does not change.
- B: keep key 6 and add an optional key for timed revocations. Two lists for one thing, with a
  rule for a serial in both.
- C: keep bare serials, and retire an identity with a time only through the floor. The floor
  revokes a range of serials, so it cannot single out one identity.

A full store grows by 640 bytes to 33,917 signed, over the 33 KiB cap. So either the cap rises,
the list shortens, or a full store may not fit.

## Decision

A, with the cap raised to 34 KiB (the owner, 2026-12-22, #138).

- **Which time.** As for the identity floor: `from_ms` is compared with the receipted registration
  time of the device certificate the identity signed. With no proven time the identity is refused.
- **One encoding.** Strictly ascending by serial. A revocation the identity floor already makes,
  from the same time or earlier, is refused as non-canonical. The minimum's step is from 0, so
  this covers every serial below `min_identity_serial`.
- **Successors.** A listed revocation never moves later, and leaves the list only once the
  successor's identity floor covers it.

## Consequences

Identity and device revocations follow the same rules, listed or by floor. Revoking one identity
keeps the standing of the devices it paired before `from_ms`, including their later frames; an
operator who trusts none of them lists it from 0. A timed step of the identity floor can now
compact listed identities, which only `min_identity_serial` could before.

A store written with bare serials in key 6 is refused as malformed. None exists: format 2 has not
shipped.
