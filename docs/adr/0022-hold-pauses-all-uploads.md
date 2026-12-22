# 0022. `Hold` pauses all uploads

Date: 2026-12-22. Status: accepted. Spec: `docs/specs/2026-12-22-device-engine-and-protocol-2-design.md`
section 5.4.

## Context

In the previous product a device in `Hold` was over its quota, and the server took only class P0 from it. The product rule has since changed: over quota, everything is still recorded and uploaded; uploads stop only when the owner stops paying.

## Options

- `Hold` pauses every class.
- `Hold` keeps taking P0.
- Two states, one of each.

## Decision

`Hold` pauses every class (the owner, 2026-12-22). It is used for non-payment, and for two copies of a device fighting over one identity. Being over quota does not change the state.

## Consequences

The device goes on recording into its own log, and uploads the backlog when the hold ends, if the log has kept it. What it had to evict is declared as gaps. The control lane works throughout, so a held device can still update.
