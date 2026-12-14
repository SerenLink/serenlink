# 0003. Thresholds and roles in the format, threshold 1 today

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

The reviews recommended 2-of-3 release keys stored apart and a separate firmware key. The owner holds keys alone.

## Options

- 2-of-3, three sticks stored apart.
- 1-of-2.
- 1-of-1 now, with thresholds and roles in the format.

## Decision

1-of-1 now. Roles and per-role thresholds are fields of the trust store, all 1.

## Consequences

Raising the threshold or splitting roles later is a signed trust-store update, not a format change. Losing the one stick means re-provisioning devices by hand until then.
