# 0006. Record on change, with a heartbeat

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

37 % of rows in `sl` repeat the previous value. Outages must stay visible.

## Options

- Record on change with a heartbeat on the device.
- Server-side dedup later.
- Leave repeats.

## Decision

A sample is recorded on change or when the signal's `heartbeat_ms` (default 60 s) has passed; silence beyond it means no data.

## Consequences

Saves storage on device, wire and server. The define carries `heartbeat_ms` so the server knows what silence means.
