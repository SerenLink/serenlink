# 0019. No urgent upload class

Date: 2026-12-22. Status: accepted. Spec: `docs/specs/2026-12-22-device-engine-and-protocol-2-design.md`.
Follows ADR 0005.

## Context

SignalK alarms (`notifications.*`) could be sent at once, or wait for the next frame like all other data. The owner decided on fixed 60 s frames on 2026-12-03, and left open whether alarms were an exception.

## Options

- No urgent class: every class seals every 5 s and frames every 60 s.
- A change in `notifications.*` seals and sends a frame at once.

## Decision

No urgent class (the owner, 2026-12-22).

## Consequences

An alarm reaches the server up to about a minute late. That is accepted: the website is a logbook, and alarms sound on board. There is one framing rule in the device and in both servers. Alerts ashore, if they come, are a feature of their own with their own path.
