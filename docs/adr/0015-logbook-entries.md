# 0015. Logbook entries in blocks

Date: 2026-12-10. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

Policies ask for documented servicing (Pantaenius excludes engines not "appropriately serviced … every 12 months … and such servicing has been documented", MARINE/D79 p8), laid-up periods (MARINE/D78 p19) and reports of an incident (MARINE/D79 p17). Instruments cannot record these.

## Options

- Keep the entries record reserved.
- Define it now: kind, time, text and attachment hashes, carried in blocks so the device signs it and the log receipts it.

## Decision

Block section 5 holds entries: note, service, crew, laid-up start, laid-up end, incident; with the time entered, up to 1 KiB of text and up to 8 SHA-256 hashes of attachments (invoices, photos) kept elsewhere.

## Consequences

Service records and incident reports carry the same proof of time as instrument data. Engine run time (SignalK `propulsion.*.runTime`) is already recorded (the v2 agent's policy test), so hours between services are evidenced too.
