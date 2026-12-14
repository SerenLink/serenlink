# 0004. Device-signed frames

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

Insurers require a proper logbook; replacing it needs data a third party can check without trusting SerenLink. Today the device does not sign data; trust rests on the TLS session.

## Options

- The device signs each frame (COSE_Sign1).
- The server signs exports on request.
- Nothing now.

## Decision

The device signs each 60 s frame with its own Ed25519 key; the server identity key certifies device keys at pairing; the server keeps signed frames as long as their data.

## Consequences

About 1,440 signatures a day per class; ~104 B each. Storage of signed originals is a server-spec concern. Deterministic signing on an ESP32 is a fault-attack risk for the appliance spec.
