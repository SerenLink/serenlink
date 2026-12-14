# 0008. Update-me floor and a 3-year support window

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

A sealed appliance on an unvisited boat may skip updates for years.

## Options

- Floor plus 3-year full support.
- Full support forever.
- Floor plus 12 months.

## Decision

A frozen floor (minimal Hello, identity proof, UpdateRequired, artifact download) on every server forever; full service for at least 3 years after a successor ships; retirements announced in the trust store.

## Consequences

Every server carries the floor; CI keeps each shipped version's device code as a fixture.
