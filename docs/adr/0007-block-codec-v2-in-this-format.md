# 0007. Block codec v2 in this format

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

An appliance may lack zstd; the codec study measured the options.

## Options

- Decide codec v2 now.
- Reserve a codec id; decide later.

## Decision

Decide now: delta timestamps, decimal-scaled integers, zigzag, bit packing; no delta-of-delta.

## Consequences

One format change instead of two.
