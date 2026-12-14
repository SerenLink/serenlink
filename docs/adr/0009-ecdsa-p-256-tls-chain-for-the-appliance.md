# 0009. ECDSA P-256 TLS chain for the appliance

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

Mbed TLS 4.1.1 in ESP-IDF 6.1.1 has no EdDSA; today's TLS chain is Ed25519.

## Options

- ECDSA P-256 chain for the appliance beside the Ed25519 chain.
- Re-root everything on ECDSA.

## Decision

A separate ECDSA P-256 CA and server leaf for the appliance; the trust store carries its root.

## Consequences

Two TLS chains to operate. The RFC 9266 exporter must be enabled in the firmware build.
