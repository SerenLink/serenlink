# 0011. Certificates without expiry; freshness from the trust store

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

Devices may be offline for long periods and lack trusted time; ESP-IDF's Mbed TLS checks no dates by default. RFC 5280 gives notAfter 99991231235959Z for no expiry.

## Options

- Dated certificates.
- No expiry; freshness and revocation through the signed trust store.

## Decision

Identity and device certificates carry no expiry; the trust store's `fresh_until`, checked against GNSS time, and revocation by serial provide freshness.

## Consequences

A device with no trusted time source cannot tell that its store is stale; it reports that it has no trusted time as a status, and keeps working on the store it has.
