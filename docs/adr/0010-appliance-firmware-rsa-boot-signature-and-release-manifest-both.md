# 0010. Appliance firmware: RSA boot signature and release manifest, both

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

ESP32-S3 secure boot v2 accepts only RSA-3072, a fourth key type.

## Options

- Both checks required.
- Boot signature only.
- Manifest only (no secure boot).

## Decision

Both: the ROM checks RSA so the chip boots the image; the release-key manifest decides what should run. The RSA key is held with the release key, 1-of-1.

## Consequences

Two signatures per firmware release; one more key in the ceremony.
