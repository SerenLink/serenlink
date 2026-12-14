# 0005. 5 s seals, 60 s frames

Date: 2026-12-04. Status: accepted. Spec: `docs/superpowers/specs/2026-12-04-format-and-trust-v2-design.md`.

## Context

Today P0 seals every 1 s and P1/P2 every 5 s, one upload frame per block: 62 k frames, syncs and server rows per boat-day. The website is a logbook, not live status. The codec study measured large gains from compressing many blocks together.

## Options

- Today's 1 block per frame.
- Pack queued blocks only.
- P0 seals every 5 s, sealed at once on alarms.
- Fixed frames.

## Decision

Seal every class every 5 s; frame one class every 60 s, plus queued backlog up to a cap.

## Consequences

A power cut loses at most 5 s. Device syncs fall to about 17 k a day. Live data on the website runs up to a minute behind. No urgent class.
