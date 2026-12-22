# 0020. A frame is built and signed when it is sent

Date: 2026-12-22. Status: accepted. Spec: `docs/specs/2026-12-22-device-engine-and-protocol-2-design.md`.
Follows ADR 0004 and ADR 0005.

## Context

The device's log stores blocks sealed every 5 s. A frame groups up to 60 s of them, or up to 256 KiB of backlog, under one signature. The frame can be made on a timer and stored, or made when it is sent.

## Options

- Build at upload, from the log, and never store the frame.
- Build at each 60 s close, and store the signed frame.

## Decision

Build at upload (the owner, 2026-12-22).

## Consequences

- Data is written to flash once, and a backlog packs into full frames instead of one small frame a minute.
- Sending the same records again may give other bytes: another grouping, or another compressor version. So the server compares resends by chain hash, and takes a new frame only from its mark.
- A record is not signed while it waits in the log. Its chain hash is there, and the signature covers it when it is sent. The signature never showed when data was recorded; time anchors and, from M5, the registration time do.
