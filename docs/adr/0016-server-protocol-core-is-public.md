# 0016. The server half of the protocol is public

Date: 2026-12-14. Status: accepted.

## Context

V3 splits SerenLink into a public repository (formats, device engine, plugin, verifier) and a
private one (the production server and operations). In v2 one rule kept the protocol honest: the
reference server and the gateway's sans-IO core change together, in one commit, and send the same
bytes. Split across two repositories, that rule would need cross-repository coordination on every
protocol change.

## Options

- Keep the sans-IO server core private; version the protocol between repositories.
- Make the sans-IO server core public, beside the device side and the reference server.

## Decision

The sans-IO server core (`sl-server-core`: the protocol state machine over a storage trait, and its
in-memory store), the reference server, the simulator and the in-memory hunt live in this public
repository. The private server keeps the I/O shell, the PostgreSQL store, the decoder, the evidence
services, accounts and operations.

## Consequences

A protocol change stays one PR, checked by the differential tests in one CI run. Third parties can
read exactly how a server must behave. Nothing secret is exposed: the protocol's security never
depended on the server code being hidden. The private server must take protocol changes by tag, and
runs the public hunt profiles against its PostgreSQL store in its own CI.
