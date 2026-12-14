# SerenLink

Boat data, recorded on board, uploaded reliably, verifiable by anyone.

This repository holds the open parts of SerenLink: the wire and signed-object formats, the device
engine, the server half of the protocol, a reference server and fleet simulator, the SignalK
plugin, and an independent evidence verifier.

- Architecture: [`docs/architecture.md`](docs/architecture.md)
- The format contract: [`docs/specs/2026-12-04-format-and-trust-v2-design.md`](docs/specs/2026-12-04-format-and-trust-v2-design.md)
- Decisions: [`docs/adr/`](docs/adr/)

## Building

Everything builds in the Nix flake's dev shell:

```bash
nix develop -c cargo test --workspace --features sl-core/zstd
nix develop -c cargo check --no-default-features -p sl-proto -p sl-core   # no_std
```

## Status

Pre-release. Formats may still change until the first device outside the maintainers' control
ships; after that, every change is backward compatible.

## Licence

Apache-2.0.
