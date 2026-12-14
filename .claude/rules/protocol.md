---
paths:
  - "crates/sl-proto/**"
  - "crates/sl-core/src/session.rs"
  - "crates/sl-core/src/control.rs"
---
# Protocol and formats

- The format contract is `docs/specs/2026-12-04-format-and-trust-v2-design.md`; reasons are in
  `docs/adr/`. Code follows the spec; a needed spec change is an owner-gated PR of its own.
- Signed objects: tagged COSE, deterministic CBOR, empty unprotected headers, payload keys below
  1000 must be understood. Refuse, with a reason code, anything else.
- Every decoder is total: arbitrary bytes give an error, never a panic (property tests and fuzz).
- A protocol rule changes in device, sans-IO server and reference server together, one PR.
- `cargo check --no-default-features -p sl-proto -p sl-core` after every change.
