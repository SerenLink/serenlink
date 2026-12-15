//! Format v2 (`docs/specs/2026-12-04-format-and-trust-v2-design.md`): COSE signed
//! objects with hybrid release keys, block codec v2 and device-signed frames. It lives beside
//! v1 until every consumer has moved; then v1 goes.
pub use coset;

pub mod alg;
pub mod bitpack;
pub mod block;
pub mod cbor;
pub mod device_cert;
pub mod frame;
pub mod identity;
pub mod manifest;
pub mod merkle;
pub mod receipt;
pub mod refusal;
pub mod release;
pub mod signed;
pub mod trust;
