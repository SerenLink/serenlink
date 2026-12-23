//! SerenLink's formats: the wire messages (`wire`), and format 2
//! (`docs/specs/2026-12-04-format-and-trust-v2-design.md`): COSE signed objects with hybrid
//! release keys, block codec v2 and device-signed frames.
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub use coset;

pub mod alg;
pub mod artifact;
pub mod auth;
pub mod bitpack;
pub mod block;
pub mod cbor;
pub mod compress;
pub mod device_cert;
pub mod error;
pub mod frame;
pub mod identity;
pub mod ids;
pub mod lp;
pub mod manifest;
pub mod merkle;
pub mod receipt;
pub mod record;
pub mod refusal;
pub mod release;
pub mod signed;
pub mod trust;
pub mod value;
pub mod varint;
pub mod wire;

/// The modules' old path, until the next commit moves every use of it.
pub mod v2 {
    pub use crate::{
        alg, bitpack, block, cbor, coset, device_cert, frame, identity, manifest, merkle, receipt,
        refusal, release, signed, trust,
    };
}
