//! The SerenLink gateway's protocol core: a state machine with no I/O, the checks a frame
//! passes before it reaches it, the contract a store keeps, and an executor that completes
//! every request at once for tests and the hunt.
pub mod admission;
pub mod check;
pub mod contract;
pub mod entropy;
pub mod limits;
pub mod machine;
pub mod mem_store;
pub mod store;
pub mod sync_gateway;
pub mod test_identity;
pub mod types;
