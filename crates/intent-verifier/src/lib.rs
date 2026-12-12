//! # ceg-intent: Transaction Intent Verifier
//!
//! Checks that what a wallet is about to sign is what the user meant:
//!
//! * [`eip712`]: typed-data validation, `encodeType`, `hashStruct` and the signing digest.
//! * [`erc7730`]: clear-signing descriptor rendering, hidden-parameter detection and lint.
//! * [`abi`]: bounded calldata decoding, including nested Safe `execTransaction` and multicall.
//! * [`proxy`]: EIP-1967/1822/beacon/1167/7702/Safe resolution as an I/O-free state machine.
//! * [`simulate`]: `eth_simulateV1` / `debug_traceCall` planning and asset-diff analysis.
//! * [`intent`]: intent vs payload comparison → approved / review / rejected with reason codes.
//! * [`binding`]: signed approval records bound to the payload hash.
//!
//! The crate does no network I/O unless the `rpc` feature is enabled ([`rpc`]), so it compiles
//! to `wasm32-unknown-unknown` for the npm and Go bindings.

pub mod abi;
pub mod binding;
pub mod eip712;
pub mod erc7730;
pub mod intent;
pub mod proxy;
#[cfg(feature = "rpc")]
pub mod rpc;
pub mod simulate;
pub mod tx;
pub mod util;

pub use intent::{Decision, Intent, Payload, Reason, Request, Verdict, verify};

/// Crate version, reported by the CLI and WASM `version` op.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
