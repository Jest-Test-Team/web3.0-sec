//! # ceg-policy: Travel Rule Policy Engine
//!
//! * [`ivms101`]: IVMS101 validation with JSON-pointer diagnostics, PII redaction.
//! * [`bundle`]: versioned, signable policy bundles (jurisdiction thresholds, data requirements,
//!   unhosted-wallet and sunrise handling, FX table, DSL rules), lint, diff and selection by date.
//! * [`dsl`]: a small total expression language for custom rules.
//! * [`decide`]: pre-transaction decisions (allow / review / hold / reject) with obligations.
//! * [`audit`]: a hash-chained, PII-free, optionally signed audit trail.
//!
//! No I/O and no floating point: amounts are exact decimals. Compiles to wasm32 for the Go SDK.

pub mod audit;
pub mod bundle;
pub mod decide;
pub mod decimal;
pub mod dsl;
pub mod iso;
pub mod ivms101;

pub use bundle::{Action, Bundle};
pub use decide::{Decision, TransferContext, decide};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The baseline bundle shipped with the crate (illustrative; review with counsel before use).
pub const BASELINE: &str = include_str!("../policies/baseline.json");
