//! ChainEvidence Guard WebAssembly modules.
//!
//! Each shipped `.wasm` is this crate built with one product's feature (see `tools/build-wasm.sh`),
//! which keeps each artifact small and lets every product reuse the same ABI.

use ceg_types::{AbiError, RiskLevel};
use ceg_wasm_abi::Registry;

#[cfg(feature = "attest")]
pub mod attest;
#[cfg(feature = "eval")]
pub mod eval;
#[cfg(feature = "evidence")]
pub mod evidence;
#[cfg(feature = "forensic")]
pub mod forensic;
#[cfg(feature = "intent")]
pub mod intent;
#[cfg(feature = "policy")]
pub mod policy;
#[cfg(feature = "signing")]
pub mod signing;
#[cfg(feature = "supplychain")]
pub mod supplychain;

/// Operations available in every module.
pub fn core_ops(r: Registry) -> Registry {
    r.op("types.risk_level_from_score", |score: f64| Ok::<_, AbiError>(RiskLevel::from_score(score)))
}

/// The registry for this build's feature set.
pub fn registry() -> Registry {
    #[allow(unused_mut)]
    let mut r = core_ops(Registry::new());
    #[cfg(feature = "signing")]
    {
        r = signing::ops(r);
    }
    #[cfg(feature = "evidence")]
    {
        r = evidence::ops(r);
    }
    #[cfg(feature = "eval")]
    {
        r = eval::ops(r);
    }
    #[cfg(feature = "intent")]
    {
        r = intent::ops(r);
    }
    #[cfg(feature = "policy")]
    {
        r = policy::ops(r);
    }
    #[cfg(feature = "forensic")]
    {
        r = forensic::ops(r);
    }
    #[cfg(feature = "attest")]
    {
        r = attest::ops(r);
    }
    #[cfg(feature = "supplychain")]
    {
        r = supplychain::ops(r);
    }
    r
}

ceg_wasm_abi::export_abi!(crate::registry);

#[cfg(test)]
mod tests {
    #[test]
    fn core_op() {
        let out = super::registry().dispatch("types.risk_level_from_score", b"75");
        assert_eq!(out, br#"{"ok":"high"}"#);
    }
}
