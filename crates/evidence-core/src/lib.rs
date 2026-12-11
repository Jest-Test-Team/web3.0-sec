//! Verifiable blockchain evidence: RLP, Merkle-Patricia proofs, Ethereum structures and bundles.

pub mod build;
pub mod bundle;
pub mod case_uco;
pub mod eth;
pub mod rlp;
#[doc(hidden)]
pub mod testing;
pub mod trie;

/// Keccak-256 (Ethereum's hash, not NIST SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    Keccak256::digest(data).into()
}

/// Load the bundled anvil fixture (tests and examples).
#[doc(hidden)]
pub fn fixture() -> serde_json::Value {
    serde_json::from_str(include_str!("../testdata/anvil-block.json")).expect("fixture")
}
