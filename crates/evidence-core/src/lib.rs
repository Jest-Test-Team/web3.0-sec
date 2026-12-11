//! Verifiable blockchain evidence: RLP, Merkle-Patricia proofs, Ethereum structures and bundles.

pub mod eth;
pub mod rlp;
pub mod trie;

/// Keccak-256 (Ethereum's hash, not NIST SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    Keccak256::digest(data).into()
}
