//! Algorithm registry: identifiers, status and properties used for crypto-agility decisions.

use serde::{Deserialize, Serialize};

/// Signature algorithm identifier (stable wire names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Algorithm {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ecdsa-p256-sha256")]
    EcdsaP256Sha256,
}

/// Lifecycle status for migration planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Recommended,
    Acceptable,
    Deprecated,
}

/// Registry entry describing an algorithm.
#[derive(Debug, Clone, Serialize)]
pub struct AlgorithmInfo {
    pub algorithm: Algorithm,
    pub name: &'static str,
    pub standard: &'static str,
    pub quantum_safe: bool,
    pub status: Status,
    pub public_key_bytes: usize,
    pub signature_bytes: usize,
}

impl Algorithm {
    pub const ALL: &'static [Algorithm] = &[Algorithm::Ed25519, Algorithm::EcdsaP256Sha256];

    pub fn info(self) -> AlgorithmInfo {
        match self {
            Algorithm::Ed25519 => AlgorithmInfo {
                algorithm: self,
                name: "Ed25519",
                standard: "RFC 8032",
                quantum_safe: false,
                status: Status::Recommended,
                public_key_bytes: 32,
                signature_bytes: 64,
            },
            Algorithm::EcdsaP256Sha256 => AlgorithmInfo {
                algorithm: self,
                name: "ECDSA P-256 / SHA-256",
                standard: "FIPS 186-5",
                quantum_safe: false,
                status: Status::Acceptable,
                public_key_bytes: 33,
                signature_bytes: 64,
            },
        }
    }

    /// Stable wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "ed25519",
            Algorithm::EcdsaP256Sha256 => "ecdsa-p256-sha256",
        }
    }
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
