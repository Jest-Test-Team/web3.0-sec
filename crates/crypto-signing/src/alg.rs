//! Algorithm registry: identifiers, status and properties used for crypto-agility decisions.

use serde::{Deserialize, Serialize};

/// Signature algorithm identifier (stable wire names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Algorithm {
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ecdsa-p256-sha256")]
    EcdsaP256Sha256,
    /// ML-DSA-65 (FIPS 204), deterministic signing variant.
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    /// Composite ML-DSA-65 + Ed25519: both component signatures must verify, so the signature
    /// stays secure while either algorithm is unbroken.
    #[serde(rename = "ml-dsa-65+ed25519")]
    MlDsa65Ed25519,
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
    pub const ALL: &'static [Algorithm] =
        &[Algorithm::Ed25519, Algorithm::EcdsaP256Sha256, Algorithm::MlDsa65, Algorithm::MlDsa65Ed25519];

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
            Algorithm::MlDsa65 => AlgorithmInfo {
                algorithm: self,
                name: "ML-DSA-65",
                standard: "FIPS 204",
                quantum_safe: true,
                status: Status::Recommended,
                public_key_bytes: crate::pq::MLDSA65_PK,
                signature_bytes: crate::pq::MLDSA65_SIG,
            },
            Algorithm::MlDsa65Ed25519 => AlgorithmInfo {
                algorithm: self,
                name: "ML-DSA-65 + Ed25519 (composite)",
                standard: "FIPS 204 + RFC 8032, modelled on draft-ietf-lamps-pq-composite-sigs",
                quantum_safe: true,
                status: Status::Recommended,
                public_key_bytes: crate::pq::MLDSA65_PK + 32,
                signature_bytes: crate::pq::MLDSA65_SIG + 64,
            },
        }
    }

    /// True if forging a signature needs a break of a post-quantum algorithm.
    pub fn is_quantum_safe(self) -> bool {
        matches!(self, Algorithm::MlDsa65 | Algorithm::MlDsa65Ed25519)
    }

    /// True if a signature includes a classical (pre-quantum, well-studied) component.
    pub fn has_classical_component(self) -> bool {
        matches!(self, Algorithm::Ed25519 | Algorithm::EcdsaP256Sha256 | Algorithm::MlDsa65Ed25519)
    }

    /// Parse a wire name.
    pub fn parse(s: &str) -> Option<Algorithm> {
        Algorithm::ALL.iter().copied().find(|a| a.as_str() == s)
    }

    /// Stable wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            Algorithm::Ed25519 => "ed25519",
            Algorithm::EcdsaP256Sha256 => "ecdsa-p256-sha256",
            Algorithm::MlDsa65 => "ml-dsa-65",
            Algorithm::MlDsa65Ed25519 => "ml-dsa-65+ed25519",
        }
    }
}

impl std::fmt::Display for Algorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
