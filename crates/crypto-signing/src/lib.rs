//! Crypto-agile evidence and manifest signing for ChainEvidence Guard.
//!
//! - **Domain separation:** every signature covers
//!   `"CEG-SIG-v1" 0x00 context 0x00 SHA-256(payload)`, so a signature made for one purpose (for
//!   example `evidence-bundle`) can never be replayed as another (for example `release-manifest`).
//! - **Key IDs** bind an algorithm to a public key.
//! - **Signature sets and trust policies** (minimum signatures, required algorithms, validity
//!   windows, revocation) allow hybrid classical + post-quantum signing and gradual algorithm
//!   migration.
//! - **Post-quantum:** ML-DSA-65 (FIPS 204) and an ML-DSA-65 + Ed25519 composite. See [`migration`]
//!   for staged classical -> hybrid -> post-quantum trust policies.
//! - **Manifests** cover files (software releases, agent binaries, evidence exports).

mod alg;
mod error;
mod keys;
pub mod manifest;
pub mod migration;
mod pq;
mod sig;
mod trust;

pub use alg::{Algorithm, AlgorithmInfo, Status};
pub use error::Error;
pub use keys::{KeyFile, SigningKey, VerifyingKey};
pub use sig::{Signature, preimage, sign, sign_json, verify, verify_json};
pub use trust::{SignatureCheck, TrustStore, TrustedKey, VerifyPolicy, VerifyReport};

/// base64url (no padding) helpers used by every wire format in this crate.
pub mod b64 {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    pub fn encode(b: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(b)
    }

    pub fn decode(s: &str) -> Result<Vec<u8>, crate::Error> {
        URL_SAFE_NO_PAD.decode(s).map_err(|e| crate::Error::Encoding(e.to_string()))
    }
}

/// SHA-256 helper returning lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}
