//! Keys: deterministic derivation from a 32-byte seed, key IDs and a portable JSON key file format.

use crate::pq::{CompositeSk, CompositeVk, MlSk, MlVk};
use crate::{Algorithm, Error, b64};
use ed25519_dalek::Signer as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// A private signing key.
pub enum SigningKey {
    Ed25519(ed25519_dalek::SigningKey),
    EcdsaP256(p256::ecdsa::SigningKey),
    MlDsa65(Box<MlSk>),
    MlDsa65Ed25519(Box<CompositeSk>),
}

/// A public verification key.
#[derive(Clone, Debug)]
pub enum VerifyingKey {
    Ed25519(ed25519_dalek::VerifyingKey),
    EcdsaP256(p256::ecdsa::VerifyingKey),
    MlDsa65(Box<MlVk>),
    MlDsa65Ed25519(Box<CompositeVk>),
}

impl PartialEq for VerifyingKey {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm() == other.algorithm() && self.to_bytes() == other.to_bytes()
    }
}

impl Eq for VerifyingKey {}

impl SigningKey {
    /// Derive a key from 32 bytes of seed material (from a CSPRNG or a KMS/HSM-wrapped secret).
    /// P-256 scalars are derived by hashing the seed with a counter until a valid scalar appears.
    pub fn from_seed(alg: Algorithm, seed: &[u8; 32]) -> Result<Self, Error> {
        match alg {
            Algorithm::Ed25519 => Ok(SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed))),
            Algorithm::EcdsaP256Sha256 => {
                for ctr in 0u8..=255 {
                    let mut h = Sha256::new();
                    h.update(b"CEG-P256-KEYGEN");
                    h.update(seed);
                    h.update([ctr]);
                    let d = Zeroizing::new(h.finalize());
                    if let Ok(k) = p256::ecdsa::SigningKey::from_slice(d.as_slice()) {
                        return Ok(SigningKey::EcdsaP256(k));
                    }
                }
                Err(Error::InvalidKey("could not derive P-256 scalar".into()))
            }
            Algorithm::MlDsa65 => Ok(SigningKey::MlDsa65(Box::new(MlSk::from_seed(seed)))),
            Algorithm::MlDsa65Ed25519 => Ok(SigningKey::MlDsa65Ed25519(Box::new(CompositeSk::from_seed(seed)))),
        }
    }

    /// Generate a key from the operating-system RNG.
    #[cfg(feature = "os-rng")]
    pub fn generate(alg: Algorithm) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| Error::InvalidKey(e.to_string()))?;
        Self::from_seed(alg, &seed)
    }

    pub fn algorithm(&self) -> Algorithm {
        match self {
            SigningKey::Ed25519(_) => Algorithm::Ed25519,
            SigningKey::EcdsaP256(_) => Algorithm::EcdsaP256Sha256,
            SigningKey::MlDsa65(_) => Algorithm::MlDsa65,
            SigningKey::MlDsa65Ed25519(_) => Algorithm::MlDsa65Ed25519,
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        match self {
            SigningKey::Ed25519(k) => VerifyingKey::Ed25519(k.verifying_key()),
            SigningKey::EcdsaP256(k) => VerifyingKey::EcdsaP256(*k.verifying_key()),
            SigningKey::MlDsa65(k) => VerifyingKey::MlDsa65(Box::new(k.verifying_key())),
            SigningKey::MlDsa65Ed25519(k) => VerifyingKey::MlDsa65Ed25519(Box::new(k.verifying_key())),
        }
    }

    pub fn kid(&self) -> String {
        self.verifying_key().kid()
    }

    /// Raw signature over `msg` (callers normally use [`crate::sign`]).
    pub(crate) fn sign_raw(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            SigningKey::Ed25519(k) => k.sign(msg).to_bytes().to_vec(),
            SigningKey::EcdsaP256(k) => {
                let s: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(k, msg);
                // emit canonical low-S signatures; verification rejects high-S twins
                s.normalize_s().to_bytes().to_vec()
            }
            // The CEG preimage already carries the domain-separation context.
            SigningKey::MlDsa65(k) => k.sign(msg, b""),
            SigningKey::MlDsa65Ed25519(k) => k.sign(msg),
        }
    }

    fn secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            SigningKey::Ed25519(k) => Zeroizing::new(k.to_bytes().to_vec()),
            SigningKey::EcdsaP256(k) => Zeroizing::new(k.to_bytes().to_vec()),
            SigningKey::MlDsa65(k) => Zeroizing::new(k.seed.to_vec()),
            SigningKey::MlDsa65Ed25519(k) => Zeroizing::new(k.seed.to_vec()),
        }
    }

    /// Export as a key file including the secret. Protect the result like any private key.
    pub fn to_key_file(&self) -> KeyFile {
        let mut f = self.verifying_key().to_key_file();
        f.secret = Some(b64::encode(&self.secret_bytes()));
        f
    }
}

impl VerifyingKey {
    pub fn algorithm(&self) -> Algorithm {
        match self {
            VerifyingKey::Ed25519(_) => Algorithm::Ed25519,
            VerifyingKey::EcdsaP256(_) => Algorithm::EcdsaP256Sha256,
            VerifyingKey::MlDsa65(_) => Algorithm::MlDsa65,
            VerifyingKey::MlDsa65Ed25519(_) => Algorithm::MlDsa65Ed25519,
        }
    }

    /// Public key bytes (Ed25519: 32; P-256: 33-byte compressed SEC1; ML-DSA-65: 1952 (FIPS 204
    /// pkEncode); composite: ML-DSA-65 || Ed25519, 1984).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            VerifyingKey::Ed25519(k) => k.to_bytes().to_vec(),
            VerifyingKey::EcdsaP256(k) => k.to_sec1_point(true).as_bytes().to_vec(),
            VerifyingKey::MlDsa65(k) => crate::pq::mldsa_vk_bytes(k),
            VerifyingKey::MlDsa65Ed25519(k) => k.to_bytes(),
        }
    }

    pub fn from_bytes(alg: Algorithm, b: &[u8]) -> Result<Self, Error> {
        match alg {
            Algorithm::Ed25519 => {
                let arr: [u8; 32] =
                    b.try_into().map_err(|_| Error::InvalidKey("ed25519 key must be 32 bytes".into()))?;
                ed25519_dalek::VerifyingKey::from_bytes(&arr)
                    .map(VerifyingKey::Ed25519)
                    .map_err(|e| Error::InvalidKey(e.to_string()))
            }
            Algorithm::EcdsaP256Sha256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(b)
                .map(VerifyingKey::EcdsaP256)
                .map_err(|e| Error::InvalidKey(e.to_string())),
            Algorithm::MlDsa65 => Ok(VerifyingKey::MlDsa65(Box::new(crate::pq::mldsa_vk_from_bytes(b)?))),
            Algorithm::MlDsa65Ed25519 => Ok(VerifyingKey::MlDsa65Ed25519(Box::new(CompositeVk::from_bytes(b)?))),
        }
    }

    /// Key ID: first 16 bytes (hex) of SHA-256(alg-name || 0x00 || public-key-bytes).
    pub fn kid(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.algorithm().as_str().as_bytes());
        h.update([0]);
        h.update(self.to_bytes());
        hex::encode(&h.finalize()[..16])
    }

    pub(crate) fn verify_raw(&self, msg: &[u8], sig: &[u8]) -> bool {
        match self {
            VerifyingKey::Ed25519(k) => {
                let Ok(arr) = <[u8; 64]>::try_from(sig) else { return false };
                k.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&arr)).is_ok()
            }
            VerifyingKey::EcdsaP256(k) => {
                let Ok(s) = p256::ecdsa::Signature::from_slice(sig) else { return false };
                // reject high-S (malleable) signatures
                if s.normalize_s() != s {
                    return false;
                }
                p256::ecdsa::signature::Verifier::verify(k, msg, &s).is_ok()
            }
            VerifyingKey::MlDsa65(k) => crate::pq::mldsa_verify(k, msg, b"", sig),
            VerifyingKey::MlDsa65Ed25519(k) => k.verify(msg, sig),
        }
    }

    pub fn to_key_file(&self) -> KeyFile {
        KeyFile { alg: self.algorithm(), kid: self.kid(), public: b64::encode(&self.to_bytes()), secret: None }
    }
}

/// Portable JSON key representation. `secret` is present only for private keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyFile {
    pub alg: Algorithm,
    pub kid: String,
    /// base64url public key.
    pub public: String,
    /// base64url secret (Ed25519 seed, P-256 scalar, ML-DSA-65 FIPS 204 seed ξ, or the composite
    /// master seed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

impl KeyFile {
    /// Load the public key, checking that `kid` matches.
    pub fn verifying_key(&self) -> Result<VerifyingKey, Error> {
        let vk = VerifyingKey::from_bytes(self.alg, &b64::decode(&self.public)?)?;
        if vk.kid() != self.kid {
            return Err(Error::InvalidKey(format!("kid mismatch: file says {}, key is {}", self.kid, vk.kid())));
        }
        Ok(vk)
    }

    /// Load the private key, checking it matches the public key.
    pub fn signing_key(&self) -> Result<SigningKey, Error> {
        let secret = Zeroizing::new(b64::decode(self.secret.as_deref().ok_or(Error::InvalidKey("no secret".into()))?)?);
        let sk = match self.alg {
            Algorithm::Ed25519 => {
                let arr: [u8; 32] = secret
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::InvalidKey("ed25519 secret must be 32 bytes".into()))?;
                SigningKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(&arr))
            }
            Algorithm::EcdsaP256Sha256 => SigningKey::EcdsaP256(
                p256::ecdsa::SigningKey::from_slice(&secret).map_err(|e| Error::InvalidKey(e.to_string()))?,
            ),
            Algorithm::MlDsa65 | Algorithm::MlDsa65Ed25519 => {
                let arr: Zeroizing<[u8; 32]> = Zeroizing::new(
                    secret
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::InvalidKey(format!("{} secret must be a 32-byte seed", self.alg)))?,
                );
                SigningKey::from_seed(self.alg, &arr)?
            }
        };
        if sk.verifying_key() != self.verifying_key()? {
            return Err(Error::InvalidKey("secret does not match public key".into()));
        }
        Ok(sk)
    }

    /// Copy without the secret.
    pub fn public_only(&self) -> KeyFile {
        KeyFile { secret: None, ..self.clone() }
    }
}
