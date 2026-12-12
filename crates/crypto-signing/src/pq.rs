//! ML-DSA-65 (FIPS 204) and the ML-DSA-65 + Ed25519 composite.
//!
//! The composite follows the structure of draft-ietf-lamps-pq-composite-sigs: both components
//! sign the same domain-separated message representative
//!
//! ```text
//! M' = "CEG-COMPOSITE-SIG-v1" || label || SHA-512(M)
//! ```
//!
//! and the composite verifies only if **both** components verify. Breaking it therefore needs a
//! break of ML-DSA-65 *and* Ed25519. Component signatures cannot be stripped and reused alone,
//! because the representative carries the composite label. ML-DSA's FIPS 204 context string is
//! set to the label as well. Wire encoding: `pk = pk_mldsa || pk_ed25519`,
//! `sig = sig_mldsa || sig_ed25519`, secret = one 32-byte seed from which both component seeds
//! are derived. This is not byte-compatible with the IETF draft's OIDs and encodings, which are
//! not final yet.

use crate::Error;
use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedVerifyingKey, MlDsa65};
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

pub const MLDSA65_PK: usize = 1952;
pub const MLDSA65_SIG: usize = 3309;
const COMPOSITE_PREFIX: &[u8] = b"CEG-COMPOSITE-SIG-v1";
const COMPOSITE_LABEL: &[u8] = b"CEG-MLDSA65-Ed25519";

pub(crate) type MlVk = ml_dsa::VerifyingKey<MlDsa65>;

/// ML-DSA-65 private key: the FIPS 204 seed ξ and its expansion.
pub struct MlSk {
    pub(crate) seed: Zeroizing<[u8; 32]>,
    pub(crate) key: Box<ml_dsa::ExpandedSigningKey<MlDsa65>>,
}

impl MlSk {
    /// ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6) from ξ.
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        MlSk { seed: Zeroizing::new(*seed), key: Box::new(ml_dsa::ExpandedSigningKey::from_seed(&(*seed).into())) }
    }

    pub(crate) fn verifying_key(&self) -> MlVk {
        self.key.verifying_key()
    }

    /// Deterministic ML-DSA.Sign: reproducible signatures and no RNG needed in wasm32.
    pub(crate) fn sign(&self, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        self.key
            .sign_deterministic(msg, ctx)
            .expect("ML-DSA signing with a context under 256 bytes cannot fail")
            .encode()
            .to_vec()
    }
}

pub(crate) fn mldsa_verify(vk: &MlVk, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    if sig.len() != MLDSA65_SIG {
        return false;
    }
    let Ok(s) = ml_dsa::Signature::<MlDsa65>::try_from(sig) else { return false };
    vk.verify_with_context(msg, ctx, &s)
}

pub(crate) fn mldsa_vk_bytes(vk: &MlVk) -> Vec<u8> {
    vk.encode().to_vec()
}

pub(crate) fn mldsa_vk_from_bytes(b: &[u8]) -> Result<MlVk, Error> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(b)
        .map_err(|_| Error::InvalidKey(format!("ml-dsa-65 public key must be {MLDSA65_PK} bytes")))?;
    let vk = MlVk::decode(&enc);
    // Reject non-canonical encodings: re-encoding must reproduce the input.
    if vk.encode().as_slice() != b {
        return Err(Error::InvalidKey("non-canonical ml-dsa-65 public key".into()));
    }
    Ok(vk)
}

/// Composite private key: the master seed and both derived component keys.
pub struct CompositeSk {
    pub(crate) seed: Zeroizing<[u8; 32]>,
    pub(crate) ml: MlSk,
    pub(crate) ed: ed25519_dalek::SigningKey,
}

/// Composite public key.
#[derive(Clone, Debug)]
pub struct CompositeVk {
    pub(crate) ml: Box<MlVk>,
    pub(crate) ed: ed25519_dalek::VerifyingKey,
}

fn derive(label: &[u8], seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"CEG-COMPOSITE-KEYGEN-v1");
    h.update([0]);
    h.update(label);
    h.update([0]);
    h.update(seed);
    Zeroizing::new(h.finalize().into())
}

fn representative(msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 64);
    m.extend_from_slice(COMPOSITE_PREFIX);
    m.extend_from_slice(COMPOSITE_LABEL);
    m.extend_from_slice(&Sha512::digest(msg));
    m
}

impl CompositeSk {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ml_seed = derive(b"ml-dsa-65", seed);
        let ed_seed = derive(b"ed25519", seed);
        CompositeSk {
            seed: Zeroizing::new(*seed),
            ml: MlSk::from_seed(&ml_seed),
            ed: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
        }
    }

    pub fn verifying_key(&self) -> CompositeVk {
        CompositeVk { ml: Box::new(self.ml.verifying_key()), ed: self.ed.verifying_key() }
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let m = representative(msg);
        let mut out = self.ml.sign(&m, COMPOSITE_LABEL);
        out.extend_from_slice(&self.ed.sign(&m).to_bytes());
        out
    }
}

impl CompositeVk {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = mldsa_vk_bytes(&self.ml);
        b.extend_from_slice(self.ed.as_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() != MLDSA65_PK + 32 {
            return Err(Error::InvalidKey(format!("composite public key must be {} bytes", MLDSA65_PK + 32)));
        }
        let (ml, ed) = b.split_at(MLDSA65_PK);
        let ed: [u8; 32] = ed.try_into().expect("length checked");
        Ok(CompositeVk {
            ml: Box::new(mldsa_vk_from_bytes(ml)?),
            ed: ed25519_dalek::VerifyingKey::from_bytes(&ed).map_err(|e| Error::InvalidKey(e.to_string()))?,
        })
    }

    /// Both components must verify.
    pub(crate) fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != MLDSA65_SIG + 64 {
            return false;
        }
        let (ms, es) = sig.split_at(MLDSA65_SIG);
        let m = representative(msg);
        let ml_ok = mldsa_verify(&self.ml, &m, COMPOSITE_LABEL, ms);
        let es: [u8; 64] = es.try_into().expect("length checked");
        let ed_ok = self.ed.verify_strict(&m, &ed25519_dalek::Signature::from_bytes(&es)).is_ok();
        ml_ok & ed_ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn acvp() -> Value {
        serde_json::from_str(include_str!("../testdata/acvp-ml-dsa-65.json")).unwrap()
    }

    fn unhex(v: &Value) -> Vec<u8> {
        hex::decode(v.as_str().unwrap()).unwrap()
    }

    // ACVP vectors carry the FIPS 204 expanded key encoding; the expanded-key helpers are
    // deprecated for production use (keys are stored as seeds) but are what the vectors need.
    #[test]
    #[allow(deprecated)]
    fn nist_acvp_keygen() {
        for t in acvp()["keyGen"].as_array().unwrap() {
            let seed: [u8; 32] = unhex(&t["seed"]).try_into().unwrap();
            let sk = MlSk::from_seed(&seed);
            let pk = mldsa_vk_bytes(&sk.verifying_key());
            assert_eq!(hex::encode(Sha256::digest(&pk)), t["pk_sha256"].as_str().unwrap(), "tc {}", t["tcId"]);
            assert_eq!(
                hex::encode(Sha256::digest(sk.key.to_expanded())),
                t["sk_sha256"].as_str().unwrap(),
                "tc {}",
                t["tcId"]
            );
        }
    }

    #[test]
    #[allow(deprecated)]
    fn nist_acvp_deterministic_signature() {
        let t = &acvp()["sigGen_deterministic_external_pure"];
        let (msg, ctx, sig) = (unhex(&t["message"]), unhex(&t["context"]), unhex(&t["signature"]));
        let skb = unhex(&t["sk"]);
        let enc = ml_dsa::ExpandedSigningKeyBytes::<MlDsa65>::try_from(skb.as_slice()).unwrap();
        let key = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_expanded(&enc);
        let ours = MlSk { seed: Zeroizing::new([0; 32]), key: Box::new(key) }.sign(&msg, &ctx);
        assert_eq!(ours, sig, "deterministic ML-DSA-65 signature matches NIST");
        let vk = mldsa_vk_from_bytes(&unhex(&t["pk"])).unwrap();
        assert!(mldsa_verify(&vk, &msg, &ctx, &sig));
        assert!(!mldsa_verify(&vk, &msg, b"other", &sig), "context is bound");
    }

    #[test]
    fn composite_needs_both_components() {
        let sk = CompositeSk::from_seed(&[3; 32]);
        let vk = sk.verifying_key();
        let sig = sk.sign(b"msg");
        assert_eq!(sig.len(), MLDSA65_SIG + 64);
        assert!(vk.verify(b"msg", &sig));
        for i in [0, MLDSA65_SIG - 1, MLDSA65_SIG, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert!(!vk.verify(b"msg", &bad), "flip at {i} must fail");
        }
        // A component taken out of the composite does not verify on its own: the representative
        // and the ML-DSA context carry the composite label.
        let (ms, es) = sig.split_at(MLDSA65_SIG);
        assert!(!mldsa_verify(&vk.ml, b"msg", b"", ms));
        assert!(vk.ed.verify_strict(b"msg", &ed25519_dalek::Signature::from_bytes(&es.try_into().unwrap())).is_err());
        // Component keys are independent of each other and of a plain ML-DSA key from the same seed.
        assert_ne!(mldsa_vk_bytes(&vk.ml), mldsa_vk_bytes(&MlSk::from_seed(&[3; 32]).verifying_key()));
        assert!(CompositeVk::from_bytes(&vk.to_bytes()[1..]).is_err());
    }
}
