//! Signature envelopes with domain separation.

use crate::{Algorithm, Error, SigningKey, VerifyingKey, b64};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Version tag of the signing preimage format.
pub const PREIMAGE_TAG: &[u8] = b"CEG-SIG-v1";

/// A detached signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub alg: Algorithm,
    pub kid: String,
    /// base64url signature bytes.
    pub sig: String,
}

/// The exact bytes that are signed: tag || 0 || context || 0 || SHA-256(payload).
pub fn preimage(context: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(PREIMAGE_TAG.len() + context.len() + 34);
    m.extend_from_slice(PREIMAGE_TAG);
    m.push(0);
    m.extend_from_slice(context.as_bytes());
    m.push(0);
    m.extend_from_slice(&Sha256::digest(payload));
    m
}

fn check_context(context: &str) -> Result<(), Error> {
    if context.is_empty() || context.contains('\0') || context.len() > 128 {
        return Err(Error::Policy("context must be 1-128 bytes without NUL".into()));
    }
    Ok(())
}

/// Sign `payload` for `context`.
pub fn sign(key: &SigningKey, context: &str, payload: &[u8]) -> Result<Signature, Error> {
    check_context(context)?;
    Ok(Signature { alg: key.algorithm(), kid: key.kid(), sig: b64::encode(&key.sign_raw(&preimage(context, payload))) })
}

/// Verify one signature against a known public key.
pub fn verify(key: &VerifyingKey, context: &str, payload: &[u8], sig: &Signature) -> Result<(), Error> {
    check_context(context)?;
    if sig.alg != key.algorithm() || sig.kid != key.kid() {
        return Err(Error::VerificationFailed { kid: sig.kid.clone() });
    }
    let raw = b64::decode(&sig.sig).map_err(|e| Error::InvalidSignature(e.to_string()))?;
    if key.verify_raw(&preimage(context, payload), &raw) {
        Ok(())
    } else {
        Err(Error::VerificationFailed { kid: sig.kid.clone() })
    }
}

/// Sign the RFC 8785 canonical form of a JSON-serializable value.
pub fn sign_json<T: Serialize + ?Sized>(key: &SigningKey, context: &str, value: &T) -> Result<Signature, Error> {
    sign(key, context, &ceg_jcs::to_vec(value)?)
}

/// Verify a signature over the canonical form of `value`.
pub fn verify_json<T: Serialize + ?Sized>(
    key: &VerifyingKey,
    context: &str,
    value: &T,
    sig: &Signature,
) -> Result<(), Error> {
    verify(key, context, &ceg_jcs::to_vec(value)?, sig)
}
