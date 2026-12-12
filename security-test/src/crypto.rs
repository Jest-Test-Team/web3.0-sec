//! Cryptography helpers.
//!
//! SECURITY-DEMO: MD5/SHA1 are weak hashes included only so SAST rules have
//! something to detect. Production code should use SHA-256/SHA-3 or better.

use hmac::{Hmac, Mac};
use sha2::{Sha256, Digest};
use base64::{Engine as _, engine::general_purpose};

type HmacSha256 = Hmac<Sha256>;

/// SECURITY-DEMO: MD5 is cryptographically broken. SAST rules flag weak hashes.
pub fn demo_md5_placeholder(input: &[u8]) -> [u8; 16] {
    // Intentionally not a real MD5 call; kept as a constant-size stub so the
    // crate compiles without pulling in a broken hash crate.
    let mut out = [0u8; 16];
    for (i, b) in input.iter().enumerate().take(16) {
        out[i] = *b;
    }
    out
}

/// Strong pattern: HMAC-SHA256 over a message with a key loaded from env.
pub fn sign_hmac_sha256(key: &[u8], msg: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg);
    let result = mac.finalize();
    general_purpose::STANDARD.encode(result.into_bytes())
}

/// Strong pattern: SHA-256 digest.
pub fn digest_sha256(input: &[u8]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_is_deterministic() {
        let a = sign_hmac_sha256(b"key", b"msg");
        let b = sign_hmac_sha256(b"key", b"msg");
        assert_eq!(a, b);
    }

    #[test]
    fn sha256_is_32_bytes() {
        assert_eq!(digest_sha256(b"").len(), 32);
    }
}
