//! Hardened forensic parsers (N7: Forensic Parser Security).
//!
//! Evidence collected during an investigation is attacker-controlled: a malicious transaction,
//! log or export can be crafted to crash, hang or mislead the tools that read it. Every parser in
//! this crate therefore:
//!
//! - never panics and never indexes out of bounds (all reads go through a checked [`Cursor`]),
//! - enforces explicit [`Limits`] on input size, nesting depth and item counts, and caps any
//!   allocation by the bytes actually remaining (a length prefix alone allocates nothing),
//! - rejects non-canonical encodings that would let two different byte strings parse to the same
//!   value (non-minimal RLP lengths, non-minimal Bitcoin varints, ABI offsets out of range),
//! - reports a stable error code and the byte offset of the problem.
//!
//! Parsers: [`rlp`], [`evm_tx`] (legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702), [`abi`]
//! (calldata against a function signature) and [`btc`] (legacy and SegWit transactions).
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod abi;
pub mod btc;
pub mod evm_tx;
pub mod rlp;

use serde::{Deserialize, Serialize};

/// Resource limits. The defaults suit single transactions; raise them for bulk data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Largest accepted input in bytes (default 1 MiB, hard cap 64 MiB).
    pub max_input: usize,
    /// Deepest accepted nesting of lists, arrays or tuples (default 32).
    pub max_depth: usize,
    /// Most items in any one list, array, input or output set (default 100 000).
    pub max_items: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_input: 1 << 20, max_depth: 32, max_items: 100_000 }
    }
}

/// Absolute ceiling regardless of configuration.
pub const HARD_MAX_INPUT: usize = 64 << 20;

/// A parse failure with a stable code and the offset where it was detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseError {
    pub code: String,
    pub offset: usize,
    pub message: String,
}

impl ParseError {
    pub fn new(code: &str, offset: usize, message: impl Into<String>) -> Self {
        ParseError { code: code.to_string(), offset, message: message.into() }
    }
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} at byte {}: {}", self.code, self.offset, self.message)
    }
}

impl std::error::Error for ParseError {}

pub type Result<T> = std::result::Result<T, ParseError>;

/// Checks the input size against the limits.
pub fn check_input(data: &[u8], l: &Limits) -> Result<()> {
    let max = l.max_input.min(HARD_MAX_INPUT);
    if data.len() > max {
        return Err(ParseError::new("INPUT_TOO_LARGE", 0, format!("{} bytes, limit {max}", data.len())));
    }
    Ok(())
}

/// A bounds-checked reader.
#[derive(Debug, Clone)]
pub struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Cursor { data, pos: 0 }
    }
    pub fn pos(&self) -> usize {
        self.pos
    }
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }
    /// Reads n bytes or fails with TRUNCATED.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end =
            self.pos.checked_add(n).ok_or_else(|| ParseError::new("LENGTH_OVERFLOW", self.pos, "length overflows"))?;
        match self.data.get(self.pos..end) {
            Some(s) => {
                self.pos = end;
                Ok(s)
            }
            None => Err(ParseError::new("TRUNCATED", self.pos, format!("need {n} bytes, {} left", self.remaining()))),
        }
    }
    pub fn u8(&mut self) -> Result<u8> {
        self.take(1).map(|b| b.first().copied().unwrap_or_default())
    }
    pub fn u32_le(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        Ok(u32::from_le_bytes(a))
    }
    pub fn u64_le(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    pub fn peek(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }
}

/// 0x-prefixed lower-case hex.
pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// Decodes hex with or without 0x (whitespace ignored), as read from a file or command line.
pub fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let t = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(&t);
    hex::decode(t).map_err(|e| ParseError::new("INVALID_HEX", 0, e.to_string()))
}

/// Keccak-256.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut out = [0u8; 32];
    out.copy_from_slice(&Keccak256::digest(data));
    out
}

/// Double SHA-256 (Bitcoin).
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(Sha256::digest(data)));
    out
}

/// Big-endian unsigned integer bytes to a decimal string (any length).
pub fn be_to_decimal(b: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0]; // little-endian base-10 digits
    for &byte in b {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            let v = (*d as u32) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    let s: String = digits.iter().rev().map(|d| char::from(b'0' + d)).collect();
    let t = s.trim_start_matches('0');
    if t.is_empty() { "0".to_string() } else { t.to_string() }
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Deterministic xorshift for property-style tests without extra dependencies.
    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        pub fn bytes(&mut self, max: usize) -> Vec<u8> {
            let n = (self.next() as usize) % (max + 1);
            (0..n).map(|_| self.next() as u8).collect()
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn decimal() {
        assert_eq!(be_to_decimal(&[]), "0");
        assert_eq!(be_to_decimal(&[0, 0, 1, 0]), "256");
        assert_eq!(
            be_to_decimal(&[0xff; 32]),
            "115792089237316195423570985008687907853269984665640564039457584007913129639935"
        );
    }

    #[test]
    fn cursor_never_panics() {
        let mut c = Cursor::new(&[1, 2, 3]);
        assert!(c.take(usize::MAX).is_err());
        assert_eq!(c.take(2).ok(), Some(&[1u8, 2][..]));
        assert!(c.u32_le().is_err());
        assert_eq!(c.u8().ok(), Some(3));
        assert!(c.u8().is_err());
    }
}
