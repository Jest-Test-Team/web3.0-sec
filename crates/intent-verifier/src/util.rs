//! Hex, hashing and number helpers.

use num_bigint::{BigInt, BigUint, Sign};
use num_traits::{Num, Zero};
use sha2::Digest as _;

/// Keccak-256.
pub fn keccak(data: &[u8]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    Keccak256::digest(data).into()
}

/// SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(data).into()
}

/// 0x-prefixed lowercase hex.
pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// Decodes 0x-prefixed (or bare) hex; odd lengths are rejected.
pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let t = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    hex::decode(t).map_err(|e| format!("invalid hex {s:?}: {e}"))
}

/// Normalizes an EVM address to lowercase 0x form, rejecting anything that is not 20 bytes.
pub fn norm_addr(s: &str) -> Result<String, String> {
    let b = unhex(s.trim())?;
    if b.len() != 20 {
        return Err(format!("{s:?} is not a 20-byte address"));
    }
    Ok(hex0x(&b))
}

/// Case-insensitive address equality (invalid inputs compare unequal).
pub fn addr_eq(a: &str, b: &str) -> bool {
    match (norm_addr(a), norm_addr(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// EIP-55 checksum form.
pub fn checksum(addr: &str) -> Result<String, String> {
    let lower = norm_addr(addr)?;
    let h = keccak(&lower.as_bytes()[2..]);
    let mut out = String::from("0x");
    for (i, c) in lower[2..].chars().enumerate() {
        let nib = (h[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
        out.push(if c.is_ascii_alphabetic() && nib >= 8 { c.to_ascii_uppercase() } else { c });
    }
    Ok(out)
}

/// Parses an unsigned integer from decimal or 0x hex.
pub fn parse_uint(s: &str) -> Result<BigUint, String> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if h.is_empty() {
            return Ok(BigUint::zero());
        }
        return BigUint::from_str_radix(h, 16).map_err(|e| format!("invalid hex integer {s:?}: {e}"));
    }
    BigUint::from_str_radix(s, 10).map_err(|e| format!("invalid integer {s:?}: {e}"))
}

/// Parses a signed integer from decimal or 0x hex.
pub fn parse_int(s: &str) -> Result<BigInt, String> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('-') {
        return Ok(-BigInt::from(parse_uint(rest)?));
    }
    Ok(BigInt::from(parse_uint(s)?))
}

/// Parses a JSON number or string as an unsigned integer.
pub fn uint_from_json(v: &serde_json::Value) -> Result<BigUint, String> {
    match v {
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(BigUint::from(u))
            } else {
                Err(format!("{n} is not a non-negative integer"))
            }
        }
        serde_json::Value::String(s) => parse_uint(s),
        other => Err(format!("expected an integer, got {other}")),
    }
}

/// Converts whole units ("1.5") to base units given decimals. Excess precision is an error.
pub fn to_base_units(amount: &str, decimals: u32) -> Result<BigUint, String> {
    let a = amount.trim();
    let (int, frac) = a.split_once('.').unwrap_or((a, ""));
    if int.is_empty() && frac.is_empty() || !int.chars().chain(frac.chars()).all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid amount {amount:?}"));
    }
    let frac = frac.trim_end_matches('0');
    if frac.len() as u32 > decimals {
        return Err(format!("amount {amount:?} has more than {decimals} decimals"));
    }
    let digits = format!(
        "{}{}{}",
        if int.is_empty() { "0" } else { int },
        frac,
        "0".repeat((decimals - frac.len() as u32) as usize)
    );
    BigUint::from_str_radix(&digits, 10).map_err(|e| e.to_string())
}

/// Formats base units as whole units ("1500000", 6 -> "1.5").
pub fn format_units(v: &BigUint, decimals: u32) -> String {
    let s = v.to_str_radix(10);
    if decimals == 0 {
        return s;
    }
    let d = decimals as usize;
    let padded = if s.len() <= d { format!("{}{}", "0".repeat(d - s.len() + 1), s) } else { s };
    let (i, f) = padded.split_at(padded.len() - d);
    let f = f.trim_end_matches('0');
    if f.is_empty() { i.to_string() } else { format!("{i}.{f}") }
}

/// Formats a signed base-unit amount.
pub fn format_signed(v: &BigInt, decimals: u32) -> String {
    let mag = format_units(v.magnitude(), decimals);
    if v.sign() == Sign::Minus { format!("-{mag}") } else { mag }
}

/// 2^bits - 1.
pub fn max_uint(bits: u32) -> BigUint {
    (BigUint::from(1u8) << bits) - BigUint::from(1u8)
}

/// Allowances at or above 2^128 exceed any real supply and are treated as unlimited.
pub fn is_unlimited(v: &BigUint) -> bool {
    v.bits() > 128
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_round_trip() {
        assert_eq!(to_base_units("1.5", 6).unwrap(), BigUint::from(1_500_000u32));
        assert_eq!(to_base_units("100", 6).unwrap(), BigUint::from(100_000_000u32));
        assert_eq!(to_base_units(".25", 2).unwrap(), BigUint::from(25u32));
        assert!(to_base_units("1.0000001", 6).is_err());
        assert!(to_base_units("1e6", 6).is_err());
        assert_eq!(format_units(&BigUint::from(1_500_000u32), 6), "1.5");
        assert_eq!(format_units(&BigUint::from(5u32), 6), "0.000005");
        assert_eq!(format_units(&BigUint::from(0u32), 18), "0");
    }

    #[test]
    fn checksum_eip55() {
        // EIP-55 test vector.
        assert_eq!(
            checksum("0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed").unwrap(),
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        );
    }
}
