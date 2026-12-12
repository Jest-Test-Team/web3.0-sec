//! Exact decimal amounts (no floating point in compliance decisions).

use num_bigint::BigInt;
use num_traits::{Signed, Zero};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::cmp::Ordering;
use std::fmt;

/// Maximum fractional digits kept after multiplication (FX conversion).
const MAX_SCALE: u32 = 18;

#[derive(Clone, Debug, Default)]
pub struct Dec {
    m: BigInt,
    scale: u32,
}

fn pow10(n: u32) -> BigInt {
    BigInt::from(10u8).pow(n)
}

impl Dec {
    pub fn zero() -> Dec {
        Dec::default()
    }

    pub fn parse(s: &str) -> Result<Dec, String> {
        let t = s.trim();
        let (neg, body) = match t.strip_prefix('-') {
            Some(b) => (true, b),
            None => (false, t.strip_prefix('+').unwrap_or(t)),
        };
        let (i, f) = body.split_once('.').unwrap_or((body, ""));
        if (i.is_empty() && f.is_empty())
            || !i.chars().chain(f.chars()).all(|c| c.is_ascii_digit())
            || f.len() > MAX_SCALE as usize
            || i.len() > 60
        {
            return Err(format!("invalid decimal {s:?}"));
        }
        let digits = format!("{}{f}", if i.is_empty() { "0" } else { i });
        let mut m: BigInt = digits.parse().map_err(|_| format!("invalid decimal {s:?}"))?;
        if neg {
            m = -m;
        }
        Ok(Dec { m, scale: f.len() as u32 }.norm())
    }

    fn norm(mut self) -> Dec {
        while self.scale > 0 && (&self.m % 10u8).is_zero() {
            self.m /= 10u8;
            self.scale -= 1;
        }
        if self.m.is_zero() {
            self.scale = 0;
        }
        self
    }

    fn aligned(&self, o: &Dec) -> (BigInt, BigInt) {
        let s = self.scale.max(o.scale);
        (&self.m * pow10(s - self.scale), &o.m * pow10(s - o.scale))
    }

    pub fn mul(&self, o: &Dec) -> Dec {
        let mut d = Dec { m: &self.m * &o.m, scale: self.scale + o.scale };
        if d.scale > MAX_SCALE {
            d.m /= pow10(d.scale - MAX_SCALE); // truncate toward zero
            d.scale = MAX_SCALE;
        }
        d.norm()
    }

    pub fn add(&self, o: &Dec) -> Dec {
        let (a, b) = self.aligned(o);
        Dec { m: a + b, scale: self.scale.max(o.scale) }.norm()
    }

    pub fn is_negative(&self) -> bool {
        self.m.is_negative()
    }

    pub fn is_zero(&self) -> bool {
        self.m.is_zero()
    }

    /// Lossy conversion for DSL arithmetic display only.
    pub fn to_f64(&self) -> f64 {
        self.to_string().parse().unwrap_or(f64::NAN)
    }
}

impl PartialEq for Dec {
    fn eq(&self, o: &Dec) -> bool {
        self.cmp(o) == Ordering::Equal
    }
}
impl Eq for Dec {}
impl PartialOrd for Dec {
    fn partial_cmp(&self, o: &Dec) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Dec {
    fn cmp(&self, o: &Dec) -> Ordering {
        let (a, b) = self.aligned(o);
        a.cmp(&b)
    }
}

impl fmt::Display for Dec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let neg = self.m.is_negative();
        let s = self.m.abs().to_string();
        let sc = self.scale as usize;
        let body = if sc == 0 {
            s
        } else {
            let padded = if s.len() <= sc { format!("{}{s}", "0".repeat(sc - s.len() + 1)) } else { s };
            let (i, fr) = padded.split_at(padded.len() - sc);
            format!("{i}.{fr}")
        };
        write!(f, "{}{body}", if neg { "-" } else { "" })
    }
}

impl Serialize for Dec {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Dec {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Dec, D::Error> {
        // Strings preferred; integers accepted. Floats are rejected (binary rounding).
        let v = serde_json::Value::deserialize(d)?;
        match v {
            serde_json::Value::String(s) => Dec::parse(&s).map_err(serde::de::Error::custom),
            serde_json::Value::Number(n) if n.is_i64() || n.is_u64() => {
                Dec::parse(&n.to_string()).map_err(serde::de::Error::custom)
            }
            other => Err(serde::de::Error::custom(format!("amounts must be decimal strings, got {other}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_arithmetic() {
        let a = Dec::parse("999.99").unwrap();
        let b = Dec::parse("1000").unwrap();
        assert!(a < b);
        assert_eq!(Dec::parse("1000.000").unwrap(), b);
        assert_eq!(Dec::parse("0.1").unwrap().add(&Dec::parse("0.2").unwrap()).to_string(), "0.3");
        assert_eq!(Dec::parse("1234.5").unwrap().mul(&Dec::parse("0.92").unwrap()).to_string(), "1135.74");
        assert_eq!(Dec::parse("-0.050").unwrap().to_string(), "-0.05");
        assert!(Dec::parse("1e5").is_err() && Dec::parse("").is_err() && Dec::parse("1.2.3").is_err());
        assert!(serde_json::from_str::<Dec>("1.5").is_err(), "floats rejected");
        assert_eq!(serde_json::from_str::<Dec>("\"1.50\"").unwrap().to_string(), "1.5");
    }
}
