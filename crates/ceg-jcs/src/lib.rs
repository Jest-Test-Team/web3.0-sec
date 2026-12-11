//! RFC 8785 JSON Canonicalization Scheme (JCS).

use serde::Serialize;
use serde_json::{Number, Value};
use std::fmt;

/// Largest integer magnitude exactly representable as an IEEE-754 double.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Integer outside ±(2^53 - 1); encode it as a string.
    UnsafeInteger(String),
    /// NaN or infinity (not representable in JSON).
    NonFinite,
    Serialize(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnsafeInteger(n) => write!(f, "integer {n} exceeds 2^53; encode it as a string"),
            Error::NonFinite => write!(f, "non-finite number"),
            Error::Serialize(e) => write!(f, "serialize: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// Canonicalize any serializable value.
pub fn to_vec<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, Error> {
    let value = serde_json::to_value(v).map_err(|e| Error::Serialize(e.to_string()))?;
    let mut out = Vec::with_capacity(256);
    write_value(&value, &mut out)?;
    Ok(out)
}

/// Canonicalize to a `String`.
pub fn to_string<T: Serialize + ?Sized>(v: &T) -> Result<String, Error> {
    Ok(String::from_utf8(to_vec(v)?).expect("JCS output is UTF-8"))
}

/// Canonicalize raw JSON text.
pub fn canonicalize_str(json: &str) -> Result<String, Error> {
    let v: Value = serde_json::from_str(json).map_err(|e| Error::Serialize(e.to_string()))?;
    to_string(&v)
}

fn write_value(v: &Value, out: &mut Vec<u8>) -> Result<(), Error> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => write_number(n, out)?,
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_value(x, out)?;
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(k, out);
                out.push(b':');
                write_value(&m[k], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_number(n: &Number, out: &mut Vec<u8>) -> Result<(), Error> {
    if let Some(u) = n.as_u64() {
        if u > MAX_SAFE_INTEGER {
            return Err(Error::UnsafeInteger(u.to_string()));
        }
        out.extend_from_slice(u.to_string().as_bytes());
    } else if let Some(i) = n.as_i64() {
        if i.unsigned_abs() > MAX_SAFE_INTEGER {
            return Err(Error::UnsafeInteger(i.to_string()));
        }
        out.extend_from_slice(i.to_string().as_bytes());
    } else {
        let f = n.as_f64().ok_or(Error::NonFinite)?;
        if !f.is_finite() {
            return Err(Error::NonFinite);
        }
        if f == 0.0 {
            out.push(b'0'); // -0 serializes as 0
        } else {
            let mut buf = ryu_js::Buffer::new();
            out.extend_from_slice(buf.format_finite(f).as_bytes());
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0C}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes()),
            c => {
                let mut b = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rfc8785_examples() {
        // RFC 8785 §3.2.2 sorting example (UTF-16 order).
        let input = r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}"#;
        let want = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\"\u{1F600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}";
        assert_eq!(canonicalize_str(input).unwrap(), want);
    }

    #[test]
    #[allow(clippy::excessive_precision)] // RFC 8785 test vector is intentionally over-precise
    fn numbers_follow_ecmascript() {
        let v = json!([333333333.33333329, 1e30, 4.50, 2e-3, 0.000001, 1e-7, -0.0, 10]);
        assert_eq!(to_string(&v).unwrap(), "[333333333.3333333,1e+30,4.5,0.002,0.000001,1e-7,0,10]");
    }

    #[test]
    fn escapes_and_nesting() {
        let v = json!({"b": [true, null, "a\u{1}\"\\\n"], "a": {"z": 1, "y": 2}});
        assert_eq!(to_string(&v).unwrap(), r#"{"a":{"y":2,"z":1},"b":[true,null,"a\u0001\"\\\n"]}"#);
    }

    #[test]
    fn rejects_unsafe_integers() {
        assert!(matches!(to_vec(&json!(9007199254740993u64)), Err(Error::UnsafeInteger(_))));
        assert!(to_vec(&json!(9007199254740991u64)).is_ok());
        assert!(matches!(to_vec(&json!(-9007199254740993i64)), Err(Error::UnsafeInteger(_))));
    }

    #[test]
    fn key_order_independent() {
        let a = canonicalize_str(r#"{"x":1,"a":[1,2],"m":{"q":"r","b":null}}"#).unwrap();
        let b = canonicalize_str(r#"{"m":{"b":null,"q":"r"},"a":[1,2],"x":1}"#).unwrap();
        assert_eq!(a, b);
    }
}
