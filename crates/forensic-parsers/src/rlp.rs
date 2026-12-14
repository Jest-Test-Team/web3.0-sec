//! Recursive Length Prefix (Ethereum Yellow Paper, appendix B), strict canonical form.

use crate::{Cursor, Limits, ParseError, Result, check_input, hex0x};
use serde_json::{Value, json};

/// A decoded RLP item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    Bytes(Vec<u8>),
    List(Vec<Item>),
}

impl Item {
    /// JSON form: byte strings as 0x-hex, lists as arrays.
    pub fn to_json(&self) -> Value {
        match self {
            Item::Bytes(b) => Value::String(hex0x(b)),
            Item::List(xs) => Value::Array(xs.iter().map(Item::to_json).collect()),
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Item::Bytes(b) => Some(b),
            Item::List(_) => None,
        }
    }
    pub fn as_list(&self) -> Option<&[Item]> {
        match self {
            Item::List(x) => Some(x),
            Item::Bytes(_) => None,
        }
    }
}

/// Decodes exactly one item spanning the whole input.
pub fn decode(data: &[u8], l: &Limits) -> Result<Item> {
    check_input(data, l)?;
    let mut c = Cursor::new(data);
    let mut items = 0usize;
    let it = item(&mut c, l, 0, &mut items)?;
    if !c.is_empty() {
        return Err(ParseError::new("TRAILING_BYTES", c.pos(), format!("{} bytes after the item", c.remaining())));
    }
    Ok(it)
}

fn length(c: &mut Cursor, n: usize, at: usize) -> Result<usize> {
    let b = c.take(n)?;
    if b.first() == Some(&0) {
        return Err(ParseError::new("NON_CANONICAL_LENGTH", at, "length has a leading zero byte"));
    }
    let mut v: usize = 0;
    for &x in b {
        v = v
            .checked_mul(256)
            .and_then(|v| v.checked_add(x as usize))
            .ok_or_else(|| ParseError::new("LENGTH_OVERFLOW", at, "length does not fit in usize"))?;
    }
    if v < 56 {
        return Err(ParseError::new("NON_CANONICAL_LENGTH", at, "long form used for a length below 56"));
    }
    Ok(v)
}

fn item(c: &mut Cursor, l: &Limits, depth: usize, items: &mut usize) -> Result<Item> {
    let at = c.pos();
    *items += 1;
    if *items > l.max_items.saturating_mul(4).max(1) {
        return Err(ParseError::new("TOO_MANY_ITEMS", at, "item budget exhausted"));
    }
    let p = c.u8()?;
    match p {
        0x00..=0x7f => Ok(Item::Bytes(vec![p])),
        0x80..=0xb7 => {
            let n = (p - 0x80) as usize;
            let b = c.take(n)?;
            if n == 1 && b.first().is_some_and(|&x| x < 0x80) {
                return Err(ParseError::new("NON_CANONICAL_BYTE", at, "single byte below 0x80 must encode as itself"));
            }
            Ok(Item::Bytes(b.to_vec()))
        }
        0xb8..=0xbf => {
            let n = length(c, (p - 0xb7) as usize, at)?;
            Ok(Item::Bytes(c.take(n)?.to_vec()))
        }
        0xc0..=0xf7 => list(c, l, depth, items, (p - 0xc0) as usize, at),
        0xf8..=0xff => {
            let n = length(c, (p - 0xf7) as usize, at)?;
            list(c, l, depth, items, n, at)
        }
    }
}

fn list(c: &mut Cursor, l: &Limits, depth: usize, items: &mut usize, n: usize, at: usize) -> Result<Item> {
    if depth + 1 > l.max_depth {
        return Err(ParseError::new("TOO_DEEP", at, format!("nesting deeper than {}", l.max_depth)));
    }
    let body = c.take(n)?;
    let mut inner = Cursor::new(body);
    let base = c.pos() - n;
    let mut out = Vec::new();
    while !inner.is_empty() {
        if out.len() >= l.max_items {
            return Err(ParseError::new(
                "TOO_MANY_ITEMS",
                base + inner.pos(),
                format!("list longer than {}", l.max_items),
            ));
        }
        out.push(item(&mut inner, l, depth + 1, items).map_err(|mut e| {
            e.offset += base;
            e
        })?);
    }
    Ok(Item::List(out))
}

/// Encodes an item canonically (used by tests and by [`crate::evm_tx`] for hashing).
pub fn encode(it: &Item) -> Vec<u8> {
    fn header(out: &mut Vec<u8>, short: u8, long: u8, n: usize) {
        if n < 56 {
            out.push(short + n as u8);
        } else {
            let be = n.to_be_bytes();
            let skip = be.iter().take_while(|&&b| b == 0).count();
            let len = be.get(skip..).unwrap_or_default();
            out.push(long + len.len() as u8);
            out.extend_from_slice(len);
        }
    }
    let mut out = Vec::new();
    match it {
        Item::Bytes(b) if b.len() == 1 && b.first().is_some_and(|&x| x < 0x80) => out.extend_from_slice(b),
        Item::Bytes(b) => {
            header(&mut out, 0x80, 0xb7, b.len());
            out.extend_from_slice(b);
        }
        Item::List(xs) => {
            let body: Vec<u8> = xs.iter().flat_map(encode).collect();
            header(&mut out, 0xc0, 0xf7, body.len());
            out.extend_from_slice(&body);
        }
    }
    out
}

/// JSON summary of a decode.
pub fn decode_json(data: &[u8], l: &Limits) -> Result<Value> {
    let it = decode(data, l)?;
    Ok(json!({ "type": "rlp", "size": data.len(), "item": it.to_json() }))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::testutil::Rng;

    fn d(h: &str) -> Result<Item> {
        decode(&crate::decode_hex(h).unwrap_or_default(), &Limits::default())
    }

    #[test]
    fn yellow_paper_examples() {
        assert_eq!(d("83646f67").ok(), Some(Item::Bytes(b"dog".to_vec())));
        assert_eq!(
            d("c88363617483646f67").ok(),
            Some(Item::List(vec![Item::Bytes(b"cat".to_vec()), Item::Bytes(b"dog".to_vec())]))
        );
        assert_eq!(d("80").ok(), Some(Item::Bytes(vec![])));
        assert_eq!(d("c0").ok(), Some(Item::List(vec![])));
        assert_eq!(d("0f").ok(), Some(Item::Bytes(vec![15])));
        // set-theoretic representation of three
        assert!(d("c7c0c1c0c3c0c1c0").is_ok());
    }

    #[test]
    fn rejects_non_canonical() {
        assert_eq!(d("8105").err().map(|e| e.code), Some("NON_CANONICAL_BYTE".into()));
        assert_eq!(d("b80100").err().map(|e| e.code), Some("NON_CANONICAL_LENGTH".into()));
        assert_eq!(d("b90000").err().map(|e| e.code), Some("NON_CANONICAL_LENGTH".into()));
        assert_eq!(d("8300").err().map(|e| e.code), Some("TRUNCATED".into()));
        assert_eq!(d("0000").err().map(|e| e.code), Some("TRAILING_BYTES".into()));
        assert_eq!(d("bfffffffffffffffff").err().map(|e| e.code), Some("LENGTH_OVERFLOW".into()));
        assert_eq!(d("bb7fffffff").err().map(|e| e.code), Some("TRUNCATED".into()));
    }

    #[test]
    fn depth_limit() {
        let mut v = vec![0xc0u8];
        for _ in 0..100 {
            let mut w = vec![0xc0 + v.len() as u8];
            if v.len() >= 56 {
                break;
            }
            w.extend(v);
            v = w;
        }
        let l = Limits { max_depth: 8, ..Limits::default() };
        assert_eq!(decode(&v, &l).err().map(|e| e.code), Some("TOO_DEEP".into()));
    }

    #[test]
    fn roundtrip_and_no_panic_on_random_input() {
        let mut r = Rng(0x9e3779b97f4a7c15);
        let l = Limits::default();
        for _ in 0..20_000 {
            let b = r.bytes(64);
            if let Ok(it) = decode(&b, &l) {
                assert_eq!(encode(&it), b, "canonical decode must re-encode to the same bytes");
            }
        }
    }
}
