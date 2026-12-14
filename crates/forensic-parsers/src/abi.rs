//! Solidity ABI calldata decoding against a function signature, in strict mode.
//!
//! Beyond decoding, the decoder flags encodings that a lenient decoder would silently accept and
//! that are used to hide data or confuse reviewers: dirty padding in addresses, booleans and
//! small integers, offsets that point outside the data or backwards into the head, oversized
//! lengths, non-UTF-8 strings and trailing bytes after the arguments.

use crate::{Limits, ParseError, Result, be_to_decimal, check_input, hex0x, keccak256};
use serde_json::{Value, json};

/// An ABI type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ty {
    Address,
    Bool,
    Uint(u16),
    Int(u16),
    FixedBytes(u8),
    Bytes,
    String,
    Array(Box<Ty>),
    Fixed(Box<Ty>, usize),
    Tuple(Vec<Ty>),
}

impl Ty {
    /// Canonical type string, as hashed for selectors.
    pub fn canonical(&self) -> String {
        match self {
            Ty::Address => "address".into(),
            Ty::Bool => "bool".into(),
            Ty::Uint(n) => format!("uint{n}"),
            Ty::Int(n) => format!("int{n}"),
            Ty::FixedBytes(n) => format!("bytes{n}"),
            Ty::Bytes => "bytes".into(),
            Ty::String => "string".into(),
            Ty::Array(t) => format!("{}[]", t.canonical()),
            Ty::Fixed(t, k) => format!("{}[{k}]", t.canonical()),
            Ty::Tuple(ts) => format!("({})", ts.iter().map(Ty::canonical).collect::<Vec<_>>().join(",")),
        }
    }
    fn dynamic(&self) -> bool {
        match self {
            Ty::Bytes | Ty::String | Ty::Array(_) => true,
            Ty::Fixed(t, _) => t.dynamic(),
            Ty::Tuple(ts) => ts.iter().any(Ty::dynamic),
            _ => false,
        }
    }
    /// Head size in bytes (32 for dynamic types).
    fn head(&self) -> Option<usize> {
        if self.dynamic() {
            return Some(32);
        }
        match self {
            Ty::Fixed(t, k) => t.head()?.checked_mul(*k),
            Ty::Tuple(ts) => ts.iter().try_fold(0usize, |a, t| a.checked_add(t.head()?)),
            _ => Some(32),
        }
    }
}

/// A parsed signature.
#[derive(Debug, Clone)]
pub struct Signature {
    pub name: Option<String>,
    pub params: Vec<Ty>,
}

impl Signature {
    pub fn canonical(&self) -> String {
        format!(
            "{}({})",
            self.name.as_deref().unwrap_or(""),
            self.params.iter().map(Ty::canonical).collect::<Vec<_>>().join(",")
        )
    }
    pub fn selector(&self) -> [u8; 4] {
        let h = keccak256(self.canonical().as_bytes());
        [h[0], h[1], h[2], h[3]]
    }
}

fn perr(msg: impl Into<String>) -> ParseError {
    ParseError::new("BAD_SIGNATURE", 0, msg)
}

/// Parses `name(type,…)` or `(type,…)`. Parameter names after a type are ignored.
pub fn parse_signature(s: &str) -> Result<Signature> {
    let s = s.trim();
    if s.len() > 4096 {
        return Err(perr("signature too long"));
    }
    let open = s.find('(').ok_or_else(|| perr("missing '('"))?;
    let name = s.get(..open).unwrap_or_default().trim();
    if !name.is_empty() && !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
        return Err(perr(format!("bad function name {name:?}")));
    }
    let mut p = TyParser { s: s.as_bytes(), i: open, depth: 0 };
    let params = match p.ty()? {
        Ty::Tuple(ts) => ts,
        _ => return Err(perr("parameters must be a tuple")),
    };
    if p.i != p.s.len() {
        return Err(perr("unexpected text after ')'"));
    }
    Ok(Signature { name: (!name.is_empty()).then(|| name.to_string()), params })
}

struct TyParser<'a> {
    s: &'a [u8],
    i: usize,
    depth: usize,
}

impl TyParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn ws(&mut self) {
        while self.peek().is_some_and(|c| c == b' ') {
            self.i += 1;
        }
    }
    fn ty(&mut self) -> Result<Ty> {
        self.depth += 1;
        if self.depth > 32 {
            return Err(perr("type nesting too deep"));
        }
        self.ws();
        let mut t = if self.peek() == Some(b'(') {
            self.i += 1;
            let mut ts = Vec::new();
            self.ws();
            if self.peek() == Some(b')') {
                self.i += 1;
            } else {
                loop {
                    ts.push(self.ty()?);
                    self.ws();
                    while self.peek().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_') {
                        self.i += 1; // parameter name, or the "indexed"/"memory"/"calldata" keywords
                    }
                    self.ws();
                    match self.peek() {
                        Some(b',') => self.i += 1,
                        Some(b')') => {
                            self.i += 1;
                            break;
                        }
                        _ => return Err(perr("expected ',' or ')'")),
                    }
                    if ts.len() > 256 {
                        return Err(perr("too many parameters"));
                    }
                }
            }
            Ty::Tuple(ts)
        } else {
            let start = self.i;
            while self.peek().is_some_and(|c| c.is_ascii_alphanumeric()) {
                self.i += 1;
            }
            let word = std::str::from_utf8(self.s.get(start..self.i).unwrap_or_default()).unwrap_or_default();
            elementary(word)?
        };
        while self.peek() == Some(b'[') {
            self.i += 1;
            let start = self.i;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.i += 1;
            }
            let digits = std::str::from_utf8(self.s.get(start..self.i).unwrap_or_default()).unwrap_or_default();
            if self.peek() != Some(b']') {
                return Err(perr("expected ']'"));
            }
            self.i += 1;
            t = if digits.is_empty() {
                Ty::Array(Box::new(t))
            } else {
                let k: usize = digits.parse().map_err(|_| perr("bad array size"))?;
                if k == 0 || k > 65_536 {
                    return Err(perr("fixed array size must be 1..65536"));
                }
                Ty::Fixed(Box::new(t), k)
            };
        }
        self.depth -= 1;
        Ok(t)
    }
}

fn elementary(w: &str) -> Result<Ty> {
    let bits = |rest: &str| -> Result<u16> {
        if rest.is_empty() {
            return Ok(256);
        }
        let n: u16 = rest.parse().map_err(|_| perr(format!("bad type {w:?}")))?;
        if n == 0 || n > 256 || n % 8 != 0 {
            return Err(perr(format!("bad integer width in {w:?}")));
        }
        Ok(n)
    };
    match w {
        "address" => Ok(Ty::Address),
        "bool" => Ok(Ty::Bool),
        "bytes" => Ok(Ty::Bytes),
        "string" => Ok(Ty::String),
        _ if w.starts_with("uint") => Ok(Ty::Uint(bits(w.get(4..).unwrap_or_default())?)),
        _ if w.starts_with("int") => Ok(Ty::Int(bits(w.get(3..).unwrap_or_default())?)),
        _ if w.starts_with("bytes") => {
            let n: u8 = w.get(5..).unwrap_or_default().parse().map_err(|_| perr(format!("bad type {w:?}")))?;
            if !(1..=32).contains(&n) {
                return Err(perr(format!("bad type {w:?}")));
            }
            Ok(Ty::FixedBytes(n))
        }
        _ => Err(perr(format!("unsupported type {w:?}"))),
    }
}

struct Dec<'a> {
    data: &'a [u8], // arguments (after the selector)
    l: &'a Limits,
    warnings: Vec<Value>,
    max_end: usize,
    work: usize,  // values decoded: offsets may alias, so bound the total, not just each array
    shift: usize, // bytes before `data` in the original input (selector), for error offsets
}

impl Dec<'_> {
    fn e(&self, code: &str, at: usize, msg: impl Into<String>) -> ParseError {
        ParseError::new(code, at + self.shift, msg)
    }
    fn word(&mut self, at: usize) -> Result<&[u8]> {
        let end = at.checked_add(32).ok_or_else(|| self.e("OFFSET_OVERFLOW", at, "offset overflows"))?;
        self.max_end = self.max_end.max(end);
        let shift = self.shift;
        self.data.get(at..end).ok_or_else(|| ParseError::new("TRUNCATED", at + shift, "need a 32-byte word"))
    }
    fn usize_word(&mut self, at: usize, what: &str) -> Result<usize> {
        let w = self.word(at)?.to_vec();
        if w.iter().take(24).any(|&b| b != 0) {
            return Err(self.e("VALUE_TOO_LARGE", at, format!("{what} does not fit in 64 bits")));
        }
        let v = w.iter().skip(24).fold(0u64, |a, &b| (a << 8) | b as u64);
        usize::try_from(v).map_err(|_| self.e("VALUE_TOO_LARGE", at, format!("{what} too large")))
    }

    /// Decodes a sequence of types laid out as a tuple starting at `base`.
    fn tuple(&mut self, ts: &[Ty], base: usize, depth: usize) -> Result<Vec<Value>> {
        if depth > self.l.max_depth {
            return Err(self.e("TOO_DEEP", base, "nesting too deep"));
        }
        let mut head = base;
        let mut out = Vec::with_capacity(ts.len().min(256));
        let head_size: usize = ts
            .iter()
            .try_fold(0usize, |a, t| a.checked_add(t.head()?))
            .ok_or_else(|| self.e("OFFSET_OVERFLOW", base, "head too large"))?;
        for t in ts {
            if t.dynamic() {
                let off = self.usize_word(head, "offset")?;
                if off < head_size {
                    return Err(self.e(
                        "OFFSET_INTO_HEAD",
                        head,
                        format!("offset {off} points into the head ({head_size} bytes)"),
                    ));
                }
                if off % 32 != 0 {
                    self.warnings.push(json!({"code": "UNALIGNED_OFFSET", "offset": head + self.shift}));
                }
                let at = base.checked_add(off).ok_or_else(|| self.e("OFFSET_OVERFLOW", head, "offset overflows"))?;
                if at >= self.data.len() {
                    return Err(self.e("OFFSET_OUT_OF_RANGE", head, format!("offset {off} is outside the data")));
                }
                out.push(self.value(t, at, depth + 1)?);
                head += 32;
            } else {
                out.push(self.value(t, head, depth + 1)?);
                head += t.head().unwrap_or(32);
            }
        }
        Ok(out)
    }

    fn value(&mut self, t: &Ty, at: usize, depth: usize) -> Result<Value> {
        self.work += 1;
        if self.work > self.l.max_items.saturating_mul(4) {
            return Err(self.e("TOO_MANY_ITEMS", at, "decoding budget exhausted (aliased offsets?)"));
        }
        match t {
            Ty::Address => {
                let w = self.word(at)?.to_vec();
                if w.iter().take(12).any(|&b| b != 0) {
                    return Err(self.e("DIRTY_PADDING", at, "address has non-zero upper bytes"));
                }
                Ok(Value::String(hex0x(w.get(12..).unwrap_or_default())))
            }
            Ty::Bool => {
                let w = self.word(at)?.to_vec();
                match (w.iter().take(31).all(|&b| b == 0), w.last()) {
                    (true, Some(0)) => Ok(json!(false)),
                    (true, Some(1)) => Ok(json!(true)),
                    _ => Err(self.e("DIRTY_PADDING", at, "bool must be 0 or 1")),
                }
            }
            Ty::Uint(n) => {
                let w = self.word(at)?.to_vec();
                let pad = 32 - (*n as usize) / 8;
                if w.iter().take(pad).any(|&b| b != 0) {
                    return Err(self.e("DIRTY_PADDING", at, format!("value does not fit uint{n}")));
                }
                Ok(Value::String(be_to_decimal(&w)))
            }
            Ty::Int(n) => {
                let w = self.word(at)?.to_vec();
                let pad = 32 - (*n as usize) / 8;
                let neg = w.get(pad).is_some_and(|&b| b & 0x80 != 0);
                let fill = if neg { 0xff } else { 0 };
                if w.iter().take(pad).any(|&b| b != fill) {
                    return Err(self.e("DIRTY_PADDING", at, format!("value is not a sign-extended int{n}")));
                }
                if neg {
                    // two's complement magnitude
                    let mut m: Vec<u8> = w.iter().map(|b| !b).collect();
                    for b in m.iter_mut().rev() {
                        let (v, c) = b.overflowing_add(1);
                        *b = v;
                        if !c {
                            break;
                        }
                    }
                    Ok(Value::String(format!("-{}", be_to_decimal(&m))))
                } else {
                    Ok(Value::String(be_to_decimal(&w)))
                }
            }
            Ty::FixedBytes(n) => {
                let w = self.word(at)?.to_vec();
                if w.iter().skip(*n as usize).any(|&b| b != 0) {
                    return Err(self.e("DIRTY_PADDING", at, format!("bytes{n} has non-zero padding")));
                }
                Ok(Value::String(hex0x(w.get(..*n as usize).unwrap_or_default())))
            }
            Ty::Bytes | Ty::String => {
                let len = self.usize_word(at, "length")?;
                let start = at + 32;
                let shift = self.shift;
                let body = self.data.get(start..start.saturating_add(len)).ok_or_else(|| {
                    ParseError::new("LENGTH_OUT_OF_RANGE", at + shift, format!("length {len} runs past the data"))
                })?;
                let body = body.to_vec();
                let padded = len.div_ceil(32) * 32;
                let pad = self.data.get(start + len..start + padded).unwrap_or_default();
                if pad.iter().any(|&b| b != 0) {
                    self.warnings.push(json!({"code": "DIRTY_PADDING", "offset": start + len + self.shift, "message": "non-zero bytes after a bytes/string value"}));
                }
                self.max_end = self.max_end.max(start + padded);
                if matches!(t, Ty::String) {
                    match String::from_utf8(body.clone()) {
                        Ok(s) => {
                            if s.chars().any(|c| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')) {
                                self.warnings.push(json!({"code": "INVISIBLE_CHARACTERS", "offset": start + self.shift, "message": "string contains zero-width or bidi control characters"}));
                            }
                            Ok(Value::String(s))
                        }
                        Err(_) => {
                            self.warnings.push(json!({"code": "INVALID_UTF8", "offset": start + self.shift}));
                            Ok(json!({"hex": hex0x(&body)}))
                        }
                    }
                } else {
                    Ok(Value::String(hex0x(&body)))
                }
            }
            Ty::Array(inner) => {
                let len = self.usize_word(at, "array length")?;
                let min = inner.head().unwrap_or(32).max(1);
                if len > self.l.max_items || len.saturating_mul(min) > self.data.len().saturating_sub(at + 32) {
                    return Err(self.e(
                        "LENGTH_OUT_OF_RANGE",
                        at,
                        format!("array length {len} cannot fit in the data"),
                    ));
                }
                let ts = vec![(**inner).clone(); len];
                Ok(Value::Array(self.tuple(&ts, at + 32, depth)?))
            }
            Ty::Fixed(inner, k) => {
                if *k > self.l.max_items {
                    return Err(self.e("TOO_MANY_ITEMS", at, "fixed array too large"));
                }
                let ts = vec![(**inner).clone(); *k];
                Ok(Value::Array(self.tuple(&ts, at, depth)?))
            }
            Ty::Tuple(ts) => Ok(Value::Array(self.tuple(ts, at, depth)?)),
        }
    }
}

/// Decodes calldata. With a named signature the first four bytes must be its selector; with an
/// anonymous signature (`(uint256,address)`) the data holds the arguments only.
pub fn decode(sig: &str, calldata: &[u8], l: &Limits) -> Result<Value> {
    check_input(calldata, l)?;
    let s = parse_signature(sig)?;
    let (args, shift) = if s.name.is_some() {
        let sel =
            calldata.get(..4).ok_or_else(|| ParseError::new("TRUNCATED", 0, "calldata shorter than a selector"))?;
        let want = s.selector();
        if sel != want {
            return Err(ParseError::new(
                "SELECTOR_MISMATCH",
                0,
                format!("calldata selector {} but {} is {}", hex0x(sel), s.canonical(), hex0x(&want)),
            ));
        }
        (calldata.get(4..).unwrap_or_default(), 4)
    } else {
        (calldata, 0)
    };
    let mut d = Dec { data: args, l, warnings: Vec::new(), max_end: 0, work: 0, shift };
    let values = d.tuple(&s.params, 0, 0)?;
    if args.len() > d.max_end {
        let extra = args.get(d.max_end..).unwrap_or_default();
        if extra.iter().any(|&b| b != 0) {
            d.warnings.push(json!({"code": "TRAILING_DATA", "offset": d.max_end + shift, "bytes": extra.len(), "message": "non-zero bytes after the arguments (ignored by contracts, may hide data)"}));
        }
    }
    let args: Vec<Value> =
        s.params.iter().zip(values).map(|(t, v)| json!({"type": t.canonical(), "value": v})).collect();
    Ok(json!({
        "type": "abi",
        "function": s.canonical(),
        "selector": hex0x(&s.selector()),
        "args": args,
        "warnings": d.warnings,
    }))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::testutil::Rng;

    fn cd(h: &str) -> Vec<u8> {
        crate::decode_hex(h).unwrap_or_default()
    }
    fn w(x: u64) -> String {
        format!("{x:064x}")
    }

    #[test]
    fn transfer() {
        let s = parse_signature("transfer(address to, uint256 amount)").ok();
        assert_eq!(s.as_ref().map(Signature::canonical), Some("transfer(address,uint256)".into()));
        assert_eq!(s.map(|s| hex0x(&s.selector())), Some("0xa9059cbb".into()));
        let data = cd(&format!("a9059cbb{}{}", "000000000000000000000000".to_string() + &"11".repeat(20), w(1000)));
        let v = decode("transfer(address,uint256)", &data, &Limits::default()).unwrap_or_default();
        assert_eq!(v["args"][0]["value"], "0x1111111111111111111111111111111111111111");
        assert_eq!(v["args"][1]["value"], "1000");
        assert_eq!(v["warnings"], json!([]));
    }

    #[test]
    fn dynamic_and_nested() {
        // (string, uint256[], (bool,bytes))
        let sig = "(string,uint256[],(bool,bytes))";
        let mut h = String::new();
        h += &w(0x60); // string at 96
        h += &w(0xa0); // array at 160
        h += &w(0x100); // tuple at 256
        h += &w(3);
        h += &format!("{:0<64}", hex::encode("abc"));
        h += &w(2);
        h += &w(7);
        h += &w(8);
        h += &w(1); // tuple: bool
        h += &w(0x40); // tuple: bytes offset (relative to tuple start)
        h += &w(2);
        h += &format!("{:0<64}", "beef");
        let v = decode(sig, &cd(&h), &Limits::default()).unwrap_or_default();
        assert_eq!(v["args"][0]["value"], "abc");
        assert_eq!(v["args"][1]["value"], json!(["7", "8"]));
        assert_eq!(v["args"][2]["value"], json!([true, "0xbeef"]));
    }

    #[test]
    fn strictness() {
        let l = Limits::default();
        let dirty = cd(&format!("a9059cbb{}{}", "ff".repeat(12) + &"11".repeat(20), w(1)));
        assert_eq!(decode("transfer(address,uint256)", &dirty, &l).err().map(|e| e.code), Some("DIRTY_PADDING".into()));
        let wrong = cd(&format!("deadbeef{}{}", w(0), w(0)));
        assert_eq!(
            decode("transfer(address,uint256)", &wrong, &l).err().map(|e| e.code),
            Some("SELECTOR_MISMATCH".into())
        );
        assert_eq!(decode("(bool)", &cd(&w(2)), &l).err().map(|e| e.code), Some("DIRTY_PADDING".into()));
        assert_eq!(decode("(uint8)", &cd(&w(256)), &l).err().map(|e| e.code), Some("DIRTY_PADDING".into()));
        assert_eq!(
            decode("(int8)", &cd(&"ff".repeat(32)), &l).ok().map(|v| v["args"][0]["value"].clone()),
            Some(json!("-1"))
        );
        assert_eq!(decode("(bytes)", &cd(&w(0x1000)), &l).err().map(|e| e.code), Some("OFFSET_OUT_OF_RANGE".into()));
        assert_eq!(decode("(bytes)", &cd(&w(0)), &l).err().map(|e| e.code), Some("OFFSET_INTO_HEAD".into()));
        let huge = format!("{}{}", w(0x20), "ff".repeat(32));
        assert_eq!(decode("(uint256[])", &cd(&huge), &l).err().map(|e| e.code), Some("VALUE_TOO_LARGE".into()));
        let big = format!("{}{}", w(0x20), w(1_000_000));
        assert_eq!(decode("(uint256[])", &cd(&big), &l).err().map(|e| e.code), Some("LENGTH_OUT_OF_RANGE".into()));
        let trailing = format!("{}{}", w(5), w(9));
        let v = decode("(uint256)", &cd(&trailing), &l).unwrap_or_default();
        assert_eq!(v["warnings"][0]["code"], "TRAILING_DATA");
        // 200 offsets that all alias one 200-element array: 40 000 values from 13 KB of input.
        let mut alias = w(0x20) + &w(200);
        for _ in 0..200 {
            alias += &w(200 * 32);
        }
        alias += &w(200);
        for _ in 0..200 {
            alias += &w(1);
        }
        let small = Limits { max_items: 5_000, ..Limits::default() };
        assert_eq!(decode("(uint256[][])", &cd(&alias), &small).err().map(|e| e.code), Some("TOO_MANY_ITEMS".into()));
        assert!(parse_signature("f(uint7)").is_err());
        assert!(parse_signature("f(mapping)").is_err());
        assert!(parse_signature(&format!("f({}uint{})", "(".repeat(40), ")".repeat(40))).is_err());
    }

    #[test]
    fn random_input_never_panics() {
        let mut r = Rng(7);
        let sigs = ["(string,uint256[],(bool,bytes))", "(bytes[][],string[2])", "((uint8,address)[],int16)"];
        for i in 0..20_000 {
            let mut x = r.bytes(400);
            if i % 3 == 0 && x.len() >= 64 {
                x[31] = 0x20; // plausible offsets
            }
            let _ = decode(sigs[i % sigs.len()], &x, &Limits::default());
        }
    }
}
