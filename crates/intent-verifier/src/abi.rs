//! Solidity ABI: type parsing, function signatures and bounded calldata decoding.

use crate::util::{hex0x, keccak};
use num_bigint::{BigInt, BigUint, Sign};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Limits that keep decoding of hostile calldata bounded.
const MAX_DEPTH: usize = 16;
const MAX_ARRAY: usize = 4096;

/// A Solidity ABI type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamType {
    Address,
    Bool,
    Uint(u32),
    Int(u32),
    FixedBytes(usize),
    Bytes,
    String,
    Array(Box<ParamType>),
    FixedArray(Box<ParamType>, usize),
    Tuple(Vec<(String, ParamType)>),
}

impl ParamType {
    /// Parses a canonical type string such as `uint256`, `address[]`, `(address,uint256)[2]`.
    pub fn parse(s: &str) -> Result<ParamType, String> {
        let s = s.trim();
        if let Some(stripped) = s.strip_suffix(']') {
            let open = stripped.rfind('[').ok_or_else(|| format!("bad array type {s:?}"))?;
            let inner = ParamType::parse(&stripped[..open])?;
            let n = &stripped[open + 1..];
            return if n.is_empty() {
                Ok(ParamType::Array(Box::new(inner)))
            } else {
                let k: usize = n.parse().map_err(|_| format!("bad array length in {s:?}"))?;
                if k == 0 || k > MAX_ARRAY {
                    return Err(format!("array length {k} out of range"));
                }
                Ok(ParamType::FixedArray(Box::new(inner), k))
            };
        }
        if s.starts_with('(') && s.ends_with(')') || s.starts_with("tuple(") {
            let body = s.trim_start_matches("tuple");
            let parts = split_top(&body[1..body.len() - 1])?;
            let mut items = Vec::new();
            for p in parts {
                let (ty, name) = split_type_name(&p);
                items.push((name, ParamType::parse(&ty)?));
            }
            return Ok(ParamType::Tuple(items));
        }
        match s {
            "address" => Ok(ParamType::Address),
            "bool" => Ok(ParamType::Bool),
            "string" => Ok(ParamType::String),
            "bytes" => Ok(ParamType::Bytes),
            "uint" => Ok(ParamType::Uint(256)),
            "int" => Ok(ParamType::Int(256)),
            _ => {
                if let Some(n) = s.strip_prefix("uint") {
                    let b: u32 = n.parse().map_err(|_| format!("unknown type {s:?}"))?;
                    if b == 0 || b > 256 || b % 8 != 0 {
                        return Err(format!("bad uint size {s:?}"));
                    }
                    return Ok(ParamType::Uint(b));
                }
                if let Some(n) = s.strip_prefix("int") {
                    let b: u32 = n.parse().map_err(|_| format!("unknown type {s:?}"))?;
                    if b == 0 || b > 256 || b % 8 != 0 {
                        return Err(format!("bad int size {s:?}"));
                    }
                    return Ok(ParamType::Int(b));
                }
                if let Some(n) = s.strip_prefix("bytes") {
                    let b: usize = n.parse().map_err(|_| format!("unknown type {s:?}"))?;
                    if b == 0 || b > 32 {
                        return Err(format!("bad bytes size {s:?}"));
                    }
                    return Ok(ParamType::FixedBytes(b));
                }
                Err(format!("unknown type {s:?}"))
            }
        }
    }

    /// Canonical form used in signatures.
    pub fn canonical(&self) -> String {
        match self {
            ParamType::Address => "address".into(),
            ParamType::Bool => "bool".into(),
            ParamType::Uint(b) => format!("uint{b}"),
            ParamType::Int(b) => format!("int{b}"),
            ParamType::FixedBytes(n) => format!("bytes{n}"),
            ParamType::Bytes => "bytes".into(),
            ParamType::String => "string".into(),
            ParamType::Array(t) => format!("{}[]", t.canonical()),
            ParamType::FixedArray(t, n) => format!("{}[{n}]", t.canonical()),
            ParamType::Tuple(items) => {
                format!("({})", items.iter().map(|(_, t)| t.canonical()).collect::<Vec<_>>().join(","))
            }
        }
    }

    pub fn is_dynamic(&self) -> bool {
        match self {
            ParamType::Bytes | ParamType::String | ParamType::Array(_) => true,
            ParamType::FixedArray(t, _) => t.is_dynamic(),
            ParamType::Tuple(items) => items.iter().any(|(_, t)| t.is_dynamic()),
            _ => false,
        }
    }

    fn head_words(&self) -> usize {
        if self.is_dynamic() {
            return 1;
        }
        match self {
            ParamType::FixedArray(t, n) => t.head_words() * n,
            ParamType::Tuple(items) => items.iter().map(|(_, t)| t.head_words()).sum(),
            _ => 1,
        }
    }
}

/// Splits on top-level commas (not inside parentheses or brackets).
fn split_top(s: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '(' | '[' => depth += 1,
            ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(cur.trim().to_string());
                cur.clear();
                continue;
            }
            _ => {}
        }
        if depth < 0 {
            return Err(format!("unbalanced parentheses in {s:?}"));
        }
        cur.push(c);
    }
    if depth != 0 {
        return Err(format!("unbalanced parentheses in {s:?}"));
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    Ok(out)
}

/// Splits "uint256 amount" / "address indexed to" into (type, name).
fn split_type_name(p: &str) -> (String, String) {
    // The type may contain spaces only inside a tuple; the name is the last token after the type.
    let p = p.trim();
    let close = p.rfind([')', ']']).map(|i| i + 1).unwrap_or(0);
    let rest = &p[close..];
    let mut toks: Vec<&str> = rest.split_whitespace().collect();
    let ty_tail = if close == 0 { toks.remove(0).to_string() } else { String::new() };
    let ty = format!("{}{}", &p[..close], ty_tail);
    toks.retain(|t| !matches!(*t, "indexed" | "memory" | "calldata" | "storage" | "payable"));
    (ty, toks.last().map(|s| s.to_string()).unwrap_or_default())
}

/// A function parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub ty: ParamType,
}

/// A function definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub inputs: Vec<Param>,
}

/// JSON ABI entry (subset).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JsonParam {
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<JsonParam>,
}

#[derive(Debug, Clone, Deserialize)]
struct JsonEntry {
    #[serde(rename = "type", default)]
    ty: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    inputs: Vec<JsonParam>,
}

impl JsonParam {
    fn to_type(&self) -> Result<ParamType, String> {
        if let Some(rest) = self.ty.strip_prefix("tuple") {
            let items = self
                .components
                .iter()
                .map(|c| Ok((c.name.clone(), c.to_type()?)))
                .collect::<Result<Vec<_>, String>>()?;
            let mut t = ParamType::Tuple(items);
            // tuple[] / tuple[3]
            let mut suffix = rest;
            while let Some(s) = suffix.strip_prefix('[') {
                let end = s.find(']').ok_or("bad tuple array")?;
                t = if end == 0 {
                    ParamType::Array(Box::new(t))
                } else {
                    ParamType::FixedArray(Box::new(t), s[..end].parse().map_err(|_| "bad tuple array length")?)
                };
                suffix = &s[end + 1..];
            }
            return Ok(t);
        }
        ParamType::parse(&self.ty)
    }
}

impl Function {
    /// Parses a human-readable signature: `transfer(address to, uint256 amount)`, optionally
    /// prefixed with `function ` and followed by modifiers.
    pub fn parse(sig: &str) -> Result<Function, String> {
        let s = sig.trim().trim_start_matches("function ").trim();
        let open = s.find('(').ok_or_else(|| format!("bad signature {sig:?}"))?;
        let name = s[..open].trim().to_string();
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
            return Err(format!("bad function name in {sig:?}"));
        }
        // Matching close paren of the argument list.
        let mut depth = 0;
        let mut close = None;
        for (i, c) in s[open..].char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close = close.ok_or_else(|| format!("unbalanced signature {sig:?}"))?;
        let mut inputs = Vec::new();
        for (i, p) in split_top(&s[open + 1..close])?.into_iter().enumerate() {
            let (ty, name) = split_type_name(&p);
            let name = if name.is_empty() { format!("arg{i}") } else { name };
            inputs.push(Param { name, ty: ParamType::parse(&ty)? });
        }
        Ok(Function { name, inputs })
    }

    /// Canonical signature `name(type,...)`.
    pub fn signature(&self) -> String {
        format!("{}({})", self.name, self.inputs.iter().map(|p| p.ty.canonical()).collect::<Vec<_>>().join(","))
    }

    pub fn selector(&self) -> [u8; 4] {
        let h = keccak(self.signature().as_bytes());
        [h[0], h[1], h[2], h[3]]
    }
}

/// Parses functions from a JSON ABI array or a list of human-readable signatures.
pub fn parse_abi(v: &Value) -> Result<Vec<Function>, String> {
    let arr = v.as_array().ok_or("ABI must be an array")?;
    let mut out = Vec::new();
    for e in arr {
        match e {
            Value::String(s) => {
                let t = s.trim_start();
                if ["event ", "error ", "constructor", "fallback", "receive"].iter().any(|p| t.starts_with(p)) {
                    continue;
                }
                out.push(Function::parse(t)?);
            }
            Value::Object(_) => {
                let j: JsonEntry = serde_json::from_value(e.clone()).map_err(|e| e.to_string())?;
                if j.ty == "function" || j.ty.is_empty() && !j.name.is_empty() {
                    let inputs = j
                        .inputs
                        .iter()
                        .enumerate()
                        .map(|(i, p)| {
                            Ok(Param {
                                name: if p.name.is_empty() { format!("arg{i}") } else { p.name.clone() },
                                ty: p.to_type()?,
                            })
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    out.push(Function { name: j.name, inputs });
                }
            }
            _ => return Err("ABI entries must be objects or strings".into()),
        }
    }
    Ok(out)
}

/// A decoded value.
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    Address(String),
    Bool(bool),
    Uint(BigUint),
    Int(BigInt),
    FixedBytes(Vec<u8>),
    Bytes(Vec<u8>),
    String(String),
    Array(Vec<Token>),
    Tuple(Vec<(String, Token)>),
}

impl Token {
    /// JSON form: integers as decimal strings, bytes as 0x hex, tuples as objects.
    pub fn to_json(&self) -> Value {
        match self {
            Token::Address(a) => json!(a),
            Token::Bool(b) => json!(b),
            Token::Uint(u) => json!(u.to_str_radix(10)),
            Token::Int(i) => json!(i.to_str_radix(10)),
            Token::FixedBytes(b) | Token::Bytes(b) => json!(hex0x(b)),
            Token::String(s) => json!(s),
            Token::Array(items) => Value::Array(items.iter().map(Token::to_json).collect()),
            Token::Tuple(items) => {
                let mut m = Map::new();
                for (i, (n, t)) in items.iter().enumerate() {
                    m.insert(if n.is_empty() { i.to_string() } else { n.clone() }, t.to_json());
                }
                Value::Object(m)
            }
        }
    }

    pub fn as_address(&self) -> Option<&str> {
        if let Token::Address(a) = self { Some(a) } else { None }
    }

    pub fn as_uint(&self) -> Option<&BigUint> {
        if let Token::Uint(u) = self { Some(u) } else { None }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Token::Bytes(b) | Token::FixedBytes(b) => Some(b),
            _ => None,
        }
    }
}

struct Decoder<'a> {
    data: &'a [u8],
}

impl<'a> Decoder<'a> {
    fn word(&self, at: usize) -> Result<&'a [u8], String> {
        self.data
            .get(at..at.checked_add(32).ok_or("offset overflow")?)
            .ok_or_else(|| format!("calldata too short: need word at {at}, have {} bytes", self.data.len()))
    }

    fn usize_at(&self, at: usize) -> Result<usize, String> {
        let w = self.word(at)?;
        if w[..24].iter().any(|b| *b != 0) {
            return Err(format!("offset or length at {at} is too large"));
        }
        let v = u64::from_be_bytes(w[24..].try_into().unwrap());
        usize::try_from(v).map_err(|_| "offset too large".to_string()).and_then(|v| {
            if v > self.data.len() * 32 + 32 { Err(format!("offset or length {v} exceeds calldata")) } else { Ok(v) }
        })
    }

    /// Decodes `ty` whose head is at `head` within a tuple/array starting at `base`.
    fn decode(&self, ty: &ParamType, base: usize, head: usize, depth: usize) -> Result<Token, String> {
        if depth > MAX_DEPTH {
            return Err("ABI nesting too deep".into());
        }
        if ty.is_dynamic() {
            let off = self.usize_at(head)?;
            let at = base.checked_add(off).ok_or("offset overflow")?;
            return self.decode_at(ty, at, depth);
        }
        self.decode_at(ty, head, depth)
    }

    fn decode_at(&self, ty: &ParamType, at: usize, depth: usize) -> Result<Token, String> {
        match ty {
            ParamType::Address => {
                let w = self.word(at)?;
                if w[..12].iter().any(|b| *b != 0) {
                    return Err(format!("dirty address word at {at}"));
                }
                Ok(Token::Address(hex0x(&w[12..])))
            }
            ParamType::Bool => {
                let w = self.word(at)?;
                match (w[..31].iter().all(|b| *b == 0), w[31]) {
                    (true, 0) => Ok(Token::Bool(false)),
                    (true, 1) => Ok(Token::Bool(true)),
                    _ => Err(format!("invalid bool at {at}")),
                }
            }
            ParamType::Uint(bits) => {
                let v = BigUint::from_bytes_be(self.word(at)?);
                if v.bits() > *bits as u64 {
                    return Err(format!("uint{bits} out of range at {at}"));
                }
                Ok(Token::Uint(v))
            }
            ParamType::Int(bits) => {
                let w = self.word(at)?;
                let neg = w[0] & 0x80 != 0;
                let v = if neg {
                    let inv: Vec<u8> = w.iter().map(|b| !b).collect();
                    -(BigInt::from_bytes_be(Sign::Plus, &inv) + BigInt::from(1u8))
                } else {
                    BigInt::from_bytes_be(Sign::Plus, w)
                };
                let lim = BigInt::from(1u8) << ((bits - 1) as usize);
                if v >= lim || v < -lim {
                    return Err(format!("int{bits} out of range at {at}"));
                }
                Ok(Token::Int(v))
            }
            ParamType::FixedBytes(n) => {
                let w = self.word(at)?;
                if w[*n..].iter().any(|b| *b != 0) {
                    return Err(format!("dirty bytes{n} at {at}"));
                }
                Ok(Token::FixedBytes(w[..*n].to_vec()))
            }
            ParamType::Bytes | ParamType::String => {
                let len = self.usize_at(at)?;
                let start = at + 32;
                let b = self
                    .data
                    .get(start..start.checked_add(len).ok_or("length overflow")?)
                    .ok_or_else(|| format!("bytes of length {len} at {at} exceed calldata"))?;
                if let ParamType::String = ty {
                    Ok(Token::String(
                        String::from_utf8(b.to_vec()).map_err(|_| format!("invalid UTF-8 string at {at}"))?,
                    ))
                } else {
                    Ok(Token::Bytes(b.to_vec()))
                }
            }
            ParamType::Array(inner) => {
                let n = self.usize_at(at)?;
                if n > MAX_ARRAY {
                    return Err(format!("array of {n} elements exceeds limit"));
                }
                let base = at + 32;
                self.decode_seq(
                    &vec![inner.as_ref().clone(); n].iter().map(|t| (String::new(), t.clone())).collect::<Vec<_>>(),
                    base,
                    depth,
                )
                .map(|items| Token::Array(items.into_iter().map(|(_, t)| t).collect()))
            }
            ParamType::FixedArray(inner, n) => {
                let items: Vec<(String, ParamType)> =
                    (0..*n).map(|_| (String::new(), inner.as_ref().clone())).collect();
                self.decode_seq(&items, at, depth)
                    .map(|items| Token::Array(items.into_iter().map(|(_, t)| t).collect()))
            }
            ParamType::Tuple(items) => self.decode_seq(items, at, depth).map(Token::Tuple),
        }
    }

    fn decode_seq(
        &self,
        items: &[(String, ParamType)],
        base: usize,
        depth: usize,
    ) -> Result<Vec<(String, Token)>, String> {
        let mut out = Vec::with_capacity(items.len());
        let mut head = base;
        for (name, ty) in items {
            out.push((name.clone(), self.decode(ty, base, head, depth + 1)?));
            head += ty.head_words() * 32;
        }
        Ok(out)
    }
}

/// Decodes ABI-encoded data (no selector) as the given parameter list.
pub fn decode_params(params: &[Param], data: &[u8]) -> Result<Vec<(String, Token)>, String> {
    let items: Vec<(String, ParamType)> = params.iter().map(|p| (p.name.clone(), p.ty.clone())).collect();
    Decoder { data }.decode_seq(&items, 0, 0)
}

/// A decoded function call.
#[derive(Debug, Clone, Serialize)]
pub struct DecodedCall {
    pub selector: String,
    pub signature: String,
    pub name: String,
    pub args: Vec<DecodedArg>,
    /// Nested calls (Safe execTransaction, multicall).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub inner: Vec<InnerCall>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodedArg {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub value: Value,
    #[serde(skip)]
    pub token: Option<Token>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InnerCall {
    pub to: String,
    pub value: String,
    /// 0 = call, 1 = delegatecall (Safe).
    pub operation: u8,
    pub data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded: Option<Box<DecodedCall>>,
}

impl DecodedCall {
    pub fn arg(&self, name: &str) -> Option<&Token> {
        self.args.iter().find(|a| a.name == name).and_then(|a| a.token.as_ref())
    }

    /// Arguments as a JSON object (name -> value).
    pub fn args_json(&self) -> Value {
        let mut m = Map::new();
        for a in &self.args {
            m.insert(a.name.clone(), a.value.clone());
        }
        Value::Object(m)
    }
}

/// Well-known functions decoded without a user-supplied ABI.
pub const BUILTIN: &[&str] = &[
    "transfer(address to,uint256 amount)",
    "approve(address spender,uint256 amount)",
    "transferFrom(address from,address to,uint256 amount)",
    "increaseAllowance(address spender,uint256 addedValue)",
    "permit(address owner,address spender,uint256 value,uint256 deadline,uint8 v,bytes32 r,bytes32 s)",
    "safeTransferFrom(address from,address to,uint256 tokenId)",
    "safeTransferFrom(address from,address to,uint256 tokenId,bytes data)",
    "setApprovalForAll(address operator,bool approved)",
    "safeTransferFrom(address from,address to,uint256 id,uint256 amount,bytes data)",
    "safeBatchTransferFrom(address from,address to,uint256[] ids,uint256[] amounts,bytes data)",
    "deposit()",
    "withdraw(uint256 wad)",
    "execTransaction(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,bytes signatures)",
    "addOwnerWithThreshold(address owner,uint256 _threshold)",
    "removeOwner(address prevOwner,address owner,uint256 _threshold)",
    "changeThreshold(uint256 _threshold)",
    "enableModule(address module)",
    "setGuard(address guard)",
    "upgradeTo(address newImplementation)",
    "upgradeToAndCall(address newImplementation,bytes data)",
    "multicall(bytes[] data)",
    "multicall(uint256 deadline,bytes[] data)",
];

/// Built-in functions, parsed.
pub fn builtin() -> Vec<Function> {
    BUILTIN.iter().map(|s| Function::parse(s).expect("builtin signature")).collect()
}

/// Decodes calldata against `abi` (falling back to the built-in list). Nested Safe and multicall
/// payloads are decoded recursively (bounded depth). `to` is the call target.
pub fn decode_call(abi: &[Function], to: &str, data: &[u8]) -> Result<DecodedCall, String> {
    decode_call_depth(abi, to, data, 0)
}

fn decode_call_depth(abi: &[Function], to: &str, data: &[u8], depth: usize) -> Result<DecodedCall, String> {
    if data.len() < 4 {
        return Err("calldata shorter than a selector".into());
    }
    let sel = &data[..4];
    let builtins = builtin();
    let f = abi
        .iter()
        .chain(builtins.iter())
        .find(|f| f.selector() == sel)
        .ok_or_else(|| format!("unknown selector {}", hex0x(sel)))?;
    let decoded = decode_params(&f.inputs, &data[4..])?;
    let args: Vec<DecodedArg> = decoded
        .into_iter()
        .zip(&f.inputs)
        .map(|((name, tok), p)| DecodedArg { name, ty: p.ty.canonical(), value: tok.to_json(), token: Some(tok) })
        .collect();
    let mut call =
        DecodedCall { selector: hex0x(sel), signature: f.signature(), name: f.name.clone(), args, inner: vec![] };
    if depth < 4 {
        let sig = call.signature.as_str();
        if sig == "execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)" {
            let ito = call.arg("to").and_then(Token::as_address).unwrap_or_default().to_string();
            let ival = call.arg("value").and_then(Token::as_uint).map(|u| u.to_str_radix(10)).unwrap_or_default();
            let op = call
                .arg("operation")
                .and_then(Token::as_uint)
                .map(|u| u.to_u32_digits().first().copied().unwrap_or(0) as u8)
                .unwrap_or(0);
            let idata = call.arg("data").and_then(Token::as_bytes).unwrap_or_default().to_vec();
            let decoded = if idata.len() >= 4 {
                decode_call_depth(abi, &ito, &idata, depth + 1).ok().map(Box::new)
            } else {
                None
            };
            call.inner.push(InnerCall { to: ito, value: ival, operation: op, data: hex0x(&idata), decoded });
        } else if sig == "multicall(bytes[])" || sig == "multicall(uint256,bytes[])" {
            if let Some(Token::Array(items)) = call.arg("data") {
                for it in items.clone() {
                    let b = it.as_bytes().unwrap_or_default().to_vec();
                    let decoded = decode_call_depth(abi, to, &b, depth + 1).ok().map(Box::new);
                    call.inner.push(InnerCall {
                        to: to.to_string(),
                        value: "0".into(),
                        operation: 0,
                        data: hex0x(&b),
                        decoded,
                    });
                }
            }
        }
    }
    Ok(call)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::unhex;

    #[test]
    fn selectors() {
        assert_eq!(hex0x(&Function::parse("transfer(address to, uint256 amount)").unwrap().selector()), "0xa9059cbb");
        assert_eq!(
            hex0x(&Function::parse("function approve(address,uint256) external returns (bool)").unwrap().selector()),
            "0x095ea7b3"
        );
        assert_eq!(
            Function::parse("f((address a,uint256[] b)[] xs, bytes32 h)").unwrap().signature(),
            "f((address,uint256[])[],bytes32)"
        );
    }

    #[test]
    fn decodes_transfer_and_rejects_malformed() {
        let data = unhex("0xa9059cbb000000000000000000000000b0b0000000000000000000000000000000000b0b0000000000000000000000000000000000000000000000000000000005f5e100").unwrap();
        let c = decode_call(&[], "0xtoken", &data).unwrap();
        assert_eq!(c.name, "transfer");
        assert_eq!(c.args[0].value, json!("0xb0b0000000000000000000000000000000000b0b"));
        assert_eq!(c.args[1].value, json!("100000000"));
        assert!(decode_call(&[], "0x", &data[..40]).is_err(), "truncated");
        let mut dirty = data.clone();
        dirty[5] = 1; // non-zero padding in the address word
        assert!(decode_call(&[], "0x", &dirty).is_err());
        assert!(decode_call(&[], "0x", &unhex("0xdeadbeef").unwrap()).is_err());
    }

    #[test]
    fn decodes_dynamic_and_nested() {
        // f(string,uint256[]) with ("hi", [1,2])
        let f = Function::parse("f(string s,uint256[] xs)").unwrap();
        let mut d = f.selector().to_vec();
        d.extend(
            unhex(concat!(
                "0000000000000000000000000000000000000000000000000000000000000040",
                "0000000000000000000000000000000000000000000000000000000000000080",
                "0000000000000000000000000000000000000000000000000000000000000002",
                "6869000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000002",
                "0000000000000000000000000000000000000000000000000000000000000001",
                "0000000000000000000000000000000000000000000000000000000000000002"
            ))
            .unwrap(),
        );
        let c = decode_call(&[f], "0x", &d).unwrap();
        assert_eq!(c.args_json(), json!({"s": "hi", "xs": ["1", "2"]}));
        // Hostile length: huge array length must error, not allocate.
        let g = Function::parse("g(uint256[] xs)").unwrap();
        let mut h = g.selector().to_vec();
        h.extend(unhex("0000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000fffffff").unwrap());
        assert!(decode_call(&[g], "0x", &h).is_err());
    }

    #[test]
    fn json_abi() {
        let abi = parse_abi(&json!([{"type":"function","name":"swap","inputs":[{"name":"p","type":"tuple","components":[{"name":"a","type":"address"},{"name":"n","type":"uint256"}]}]}, {"type":"event","name":"E","inputs":[]}])).unwrap();
        assert_eq!(abi.len(), 1);
        assert_eq!(abi[0].signature(), "swap((address,uint256))");
    }
}
