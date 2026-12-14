//! EVM transaction envelopes: legacy (with or without EIP-155), EIP-2930 (0x01), EIP-1559 (0x02),
//! EIP-4844 (0x03, canonical and network/blob-wrapper forms) and EIP-7702 (0x04).
//!
//! The parser checks field counts, scalar canonicality (no leading zeros, at most 256 bits),
//! address sizes, y-parity and the type-specific rules (blob and set-code transactions cannot
//! create contracts, set-code needs a non-empty authorization list), and computes the
//! transaction hash. It reports suspicious-but-valid properties as warnings: high-s signatures
//! (malleable), legacy transactions without replay protection, contract creation, and
//! authorizations valid on every chain.

use crate::rlp::{self, Item};
use crate::{Limits, ParseError, Result, be_to_decimal, check_input, hex0x, keccak256};
use serde_json::{Map, Value, json};

/// secp256k1 group order n / 2, big-endian.
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e,
    0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

struct Ctx {
    warnings: Vec<Value>,
}

fn field<'a>(xs: &'a [Item], i: usize, name: &str) -> Result<&'a Item> {
    xs.get(i).ok_or_else(|| ParseError::new("MISSING_FIELD", 0, format!("{name} missing")))
}

fn bytes<'a>(xs: &'a [Item], i: usize, name: &str) -> Result<&'a [u8]> {
    field(xs, i, name)?
        .as_bytes()
        .ok_or_else(|| ParseError::new("WRONG_SHAPE", 0, format!("{name} must be a byte string")))
}

fn scalar(xs: &[Item], i: usize, name: &str) -> Result<Vec<u8>> {
    let b = bytes(xs, i, name)?;
    if b.len() > 32 {
        return Err(ParseError::new("SCALAR_TOO_LARGE", 0, format!("{name} is {} bytes", b.len())));
    }
    if b.first() == Some(&0) {
        return Err(ParseError::new("NON_CANONICAL_SCALAR", 0, format!("{name} has a leading zero")));
    }
    Ok(b.to_vec())
}

fn dec(xs: &[Item], i: usize, name: &str) -> Result<Value> {
    Ok(Value::String(be_to_decimal(&scalar(xs, i, name)?)))
}

fn small(xs: &[Item], i: usize, name: &str) -> Result<u64> {
    let b = scalar(xs, i, name)?;
    if b.len() > 8 {
        return Err(ParseError::new("SCALAR_TOO_LARGE", 0, format!("{name} exceeds 64 bits")));
    }
    Ok(b.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
}

fn address(xs: &[Item], i: usize, name: &str, allow_empty: bool) -> Result<Value> {
    let b = bytes(xs, i, name)?;
    match b.len() {
        20 => Ok(Value::String(hex0x(b))),
        0 if allow_empty => Ok(Value::Null),
        0 => Err(ParseError::new("CREATE_NOT_ALLOWED", 0, format!("{name} is required for this transaction type"))),
        n => Err(ParseError::new("BAD_ADDRESS", 0, format!("{name} is {n} bytes, want 20"))),
    }
}

fn signature(ctx: &mut Ctx, xs: &[Item], i: usize, legacy: bool) -> Result<Value> {
    let r = scalar(xs, i + 1, "r")?;
    let s = scalar(xs, i + 2, "s")?;
    let mut sig = Map::new();
    if legacy {
        sig.insert("v".into(), dec(xs, i, "v")?);
    } else {
        let y = small(xs, i, "y_parity")?;
        if y > 1 {
            return Err(ParseError::new("BAD_Y_PARITY", 0, format!("y_parity is {y}")));
        }
        sig.insert("y_parity".into(), json!(y));
    }
    if r.is_empty() || s.is_empty() {
        ctx.warnings.push(json!({"code": "ZERO_SIGNATURE", "message": "r or s is zero: unsigned or invalid"}));
    }
    let mut s32 = [0u8; 32];
    if let Some(dst) = s32.get_mut(32 - s.len()..) {
        dst.copy_from_slice(&s);
    }
    if s32 > HALF_N {
        ctx.warnings.push(json!({"code": "HIGH_S", "message": "s is in the upper half of the curve order (malleable; rejected since EIP-2)"}));
    }
    sig.insert("r".into(), Value::String(hex0x(&r)));
    sig.insert("s".into(), Value::String(hex0x(&s)));
    Ok(Value::Object(sig))
}

fn access_list(xs: &[Item], i: usize, l: &Limits) -> Result<Value> {
    let list = field(xs, i, "access_list")?
        .as_list()
        .ok_or_else(|| ParseError::new("WRONG_SHAPE", 0, "access_list must be a list"))?;
    let mut out = Vec::new();
    for (n, e) in list.iter().enumerate() {
        let pair = e
            .as_list()
            .filter(|p| p.len() == 2)
            .ok_or_else(|| ParseError::new("WRONG_SHAPE", 0, format!("access_list[{n}] must be [address, keys]")))?;
        let addr = address(pair, 0, "access_list address", false)?;
        let keys = pair
            .get(1)
            .and_then(Item::as_list)
            .ok_or_else(|| ParseError::new("WRONG_SHAPE", 0, "storage keys must be a list"))?;
        if keys.len() > l.max_items {
            return Err(ParseError::new("TOO_MANY_ITEMS", 0, "too many storage keys"));
        }
        let mut ks = Vec::new();
        for k in keys {
            let b = k
                .as_bytes()
                .filter(|b| b.len() == 32)
                .ok_or_else(|| ParseError::new("BAD_STORAGE_KEY", 0, "storage keys are 32 bytes"))?;
            ks.push(Value::String(hex0x(b)));
        }
        out.push(json!({"address": addr, "storage_keys": ks}));
    }
    Ok(Value::Array(out))
}

fn data(m: &mut Map<String, Value>, xs: &[Item], i: usize) -> Result<()> {
    let d = bytes(xs, i, "data")?;
    m.insert("data".into(), Value::String(hex0x(d)));
    m.insert("data_size".into(), json!(d.len()));
    if let Some(sel) = d.get(..4) {
        m.insert("selector".into(), Value::String(hex0x(sel)));
    }
    Ok(())
}

fn expect_len(xs: &[Item], n: usize, kind: &str) -> Result<()> {
    if xs.len() != n {
        return Err(ParseError::new("FIELD_COUNT", 0, format!("{kind} has {} fields, want {n}", xs.len())));
    }
    Ok(())
}

/// Parses a raw signed transaction.
#[allow(clippy::needless_late_init)]
pub fn parse(raw: &[u8], l: &Limits) -> Result<Value> {
    check_input(raw, l)?;
    let first = *raw.first().ok_or_else(|| ParseError::new("EMPTY", 0, "no bytes"))?;
    let mut ctx = Ctx { warnings: Vec::new() };
    let mut m = Map::new();
    let hash;
    if first >= 0xc0 {
        let it = rlp::decode(raw, l)?;
        let xs = it.as_list().ok_or_else(|| ParseError::new("WRONG_SHAPE", 0, "legacy transaction must be a list"))?;
        expect_len(xs, 9, "legacy transaction")?;
        m.insert("type".into(), json!("legacy"));
        m.insert("nonce".into(), dec(xs, 0, "nonce")?);
        m.insert("gas_price".into(), dec(xs, 1, "gas_price")?);
        m.insert("gas".into(), dec(xs, 2, "gas")?);
        let to = address(xs, 3, "to", true)?;
        m.insert("value".into(), dec(xs, 4, "value")?);
        data(&mut m, xs, 5)?;
        let v = small(xs, 6, "v")?;
        match v {
            27 | 28 => {
                ctx.warnings.push(
                    json!({"code": "NO_REPLAY_PROTECTION", "message": "pre-EIP-155 signature: valid on every chain"}),
                );
                m.insert("chain_id".into(), Value::Null);
            }
            v if v >= 35 => {
                m.insert("chain_id".into(), json!((v - 35) / 2));
            }
            _ => return Err(ParseError::new("BAD_V", 0, format!("v = {v}"))),
        }
        if to.is_null() {
            ctx.warnings.push(json!({"code": "CONTRACT_CREATION", "message": "no recipient: deploys a contract"}));
        }
        m.insert("to".into(), to);
        m.insert("signature".into(), signature(&mut ctx, xs, 6, true)?);
        hash = keccak256(raw);
    } else if first <= 0x7f {
        let body = raw.get(1..).unwrap_or_default();
        let it = rlp::decode(body, l).map_err(|mut e| {
            e.offset += 1;
            e
        })?;
        let mut xs = it
            .as_list()
            .ok_or_else(|| ParseError::new("WRONG_SHAPE", 1, "typed transaction payload must be a list"))?;
        let mut hashed: Vec<u8> = raw.to_vec();
        if first == 0x03 && xs.first().is_some_and(|x| x.as_list().is_some()) {
            // Network form: [tx_payload_body, blobs, commitments, proofs]; the hash covers the body only.
            expect_len(xs, 4, "blob network wrapper")?;
            let count = |i: usize| xs.get(i).and_then(Item::as_list).map(|v| v.len()).unwrap_or_default();
            m.insert("network_form".into(), json!({"blobs": count(1), "commitments": count(2), "proofs": count(3)}));
            if count(1) != count(2) || count(1) != count(3) {
                return Err(ParseError::new(
                    "BLOB_SIDECAR_MISMATCH",
                    1,
                    "blobs, commitments and proofs differ in count",
                ));
            }
            let inner = xs.first().ok_or_else(|| ParseError::new("WRONG_SHAPE", 1, "missing body"))?;
            hashed = vec![0x03];
            hashed.extend(rlp::encode(inner));
            xs = inner.as_list().unwrap_or_default();
        }
        let (name, n) = match first {
            0x01 => ("eip2930", 11),
            0x02 => ("eip1559", 12),
            0x03 => ("eip4844", 14),
            0x04 => ("eip7702", 13),
            t => return Err(ParseError::new("UNKNOWN_TX_TYPE", 0, format!("type 0x{t:02x}"))),
        };
        expect_len(xs, n, name)?;
        m.insert("type".into(), json!(name));
        m.insert("chain_id".into(), dec(xs, 0, "chain_id")?);
        m.insert("nonce".into(), dec(xs, 1, "nonce")?);
        let mut i = 2;
        if first == 0x01 {
            m.insert("gas_price".into(), dec(xs, 2, "gas_price")?);
            i = 3;
        } else {
            m.insert("max_priority_fee_per_gas".into(), dec(xs, 2, "max_priority_fee_per_gas")?);
            m.insert("max_fee_per_gas".into(), dec(xs, 3, "max_fee_per_gas")?);
            i = 4.max(i);
        }
        m.insert("gas".into(), dec(xs, i, "gas")?);
        let to = address(xs, i + 1, "to", first <= 0x02)?;
        if to.is_null() {
            ctx.warnings.push(json!({"code": "CONTRACT_CREATION", "message": "no recipient: deploys a contract"}));
        }
        m.insert("to".into(), to);
        m.insert("value".into(), dec(xs, i + 2, "value")?);
        data(&mut m, xs, i + 3)?;
        m.insert("access_list".into(), access_list(xs, i + 4, l)?);
        let mut sig_at = i + 5;
        if first == 0x03 {
            m.insert("max_fee_per_blob_gas".into(), dec(xs, i + 5, "max_fee_per_blob_gas")?);
            let hs = field(xs, i + 6, "blob_versioned_hashes")?
                .as_list()
                .ok_or_else(|| ParseError::new("WRONG_SHAPE", 0, "blob hashes must be a list"))?;
            if hs.is_empty() {
                return Err(ParseError::new("NO_BLOBS", 0, "a blob transaction needs at least one versioned hash"));
            }
            let mut out = Vec::new();
            for h in hs {
                let b = h
                    .as_bytes()
                    .filter(|b| b.len() == 32)
                    .ok_or_else(|| ParseError::new("BAD_BLOB_HASH", 0, "versioned hashes are 32 bytes"))?;
                if b.first() != Some(&0x01) {
                    return Err(ParseError::new("BAD_BLOB_HASH", 0, "versioned hash must start with 0x01 (KZG)"));
                }
                out.push(Value::String(hex0x(b)));
            }
            m.insert("blob_versioned_hashes".into(), Value::Array(out));
            sig_at = i + 7;
        }
        if first == 0x04 {
            let auths = field(xs, i + 5, "authorization_list")?
                .as_list()
                .ok_or_else(|| ParseError::new("WRONG_SHAPE", 0, "authorization_list must be a list"))?;
            if auths.is_empty() {
                return Err(ParseError::new(
                    "EMPTY_AUTHORIZATION_LIST",
                    0,
                    "a set-code transaction needs at least one authorization",
                ));
            }
            let mut out = Vec::new();
            for (n, a) in auths.iter().enumerate() {
                let t = a.as_list().filter(|t| t.len() == 6).ok_or_else(|| {
                    ParseError::new("WRONG_SHAPE", 0, format!("authorization[{n}] must have 6 fields"))
                })?;
                let cid = scalar(t, 0, "authorization chain_id")?;
                if cid.is_empty() {
                    ctx.warnings.push(json!({"code": "AUTHORIZATION_ANY_CHAIN", "message": format!("authorization[{n}] has chain_id 0: valid on every chain")}));
                }
                let mut sctx = Ctx { warnings: Vec::new() };
                let sig = signature(&mut sctx, t, 3, false)?;
                ctx.warnings.extend(sctx.warnings);
                out.push(json!({
                    "chain_id": be_to_decimal(&cid),
                    "address": address(t, 1, "authorization address", false)?,
                    "nonce": be_to_decimal(&scalar(t, 2, "authorization nonce")?),
                    "signature": sig,
                }));
            }
            m.insert("authorization_list".into(), Value::Array(out));
            sig_at = i + 6;
        }
        m.insert("signature".into(), signature(&mut ctx, xs, sig_at, false)?);
        hash = keccak256(&hashed);
    } else {
        return Err(ParseError::new(
            "NOT_A_TRANSACTION",
            0,
            format!("first byte 0x{first:02x} is neither a type nor an RLP list"),
        ));
    }
    m.insert("hash".into(), Value::String(hex0x(&hash)));
    m.insert("size".into(), json!(raw.len()));
    m.insert("warnings".into(), Value::Array(ctx.warnings));
    Ok(Value::Object(m))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::testutil::Rng;

    fn p(h: &str) -> Result<Value> {
        parse(&crate::decode_hex(h).unwrap_or_default(), &Limits::default())
    }

    // EIP-155 example transaction (chain 1, nonce 9, 20 gwei, 21000 gas, 1 ether).
    const EIP155: &str = "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";

    #[test]
    fn eip155_example() {
        let v = p(EIP155).unwrap_or_default();
        assert_eq!(v["type"], "legacy");
        assert_eq!(v["chain_id"], 1);
        assert_eq!(v["nonce"], "9");
        assert_eq!(v["value"], "1000000000000000000");
        assert_eq!(v["to"], "0x3535353535353535353535353535353535353535");
        assert_eq!(v["hash"], "0x33469b22e9f636356c4160a87eb19df52b7412e8eac32a4a55ffe88ea8350788");
        assert_eq!(v["warnings"], json!([]));
    }

    fn typed(t: u8, fields: Vec<Item>) -> Vec<u8> {
        let mut out = vec![t];
        out.extend(rlp::encode(&Item::List(fields)));
        out
    }
    fn b(x: &[u8]) -> Item {
        Item::Bytes(x.to_vec())
    }

    fn eip1559_fields() -> Vec<Item> {
        vec![
            b(&[1]),
            b(&[]),
            b(&[1]),
            b(&[2]),
            b(&[0x52, 0x08]),
            b(&[0x11; 20]),
            b(&[1]),
            b(&[0xa9, 0x05, 0x9c, 0xbb]),
            Item::List(vec![]),
            b(&[1]),
            b(&[7; 32]),
            b(&[1]),
        ]
    }

    #[test]
    fn eip1559_and_checks() {
        let raw = typed(2, eip1559_fields());
        let v = p(&hex::encode(&raw)).unwrap_or_default();
        assert_eq!(v["type"], "eip1559");
        assert_eq!(v["selector"], "0xa9059cbb");
        assert_eq!(v["hash"], Value::String(hex0x(&keccak256(&raw))));
        let mut f = eip1559_fields();
        f[1] = b(&[0, 1]);
        assert_eq!(parse(&typed(2, f), &Limits::default()).err().map(|e| e.code), Some("NON_CANONICAL_SCALAR".into()));
        let mut f = eip1559_fields();
        f[9] = b(&[2]);
        assert_eq!(parse(&typed(2, f), &Limits::default()).err().map(|e| e.code), Some("BAD_Y_PARITY".into()));
        let mut f = eip1559_fields();
        f[11] = b(&[0xff; 32]);
        let v = parse(&typed(2, f), &Limits::default()).unwrap_or_default();
        assert_eq!(v["warnings"][0]["code"], "HIGH_S");
        let mut f = eip1559_fields();
        f.pop();
        assert_eq!(parse(&typed(2, f), &Limits::default()).err().map(|e| e.code), Some("FIELD_COUNT".into()));
        assert_eq!(
            parse(&typed(5, eip1559_fields()), &Limits::default()).err().map(|e| e.code),
            Some("UNKNOWN_TX_TYPE".into())
        );
    }

    #[test]
    fn eip7702_rules() {
        let mut f = eip1559_fields();
        let sig = f.split_off(9);
        let auth = Item::List(vec![b(&[]), b(&[0x22; 20]), b(&[]), b(&[]), b(&[3; 32]), b(&[4])]);
        f.push(Item::List(vec![auth]));
        f.extend(sig);
        let v = parse(&typed(4, f.clone()), &Limits::default()).unwrap_or_default();
        assert_eq!(v["type"], "eip7702");
        assert_eq!(v["warnings"][0]["code"], "AUTHORIZATION_ANY_CHAIN");
        f[9] = Item::List(vec![]);
        assert_eq!(
            parse(&typed(4, f.clone()), &Limits::default()).err().map(|e| e.code),
            Some("EMPTY_AUTHORIZATION_LIST".into())
        );
        let mut g = eip1559_fields();
        g[5] = b(&[]);
        let sig = g.split_off(9);
        g.push(Item::List(vec![Item::List(vec![b(&[1]), b(&[0x22; 20]), b(&[]), b(&[]), b(&[3; 32]), b(&[4])])]));
        g.extend(sig);
        assert_eq!(parse(&typed(4, g), &Limits::default()).err().map(|e| e.code), Some("CREATE_NOT_ALLOWED".into()));
    }

    #[test]
    fn eip4844_network_form() {
        let mut f = eip1559_fields();
        let sig = f.split_off(9);
        f.push(b(&[1]));
        let mut h = [0u8; 32];
        h[0] = 1;
        f.push(Item::List(vec![b(&h)]));
        f.extend(sig);
        let body = Item::List(f);
        let canonical = typed(
            3,
            match &body {
                Item::List(x) => x.clone(),
                _ => vec![],
            },
        );
        let wrapped = typed(
            3,
            vec![body, Item::List(vec![b(&[0; 8])]), Item::List(vec![b(&[0; 48])]), Item::List(vec![b(&[0; 48])])],
        );
        let a = parse(&canonical, &Limits::default()).unwrap_or_default();
        let w = parse(&wrapped, &Limits::default()).unwrap_or_default();
        assert_eq!(a["hash"], w["hash"], "network form hashes the body only");
        assert_eq!(w["network_form"]["blobs"], 1);
    }

    #[test]
    fn random_input_never_panics() {
        let mut r = Rng(42);
        let l = Limits::default();
        let base = crate::decode_hex(EIP155).unwrap_or_default();
        for i in 0..20_000 {
            let mut x = if i % 2 == 0 { base.clone() } else { r.bytes(200) };
            for _ in 0..(r.next() % 4) {
                if !x.is_empty() {
                    let k = (r.next() as usize) % x.len();
                    if let Some(byte) = x.get_mut(k) {
                        *byte = r.next() as u8;
                    }
                }
            }
            let _ = parse(&x, &l);
        }
    }
}
