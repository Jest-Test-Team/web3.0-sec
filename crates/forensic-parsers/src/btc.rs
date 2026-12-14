//! Bitcoin transactions (legacy and BIP 144 SegWit), with consensus-level sanity checks.
//!
//! Rejected: non-minimal CompactSize integers, counts that cannot fit in the remaining bytes,
//! duplicate inputs (CVE-2018-17144), output values above 21 million BTC (alone or summed),
//! a SegWit marker with a bad flag or with no witness data at all, and trailing bytes.
//! Outputs are classified (P2PKH, P2SH, P2WPKH, P2WSH, P2TR, OP_RETURN, P2PK, multisig) and
//! standard ones get an address for the chosen network.

use crate::{Cursor, Limits, ParseError, Result, check_input, hex0x, sha256d};
use serde_json::{Value, json};
use std::collections::HashSet;

/// 21 million BTC in satoshis.
pub const MAX_MONEY: u64 = 2_100_000_000_000_000;

/// Address encoding parameters.
#[derive(Debug, Clone, Copy)]
pub struct Network {
    pub p2pkh: u8,
    pub p2sh: u8,
    pub hrp: &'static str,
}

pub const MAINNET: Network = Network { p2pkh: 0x00, p2sh: 0x05, hrp: "bc" };
pub const TESTNET: Network = Network { p2pkh: 0x6f, p2sh: 0xc4, hrp: "tb" };
pub const REGTEST: Network = Network { p2pkh: 0x6f, p2sh: 0xc4, hrp: "bcrt" };

/// Looks up a network by name.
pub fn network(name: &str) -> Option<Network> {
    match name {
        "mainnet" | "bitcoin" | "" => Some(MAINNET),
        "testnet" | "testnet4" | "signet" => Some(TESTNET),
        "regtest" => Some(REGTEST),
        _ => None,
    }
}

fn varint(c: &mut Cursor) -> Result<u64> {
    let at = c.pos();
    let p = c.u8()?;
    let (v, min) = match p {
        0xfd => {
            let b = c.take(2)?;
            (b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64), 0xfd)
        }
        0xfe => (c.u32_le()? as u64, 0x1_0000),
        0xff => (c.u64_le()?, 0x1_0000_0000),
        n => return Ok(n as u64),
    };
    if v < min {
        return Err(ParseError::new("NON_CANONICAL_VARINT", at, format!("{v} is not minimally encoded")));
    }
    Ok(v)
}

fn count(c: &mut Cursor, l: &Limits, min_size: usize, what: &str) -> Result<usize> {
    let at = c.pos();
    let n = varint(c)?;
    let n = usize::try_from(n).map_err(|_| ParseError::new("TOO_MANY_ITEMS", at, format!("{what} count too large")))?;
    if n > l.max_items || n.saturating_mul(min_size) > c.remaining() {
        return Err(ParseError::new(
            "TOO_MANY_ITEMS",
            at,
            format!("{n} {what} cannot fit in {} remaining bytes", c.remaining()),
        ));
    }
    Ok(n)
}

fn var_bytes<'a>(c: &mut Cursor<'a>) -> Result<&'a [u8]> {
    let at = c.pos();
    let n = varint(c)?;
    let n = usize::try_from(n).map_err(|_| ParseError::new("LENGTH_OVERFLOW", at, "length too large"))?;
    c.take(n)
}

/// Classifies an output script and derives its address.
pub fn classify(script: &[u8], net: &Network) -> (String, Option<String>) {
    let hash = |r: std::ops::Range<usize>| script.get(r).unwrap_or_default();
    match script {
        [0x76, 0xa9, 0x14, .., 0x88, 0xac] if script.len() == 25 => {
            ("p2pkh".into(), Some(base58check(net.p2pkh, hash(3..23))))
        }
        [0xa9, 0x14, .., 0x87] if script.len() == 23 => ("p2sh".into(), Some(base58check(net.p2sh, hash(2..22)))),
        [0x00, 0x14, ..] if script.len() == 22 => ("p2wpkh".into(), segwit_addr(net.hrp, 0, hash(2..22))),
        [0x00, 0x20, ..] if script.len() == 34 => ("p2wsh".into(), segwit_addr(net.hrp, 0, hash(2..34))),
        [0x51, 0x20, ..] if script.len() == 34 => ("p2tr".into(), segwit_addr(net.hrp, 1, hash(2..34))),
        [0x6a, ..] => ("op_return".into(), None),
        [0x21, .., 0xac] if script.len() == 35 => ("p2pk".into(), None),
        [0x41, .., 0xac] if script.len() == 67 => ("p2pk".into(), None),
        [m, .., n, 0xae] if (0x51..=0x60).contains(m) && (0x51..=0x60).contains(n) && m <= n => {
            ("multisig".into(), None)
        }
        [v, 0x02..=0x28, ..]
            if (0x51..=0x60).contains(v) && script.len() == 2 + *script.get(1).unwrap_or(&0) as usize =>
        {
            ("witness_unknown".into(), segwit_addr(net.hrp, v - 0x50, hash(2..script.len())))
        }
        _ => ("nonstandard".into(), None),
    }
}

/// Parses a raw transaction.
pub fn parse(raw: &[u8], l: &Limits, net: &Network) -> Result<Value> {
    check_input(raw, l)?;
    let mut c = Cursor::new(raw);
    let version = c.u32_le()? as i32;
    let mut segwit = false;
    let mut stripped: Vec<u8> = raw.get(..4).unwrap_or_default().to_vec();
    if c.peek() == Some(0x00) {
        let at = c.pos();
        c.take(1)?;
        let flag = c.u8()?;
        if flag != 0x01 {
            return Err(ParseError::new("BAD_SEGWIT_FLAG", at + 1, format!("flag 0x{flag:02x}")));
        }
        segwit = true;
    }
    let body_start = c.pos();
    let nin = count(&mut c, l, 41, "inputs")?;
    if nin == 0 {
        return Err(ParseError::new("NO_INPUTS", body_start, "a transaction needs at least one input"));
    }
    let mut inputs = Vec::with_capacity(nin);
    let mut seen = HashSet::new();
    let mut coinbase = false;
    for i in 0..nin {
        let at = c.pos();
        let txid = c.take(32)?;
        let vout = c.u32_le()?;
        let script = var_bytes(&mut c)?;
        let sequence = c.u32_le()?;
        let mut display = txid.to_vec();
        display.reverse();
        if !seen.insert((display.clone(), vout)) {
            return Err(ParseError::new("DUPLICATE_INPUT", at, format!("input {i} spends the same outpoint twice")));
        }
        let is_cb = txid.iter().all(|&b| b == 0) && vout == 0xffff_ffff;
        coinbase |= is_cb;
        inputs.push(json!({
            "txid": hex::encode(&display), "vout": vout, "script_sig": hex0x(script),
            "sequence": sequence, "coinbase": is_cb, "witness": [],
        }));
    }
    if coinbase && nin != 1 {
        return Err(ParseError::new("BAD_COINBASE", body_start, "a coinbase must be the only input"));
    }
    let nout = count(&mut c, l, 9, "outputs")?;
    let mut outputs = Vec::with_capacity(nout);
    let mut total: u64 = 0;
    for i in 0..nout {
        let at = c.pos();
        let value = c.u64_le()?;
        if value > MAX_MONEY {
            return Err(ParseError::new("VALUE_OUT_OF_RANGE", at, format!("output {i} exceeds 21M BTC")));
        }
        total = total
            .checked_add(value)
            .filter(|&t| t <= MAX_MONEY)
            .ok_or_else(|| ParseError::new("VALUE_OUT_OF_RANGE", at, "outputs sum above 21M BTC"))?;
        let script = var_bytes(&mut c)?;
        let (kind, address) = classify(script, net);
        outputs.push(
            json!({"n": i, "value_sats": value, "script_pubkey": hex0x(script), "type": kind, "address": address}),
        );
    }
    stripped.extend_from_slice(raw.get(body_start..c.pos()).unwrap_or_default());
    let mut warnings = Vec::new();
    if segwit {
        let mut any = false;
        for inp in inputs.iter_mut() {
            let n = count(&mut c, l, 1, "witness items")?;
            let mut items = Vec::with_capacity(n);
            for _ in 0..n {
                items.push(Value::String(hex0x(var_bytes(&mut c)?)));
            }
            any |= n > 0;
            inp["witness"] = Value::Array(items);
        }
        if !any {
            return Err(ParseError::new(
                "SUPERFLUOUS_WITNESS",
                body_start,
                "SegWit serialization with no witness data (BIP 144)",
            ));
        }
    }
    let lt_at = c.pos();
    let locktime = c.u32_le()?;
    stripped.extend_from_slice(raw.get(lt_at..c.pos()).unwrap_or_default());
    if !c.is_empty() {
        return Err(ParseError::new("TRAILING_BYTES", c.pos(), format!("{} bytes after the locktime", c.remaining())));
    }
    if outputs.iter().filter(|o| o["type"] == "op_return").count() > 1 {
        warnings.push(json!({"code": "MULTIPLE_OP_RETURN", "message": "more than one OP_RETURN output (non-standard before Core 30)"}));
    }
    if !(1..=3).contains(&version) {
        warnings.push(json!({"code": "UNUSUAL_VERSION", "message": format!("version {version}")}));
    }
    let rev = |mut h: [u8; 32]| {
        h.reverse();
        hex::encode(h)
    };
    Ok(json!({
        "type": "bitcoin",
        "txid": rev(sha256d(&stripped)),
        "wtxid": rev(sha256d(raw)),
        "version": version,
        "segwit": segwit,
        "size": raw.len(),
        "vsize": (stripped.len() * 3 + raw.len()).div_ceil(4),
        "locktime": locktime,
        "coinbase": coinbase,
        "inputs": inputs,
        "outputs": outputs,
        "total_out_sats": total,
        "warnings": warnings,
    }))
}

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58check(version: u8, payload: &[u8]) -> String {
    let mut data = vec![version];
    data.extend_from_slice(payload);
    let check = sha256d(&data);
    data.extend_from_slice(check.get(..4).unwrap_or_default());
    let zeros = data.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> = Vec::new(); // base-58, little-endian
    for &b in &data {
        let mut carry = b as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut s = "1".repeat(zeros);
    s.extend(digits.iter().rev().map(|&d| char::from(*B58.get(d as usize).unwrap_or(&b'1'))));
    s
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: &[u8]) -> u32 {
    const G: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v as u32;
        for (i, g) in G.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// BIP 173 (v0, bech32) and BIP 350 (v1+, bech32m) addresses.
fn segwit_addr(hrp: &str, version: u8, program: &[u8]) -> Option<String> {
    if version > 16 || program.len() < 2 || program.len() > 40 {
        return None;
    }
    let mut data = vec![version];
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in program {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut v: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.bytes().map(|c| c & 31));
    v.extend_from_slice(&data);
    v.extend_from_slice(&[0; 6]);
    let constant = if version == 0 { 1 } else { 0x2bc830a3 };
    let pm = polymod(&v) ^ constant;
    let mut s = format!("{hrp}1");
    for d in data.iter().copied().chain((0..6).map(|i| ((pm >> (5 * (5 - i))) & 31) as u8)) {
        s.push(char::from(*CHARSET.get(d as usize)?));
    }
    Some(s)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::testutil::Rng;

    // Bitcoin block 170: the first transaction between two people (Satoshi -> Hal Finney).
    const TX170: &str = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000";

    #[test]
    fn block_170() {
        let v = parse(&crate::decode_hex(TX170).unwrap_or_default(), &Limits::default(), &MAINNET).unwrap_or_default();
        assert_eq!(v["txid"], "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16");
        assert_eq!(v["outputs"][0]["value_sats"], 1_000_000_000u64);
        assert_eq!(v["outputs"][0]["type"], "p2pk");
        assert_eq!(v["total_out_sats"], 5_000_000_000u64);
        assert_eq!(v["segwit"], false);
    }

    #[test]
    fn addresses() {
        // BIP 173 / BIP 350 test vectors
        let p2wpkh = crate::decode_hex("751e76e8199196d454941c45d1b3a323f1433bd6").unwrap_or_default();
        assert_eq!(segwit_addr("bc", 0, &p2wpkh).as_deref(), Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
        let tr =
            crate::decode_hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798").unwrap_or_default();
        assert_eq!(
            segwit_addr("bc", 1, &tr).as_deref(),
            Some("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0")
        );
        // Genesis coinbase pubkey hash -> 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
        let h = crate::decode_hex("62e907b15cbf27d5425399ebf6f0fb50ebb88f18").unwrap_or_default();
        assert_eq!(base58check(0, &h), "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa");
    }

    fn build(segwit: bool, inputs: &[([u8; 32], u32)], witness_items: usize) -> Vec<u8> {
        let mut t = vec![2, 0, 0, 0];
        if segwit {
            t.extend([0, 1]);
        }
        t.push(inputs.len() as u8);
        for (txid, vout) in inputs {
            t.extend(txid);
            t.extend(vout.to_le_bytes());
            t.push(0);
            t.extend([0xff; 4]);
        }
        t.push(1);
        t.extend(1000u64.to_le_bytes());
        t.push(22);
        t.extend([0x00, 0x14]);
        t.extend([0x75; 20]);
        if segwit {
            for _ in inputs {
                t.push(witness_items as u8);
                for _ in 0..witness_items {
                    t.extend([1, 0xaa]);
                }
            }
        }
        t.extend([0; 4]);
        t
    }

    #[test]
    fn consensus_checks() {
        let l = Limits::default();
        let ok = build(true, &[([1; 32], 0)], 1);
        let v = parse(&ok, &l, &MAINNET).unwrap_or_default();
        assert_eq!(v["segwit"], true);
        assert_ne!(v["txid"], v["wtxid"]);
        assert_eq!(v["outputs"][0]["type"], "p2wpkh");
        let code = |b: &[u8]| parse(b, &l, &MAINNET).err().map(|e| e.code);
        assert_eq!(code(&build(false, &[([1; 32], 0), ([1; 32], 0)], 0)), Some("DUPLICATE_INPUT".into()));
        assert_eq!(code(&build(true, &[([1; 32], 0)], 0)), Some("SUPERFLUOUS_WITNESS".into()));
        let mut big = build(false, &[([1; 32], 0)], 0);
        let at = 4 + 1 + 41 + 1;
        big[at..at + 8].copy_from_slice(&(MAX_MONEY + 1).to_le_bytes());
        assert_eq!(code(&big), Some("VALUE_OUT_OF_RANGE".into()));
        let mut nc = build(false, &[([1; 32], 0)], 0);
        nc[4] = 0xfd;
        nc.splice(5..5, [1, 0]);
        assert_eq!(code(&nc), Some("NON_CANONICAL_VARINT".into()));
        let mut trailing = build(false, &[([1; 32], 0)], 0);
        trailing.push(0);
        assert_eq!(code(&trailing), Some("TRAILING_BYTES".into()));
        let mut many = vec![1, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 0x0f];
        many.extend([0; 50]);
        assert_eq!(code(&many), Some("TOO_MANY_ITEMS".into()));
    }

    #[test]
    fn random_input_never_panics() {
        let mut r = Rng(1234);
        let base = crate::decode_hex(TX170).unwrap_or_default();
        for i in 0..20_000 {
            let mut x = if i % 2 == 0 { base.clone() } else { r.bytes(300) };
            for _ in 0..(r.next() % 4) {
                if !x.is_empty() {
                    let k = (r.next() as usize) % x.len();
                    x[k] = r.next() as u8;
                }
            }
            let _ = parse(&x, &Limits::default(), &MAINNET);
        }
    }
}
