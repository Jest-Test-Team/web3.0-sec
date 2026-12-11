//! Ethereum block structures from JSON-RPC objects: header RLP (hash-verifiable), receipt
//! encoding (EIP-2718 typed), and transaction/receipt tries with inclusion proofs.

use crate::rlp::{self, Item};
use crate::{keccak256, trie};
use serde_json::Value;

/// Error converting JSON-RPC data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthError(pub String);

impl std::fmt::Display for EthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "eth: {}", self.0)
    }
}

impl std::error::Error for EthError {}

fn e(m: impl Into<String>) -> EthError {
    EthError(m.into())
}

/// Decode 0x-prefixed hex (odd length allowed for quantities).
pub fn hex_bytes(s: &str) -> Result<Vec<u8>, EthError> {
    let h = s.strip_prefix("0x").ok_or_else(|| e(format!("missing 0x prefix: {s}")))?;
    let h = if h.len() % 2 == 1 { format!("0{h}") } else { h.to_string() };
    hex::decode(h).map_err(|x| e(x.to_string()))
}

pub fn to_hex(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn field<'a>(o: &'a Value, k: &str) -> Result<&'a str, EthError> {
    o.get(k).and_then(Value::as_str).ok_or_else(|| e(format!("missing field {k}")))
}

fn data(o: &Value, k: &str) -> Result<Item, EthError> {
    Ok(Item::bytes(hex_bytes(field(o, k)?)?))
}

fn qty(o: &Value, k: &str) -> Result<Item, EthError> {
    Ok(Item::quantity(&hex_bytes(field(o, k)?)?))
}

/// Parse a hex quantity as u64.
pub fn qty_u64(s: &str) -> Result<u64, EthError> {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|x| e(x.to_string()))
}

/// Header fields in consensus order; optional fork fields are appended when present.
const OPTIONAL_HEADER: &[(&str, bool)] = &[
    ("baseFeePerGas", true),          // London (EIP-1559)
    ("withdrawalsRoot", false),       // Shanghai (EIP-4895)
    ("blobGasUsed", true),            // Cancun (EIP-4844)
    ("excessBlobGas", true),          // Cancun
    ("parentBeaconBlockRoot", false), // Cancun (EIP-4788)
    ("requestsHash", false),          // Prague (EIP-7685)
];

/// RLP-encode a block header from an `eth_getBlockBy*` result.
pub fn header_rlp(block: &Value) -> Result<Vec<u8>, EthError> {
    let mut f = vec![
        data(block, "parentHash")?,
        data(block, "sha3Uncles")?,
        data(block, "miner")?,
        data(block, "stateRoot")?,
        data(block, "transactionsRoot")?,
        data(block, "receiptsRoot")?,
        data(block, "logsBloom")?,
        qty(block, "difficulty")?,
        qty(block, "number")?,
        qty(block, "gasLimit")?,
        qty(block, "gasUsed")?,
        qty(block, "timestamp")?,
        data(block, "extraData")?,
        data(block, "mixHash")?,
        data(block, "nonce")?,
    ];
    let mut missing_seen = false;
    for (k, is_qty) in OPTIONAL_HEADER {
        match block.get(*k).and_then(Value::as_str) {
            Some(_) if missing_seen => {
                return Err(e(format!("header field {k} present after an absent earlier fork field")));
            }
            Some(_) => f.push(if *is_qty { qty(block, k)? } else { data(block, k)? }),
            None => missing_seen = true,
        }
    }
    Ok(rlp::encode(&Item::List(f)))
}

/// Selected header fields decoded from header RLP (used by the verifier).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub hash: [u8; 32],
    pub parent_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub transactions_root: [u8; 32],
    pub receipts_root: [u8; 32],
    pub number: u64,
    pub timestamp: u64,
}

fn h32(i: &Item) -> Result<[u8; 32], EthError> {
    i.as_bytes().and_then(|b| b.try_into().ok()).ok_or_else(|| e("expected 32-byte hash"))
}

fn u64_of(i: &Item) -> Result<u64, EthError> {
    let b = i.as_bytes().ok_or_else(|| e("expected integer"))?;
    if b.len() > 8 {
        return Err(e("integer too large"));
    }
    Ok(b.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
}

/// Decode a header and compute its hash.
pub fn decode_header(rlp_bytes: &[u8]) -> Result<Header, EthError> {
    let item = rlp::decode(rlp_bytes).map_err(|x| e(x.to_string()))?;
    let l = item.as_list().ok_or_else(|| e("header is not a list"))?;
    if l.len() < 15 {
        return Err(e("header too short"));
    }
    Ok(Header {
        hash: keccak256(rlp_bytes),
        parent_hash: h32(&l[0])?,
        state_root: h32(&l[3])?,
        transactions_root: h32(&l[4])?,
        receipts_root: h32(&l[5])?,
        number: u64_of(&l[8])?,
        timestamp: u64_of(&l[11])?,
    })
}

/// Consensus encoding of a receipt from an `eth_getTransactionReceipt` / `eth_getBlockReceipts` item.
pub fn receipt_bytes(r: &Value) -> Result<Vec<u8>, EthError> {
    let ty = r.get("type").and_then(Value::as_str).map(qty_u64).transpose()?.unwrap_or(0);
    let status = match (r.get("status").and_then(Value::as_str), r.get("root").and_then(Value::as_str)) {
        (Some(s), _) => Item::uint(qty_u64(s)?),
        (None, Some(root)) => Item::bytes(hex_bytes(root)?), // pre-Byzantium
        _ => return Err(e("receipt has neither status nor root")),
    };
    let logs = r
        .get("logs")
        .and_then(Value::as_array)
        .ok_or_else(|| e("missing logs"))?
        .iter()
        .map(|l| {
            let topics = l
                .get("topics")
                .and_then(Value::as_array)
                .ok_or_else(|| e("missing topics"))?
                .iter()
                .map(|t| Ok(Item::bytes(hex_bytes(t.as_str().ok_or_else(|| e("topic"))?)?)))
                .collect::<Result<Vec<_>, EthError>>()?;
            Ok(Item::List(vec![data(l, "address")?, Item::List(topics), data(l, "data")?]))
        })
        .collect::<Result<Vec<_>, EthError>>()?;
    let body =
        rlp::encode(&Item::List(vec![status, qty(r, "cumulativeGasUsed")?, data(r, "logsBloom")?, Item::List(logs)]));
    Ok(if ty == 0 { body } else { [vec![ty as u8], body].concat() })
}

/// Decoded receipt essentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptInfo {
    pub tx_type: u8,
    pub success: Option<bool>,
    pub log_count: usize,
}

/// Decode a consensus receipt.
pub fn decode_receipt(b: &[u8]) -> Result<ReceiptInfo, EthError> {
    let (ty, body) = match b.first() {
        Some(&t) if t < 0x7f => (t, &b[1..]),
        _ => (0, b),
    };
    let item = rlp::decode(body).map_err(|x| e(x.to_string()))?;
    let l = item.as_list().ok_or_else(|| e("receipt is not a list"))?;
    if l.len() != 4 {
        return Err(e("receipt must have 4 fields"));
    }
    let st = l[0].as_bytes().ok_or_else(|| e("status"))?;
    let success = match st.len() {
        0 => Some(false),
        1 => Some(st[0] == 1),
        _ => None, // 32-byte state root (pre-Byzantium)
    };
    Ok(ReceiptInfo { tx_type: ty, success, log_count: l[3].as_list().map_or(0, |x| x.len()) })
}

/// Root and proof for item `index` of an index-keyed list (transactions or receipts).
pub fn list_proof(items: &[Vec<u8>], index: u64) -> ([u8; 32], Vec<Vec<u8>>) {
    let entries: Vec<(Vec<u8>, Vec<u8>)> =
        items.iter().enumerate().map(|(i, v)| (trie::index_key(i as u64), v.clone())).collect();
    trie::prove(&entries, &trie::index_key(index))
}

/// Root of an index-keyed list.
pub fn list_root(items: &[Vec<u8>]) -> [u8; 32] {
    let entries: Vec<(Vec<u8>, Vec<u8>)> =
        items.iter().enumerate().map(|(i, v)| (trie::index_key(i as u64), v.clone())).collect();
    trie::root(&entries)
}

/// State account decoded from a secure-trie leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub nonce: u64,
    /// Big-endian balance bytes (minimal).
    pub balance: Vec<u8>,
    pub storage_root: [u8; 32],
    pub code_hash: [u8; 32],
}

pub fn decode_account(b: &[u8]) -> Result<Account, EthError> {
    let item = rlp::decode(b).map_err(|x| e(x.to_string()))?;
    let l = item.as_list().ok_or_else(|| e("account is not a list"))?;
    if l.len() != 4 {
        return Err(e("account must have 4 fields"));
    }
    Ok(Account {
        nonce: u64_of(&l[0])?,
        balance: l[1].as_bytes().ok_or_else(|| e("balance"))?.to_vec(),
        storage_root: h32(&l[2])?,
        code_hash: h32(&l[3])?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn receipt_encoding_typed_and_legacy() {
        let r = json!({"type": "0x2", "status": "0x1", "cumulativeGasUsed": "0x5208", "logsBloom": format!("0x{}", "00".repeat(256)), "logs": [
            {"address": "0x00000000000000000000000000000000000000aa", "topics": [format!("0x{}", "11".repeat(32))], "data": "0x01"}]});
        let b = receipt_bytes(&r).unwrap();
        assert_eq!(b[0], 2);
        assert_eq!(decode_receipt(&b).unwrap(), ReceiptInfo { tx_type: 2, success: Some(true), log_count: 1 });
        let legacy = json!({"status": "0x0", "cumulativeGasUsed": "0x1", "logsBloom": format!("0x{}", "00".repeat(256)), "logs": []});
        let lb = receipt_bytes(&legacy).unwrap();
        assert!(lb[0] >= 0xc0, "legacy receipts have no type prefix");
        assert_eq!(decode_receipt(&lb).unwrap().success, Some(false));
    }

    #[test]
    fn header_rejects_fork_field_gaps() {
        let mut b = json!({
            "parentHash": format!("0x{}", "00".repeat(32)), "sha3Uncles": format!("0x{}", "00".repeat(32)),
            "miner": format!("0x{}", "00".repeat(20)), "stateRoot": format!("0x{}", "00".repeat(32)),
            "transactionsRoot": format!("0x{}", "00".repeat(32)), "receiptsRoot": format!("0x{}", "00".repeat(32)),
            "logsBloom": format!("0x{}", "00".repeat(256)), "difficulty": "0x0", "number": "0x1", "gasLimit": "0x1",
            "gasUsed": "0x0", "timestamp": "0x2", "extraData": "0x", "mixHash": format!("0x{}", "00".repeat(32)),
            "nonce": "0x0000000000000000"});
        let h = decode_header(&header_rlp(&b).unwrap()).unwrap();
        assert_eq!((h.number, h.timestamp), (1, 2));
        b["withdrawalsRoot"] = json!(format!("0x{}", "00".repeat(32)));
        assert!(header_rlp(&b).is_err(), "withdrawalsRoot without baseFeePerGas is malformed");
    }
}
