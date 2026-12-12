//! Simulation requests and asset-diff analysis.
//!
//! [`plan`] builds the JSON-RPC request for `eth_simulateV1` (with `traceTransfers`, so native
//! value moves appear as synthetic ERC-20 logs from `0xeeee…eeee`) and the `debug_traceCall`
//! (`callTracer` with `withLog`) fallback. [`analyze`] turns either response into the effects
//! a signer cares about: per-holder asset deltas, approvals, operator grants, ownership and
//! upgrade events, and the revert reason.

use crate::tx::Tx;
use crate::util::{hex0x, keccak, norm_addr, parse_uint, unhex};
use num_bigint::{BigInt, BigUint};
use num_traits::Zero;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The pseudo-address eth_simulateV1 uses for native transfers, and our asset id for the native coin.
pub const NATIVE: &str = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

fn topic(sig: &str) -> String {
    hex0x(&keccak(sig.as_bytes()))
}

/// Builds `eth_simulateV1` (primary) and `debug_traceCall` (fallback) requests.
pub fn plan(tx: &Tx, block: &str) -> Value {
    let call = tx.call_object();
    json!({
        "primary": {"method": "eth_simulateV1", "params": [{"blockStateCalls": [{"calls": [call]}], "traceTransfers": true, "validation": false, "returnFullTransactions": false}, block]},
        "fallback": {"method": "debug_traceCall", "params": [call, block, {"tracer": "callTracer", "tracerConfig": {"withLog": true}}]}
    })
}

/// Asset identifier: the native coin, an ERC-20, or an NFT/1155 token id.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Asset {
    /// [`NATIVE`] or the token contract.
    pub token: String,
    /// "native" | "erc20" | "erc721" | "erc1155"
    pub standard: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
}

/// Net change for one holder and asset.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Delta {
    pub holder: String,
    pub asset: Asset,
    /// Signed decimal base units.
    pub delta: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApprovalEffect {
    pub token: String,
    pub owner: String,
    pub spender: String,
    /// Decimal amount; for ApprovalForAll "all" or "revoked".
    pub amount: String,
    pub kind: String,
}

/// Effects of a simulated transaction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Effects {
    pub success: bool,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revert_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gas_used: Option<String>,
    pub deltas: Vec<Delta>,
    pub approvals: Vec<ApprovalEffect>,
    /// Ownership, upgrade, Safe owner/module/guard changes and delegatecalls.
    pub privileged: Vec<String>,
    pub log_count: usize,
}

impl Effects {
    /// Net delta for holder/token (summing token ids is meaningless, so NFT ids stay separate).
    pub fn delta_of(&self, holder: &str, token: &str) -> BigInt {
        let (Ok(h), Ok(t)) = (norm_addr(holder), norm_addr(token)) else { return BigInt::zero() };
        self.deltas
            .iter()
            .filter(|d| d.holder == h && d.asset.token == t)
            .map(|d| d.delta.parse::<BigInt>().unwrap_or_default())
            .sum()
    }

    /// Everything `holder` loses.
    pub fn outflows(&self, holder: &str) -> Vec<&Delta> {
        let h = norm_addr(holder).unwrap_or_default();
        self.deltas.iter().filter(|d| d.holder == h && d.delta.starts_with('-')).collect()
    }
}

#[derive(Default)]
struct Acc {
    deltas: BTreeMap<(String, Asset), BigInt>,
    approvals: Vec<ApprovalEffect>,
    privileged: Vec<String>,
    logs: usize,
}

fn addr_topic(t: &str) -> Result<String, String> {
    let b = unhex(t)?;
    if b.len() != 32 {
        return Err("topic must be 32 bytes".into());
    }
    Ok(hex0x(&b[12..]))
}

fn word_uint(data: &[u8], i: usize) -> Option<BigUint> {
    data.get(i * 32..i * 32 + 32).map(BigUint::from_bytes_be)
}

impl Acc {
    fn add(&mut self, holder: &str, asset: Asset, d: BigInt) {
        if d.is_zero() {
            return;
        }
        *self.deltas.entry((holder.to_string(), asset)).or_default() += d;
    }

    fn mv(&mut self, from: &str, to: &str, asset: Asset, amount: BigUint) {
        let a = BigInt::from(amount);
        let zero = "0x0000000000000000000000000000000000000000";
        if from != zero {
            self.add(from, asset.clone(), -a.clone());
        }
        if to != zero {
            self.add(to, asset, a);
        }
    }

    fn log(&mut self, l: &Value) -> Result<(), String> {
        self.logs += 1;
        let addr = norm_addr(l.get("address").and_then(Value::as_str).ok_or("log without address")?)?;
        let topics: Vec<String> = l
            .get("topics")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|t| t.as_str().map(str::to_lowercase)).collect())
            .unwrap_or_default();
        let data = unhex(l.get("data").and_then(Value::as_str).unwrap_or("0x"))?;
        let Some(t0) = topics.first() else { return Ok(()) };
        let erc = |std: &str| Asset { token: addr.clone(), standard: std.into(), token_id: None };
        if *t0 == topic("Transfer(address,address,uint256)") {
            if topics.len() == 3 {
                let asset = if addr == NATIVE {
                    Asset { token: NATIVE.into(), standard: "native".into(), token_id: None }
                } else {
                    erc("erc20")
                };
                self.mv(
                    &addr_topic(&topics[1])?,
                    &addr_topic(&topics[2])?,
                    asset,
                    word_uint(&data, 0).unwrap_or_default(),
                );
            } else if topics.len() == 4 {
                let id = BigUint::from_bytes_be(&unhex(&topics[3])?).to_str_radix(10);
                self.mv(
                    &addr_topic(&topics[1])?,
                    &addr_topic(&topics[2])?,
                    Asset { token: addr.clone(), standard: "erc721".into(), token_id: Some(id) },
                    BigUint::from(1u8),
                );
            }
        } else if *t0 == topic("TransferSingle(address,address,address,uint256,uint256)") && topics.len() == 4 {
            let id = word_uint(&data, 0).unwrap_or_default().to_str_radix(10);
            self.mv(
                &addr_topic(&topics[2])?,
                &addr_topic(&topics[3])?,
                Asset { token: addr.clone(), standard: "erc1155".into(), token_id: Some(id) },
                word_uint(&data, 1).unwrap_or_default(),
            );
        } else if *t0 == topic("TransferBatch(address,address,address,uint256[],uint256[])") && topics.len() == 4 {
            // data: offset ids, offset amounts, then arrays.
            let read_arr = |off_word: usize| -> Option<Vec<BigUint>> {
                let off = usize::try_from(word_uint(&data, off_word)?.to_u64_digits().first().copied().unwrap_or(0))
                    .ok()?
                    / 32;
                let n = usize::try_from(word_uint(&data, off)?.to_u64_digits().first().copied().unwrap_or(0)).ok()?;
                if n > 4096 {
                    return None;
                }
                (0..n).map(|i| word_uint(&data, off + 1 + i)).collect()
            };
            let (from, to) = (addr_topic(&topics[2])?, addr_topic(&topics[3])?);
            if let (Some(ids), Some(amts)) = (read_arr(0), read_arr(1)) {
                for (id, amt) in ids.into_iter().zip(amts) {
                    self.mv(
                        &from,
                        &to,
                        Asset { token: addr.clone(), standard: "erc1155".into(), token_id: Some(id.to_str_radix(10)) },
                        amt,
                    );
                }
            }
        } else if *t0 == topic("Approval(address,address,uint256)") && topics.len() == 3 {
            self.approvals.push(ApprovalEffect {
                token: addr.clone(),
                owner: addr_topic(&topics[1])?,
                spender: addr_topic(&topics[2])?,
                amount: word_uint(&data, 0).unwrap_or_default().to_str_radix(10),
                kind: "erc20".into(),
            });
        } else if *t0 == topic("Approval(address,address,uint256)") && topics.len() == 4 {
            self.approvals.push(ApprovalEffect {
                token: addr.clone(),
                owner: addr_topic(&topics[1])?,
                spender: addr_topic(&topics[2])?,
                amount: BigUint::from_bytes_be(&unhex(&topics[3])?).to_str_radix(10),
                kind: "erc721".into(),
            });
        } else if *t0 == topic("ApprovalForAll(address,address,bool)") && topics.len() == 3 {
            let on = word_uint(&data, 0).is_some_and(|v| !v.is_zero());
            self.approvals.push(ApprovalEffect {
                token: addr.clone(),
                owner: addr_topic(&topics[1])?,
                spender: addr_topic(&topics[2])?,
                amount: if on { "all".into() } else { "revoked".into() },
                kind: "operator".into(),
            });
        } else {
            for (sig, what) in [
                ("OwnershipTransferred(address,address)", "ownership transferred"),
                ("Upgraded(address)", "proxy upgraded"),
                ("AdminChanged(address,address)", "proxy admin changed"),
                ("BeaconUpgraded(address)", "beacon upgraded"),
                ("AddedOwner(address)", "Safe owner added"),
                ("RemovedOwner(address)", "Safe owner removed"),
                ("ChangedThreshold(uint256)", "Safe threshold changed"),
                ("EnabledModule(address)", "Safe module enabled"),
                ("ChangedGuard(address)", "Safe guard changed"),
                ("ChangedFallbackHandler(address)", "Safe fallback handler changed"),
                ("RoleGranted(bytes32,address,address)", "role granted"),
            ] {
                if *t0 == topic(sig) {
                    self.privileged.push(format!("{what} at {addr}"));
                }
            }
        }
        Ok(())
    }

    fn finish(self, success: bool, source: &str, revert_reason: Option<String>, gas_used: Option<String>) -> Effects {
        Effects {
            success,
            source: source.into(),
            revert_reason,
            gas_used,
            deltas: self
                .deltas
                .into_iter()
                .filter(|(_, d)| !d.is_zero())
                .map(|((holder, asset), d)| Delta { holder, asset, delta: d.to_str_radix(10) })
                .collect(),
            approvals: self.approvals,
            privileged: self.privileged,
            log_count: self.logs,
        }
    }
}

/// Decodes `Error(string)` / `Panic(uint256)` revert data.
pub fn revert_reason(data: &[u8]) -> Option<String> {
    if data.len() >= 4 && data[..4] == [0x08, 0xc3, 0x79, 0xa0] {
        let f = crate::abi::Function::parse("Error(string m)").ok()?;
        if let Ok(v) = crate::abi::decode_params(&f.inputs, &data[4..]) {
            if let crate::abi::Token::String(s) = &v[0].1 {
                return Some(s.clone());
            }
        }
    }
    if data.len() == 36 && data[..4] == [0x4e, 0x48, 0x7b, 0x71] {
        return Some(format!("panic 0x{:02x}", data[35]));
    }
    if data.is_empty() { None } else { Some(format!("custom error {}", hex0x(&data[..data.len().min(4)]))) }
}

/// Analyzes an `eth_simulateV1` result (array of blocks) for the first call.
pub fn analyze_simulate_v1(result: &Value) -> Result<Effects, String> {
    let call = result.pointer("/0/calls/0").ok_or("eth_simulateV1 result has no calls")?;
    let ok = match call.get("status") {
        Some(Value::String(s)) => parse_uint(s).map(|u| u == BigUint::from(1u8)).unwrap_or(false),
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        _ => false,
    };
    let mut acc = Acc::default();
    let reason = if ok {
        for l in call.get("logs").and_then(Value::as_array).into_iter().flatten() {
            acc.log(l)?;
        }
        None
    } else {
        let rd = unhex(call.get("returnData").and_then(Value::as_str).unwrap_or("0x")).unwrap_or_default();
        revert_reason(&rd)
            .or_else(|| call.pointer("/error/message").and_then(Value::as_str).map(String::from))
            .or(Some("reverted".into()))
    };
    let gas = call.get("gasUsed").and_then(Value::as_str).and_then(|g| parse_uint(g).ok()).map(|g| g.to_str_radix(10));
    Ok(acc.finish(ok, "eth_simulateV1", reason, gas))
}

/// Analyzes a `debug_traceCall` callTracer (withLog) frame tree.
pub fn analyze_call_trace(frame: &Value) -> Result<Effects, String> {
    let mut acc = Acc::default();
    let ok = frame.get("error").is_none();
    fn walk(f: &Value, acc: &mut Acc, depth: usize) -> Result<(), String> {
        if depth > 1024 || f.get("error").is_some() {
            return Ok(()); // reverted frames have no effects
        }
        let ty = f.get("type").and_then(Value::as_str).unwrap_or("CALL").to_uppercase();
        if ty == "DELEGATECALL" && depth > 0 {
            acc.privileged.push(format!(
                "delegatecall from {} into {}",
                f.get("from").and_then(Value::as_str).unwrap_or("?"),
                f.get("to").and_then(Value::as_str).unwrap_or("?")
            ));
        }
        if ty == "SELFDESTRUCT" {
            acc.privileged.push(format!("selfdestruct of {}", f.get("from").and_then(Value::as_str).unwrap_or("?")));
        }
        if ty != "DELEGATECALL" && ty != "STATICCALL" {
            if let Some(v) =
                f.get("value").and_then(Value::as_str).and_then(|v| parse_uint(v).ok()).filter(|v| !v.is_zero())
            {
                let from = norm_addr(f.get("from").and_then(Value::as_str).unwrap_or_default())?;
                let to = norm_addr(f.get("to").and_then(Value::as_str).unwrap_or_default())?;
                acc.mv(&from, &to, Asset { token: NATIVE.into(), standard: "native".into(), token_id: None }, v);
            }
        }
        // callTracer emits a frame's logs at its level; child frames carry their own.
        for l in f.get("logs").and_then(Value::as_array).into_iter().flatten() {
            acc.log(l)?;
        }
        for c in f.get("calls").and_then(Value::as_array).into_iter().flatten() {
            walk(c, acc, depth + 1)?;
        }
        Ok(())
    }
    let reason = if ok {
        walk(frame, &mut acc, 0)?;
        None
    } else {
        let out = unhex(frame.get("output").and_then(Value::as_str).unwrap_or("0x")).unwrap_or_default();
        revert_reason(&out)
            .or_else(|| frame.get("revertReason").and_then(Value::as_str).map(String::from))
            .or_else(|| frame.get("error").and_then(Value::as_str).map(String::from))
    };
    let gas = frame.get("gasUsed").and_then(Value::as_str).and_then(|g| parse_uint(g).ok()).map(|g| g.to_str_radix(10));
    Ok(acc.finish(ok, "debug_traceCall", reason, gas))
}

/// Analyzes either response shape.
pub fn analyze(method: &str, result: &Value) -> Result<Effects, String> {
    match method {
        "eth_simulateV1" => analyze_simulate_v1(result),
        "debug_traceCall" => analyze_call_trace(result),
        m => Err(format!("unsupported simulation method {m}")),
    }
}

/// Runs the plan with a synchronous RPC function, falling back when eth_simulateV1 is unavailable.
pub fn simulate_with<F>(tx: &Tx, block: &str, mut rpc: F) -> Result<Effects, String>
where
    F: FnMut(&str, &[Value]) -> Result<Value, String>,
{
    let p = plan(tx, block);
    let params = |k: &str| p[k]["params"].as_array().cloned().unwrap_or_default();
    match rpc("eth_simulateV1", &params("primary")) {
        Ok(r) => analyze_simulate_v1(&r),
        Err(e1) => match rpc("debug_traceCall", &params("fallback")) {
            Ok(r) => analyze_call_trace(&r),
            Err(e2) => Err(format!("simulation unavailable: eth_simulateV1: {e1}; debug_traceCall: {e2}")),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(a: &str) -> String {
        format!("0x000000000000000000000000{}", &a[2..])
    }
    const A: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const TOK: &str = "0x1010101010101010101010101010101010101010";

    #[test]
    fn simulate_v1_transfers_and_approvals() {
        let res = json!([{"calls": [{"status": "0x1", "gasUsed": "0x5208", "returnData": "0x", "logs": [
            {"address": TOK, "topics": [topic("Transfer(address,address,uint256)"), t(A), t(B)], "data": format!("0x{:064x}", 500)},
            {"address": NATIVE, "topics": [topic("Transfer(address,address,uint256)"), t(A), t(B)], "data": format!("0x{:064x}", 7)},
            {"address": TOK, "topics": [topic("Approval(address,address,uint256)"), t(A), t(B)], "data": format!("0x{}", "f".repeat(64))},
            {"address": TOK, "topics": [topic("OwnershipTransferred(address,address)"), t(A), t(B)], "data": "0x"}
        ]}]}]);
        let e = analyze_simulate_v1(&res).unwrap();
        assert!(e.success);
        assert_eq!(e.delta_of(A, TOK), BigInt::from(-500));
        assert_eq!(e.delta_of(B, NATIVE), BigInt::from(7));
        assert_eq!(e.outflows(A).len(), 2);
        assert_eq!(e.approvals[0].spender, B);
        assert_eq!(e.privileged.len(), 1);
        assert_eq!(e.gas_used.as_deref(), Some("21000"));
    }

    #[test]
    fn trace_skips_reverted_frames_and_decodes_reason() {
        let tr = json!({"type": "CALL", "from": A, "to": B, "value": "0x10", "calls": [
            {"type": "CALL", "from": B, "to": A, "value": "0x5", "error": "execution reverted"},
            {"type": "DELEGATECALL", "from": B, "to": TOK}
        ]});
        let e = analyze_call_trace(&tr).unwrap();
        assert_eq!(e.delta_of(A, NATIVE), BigInt::from(-16));
        assert!(e.privileged[0].contains("delegatecall"));

        // Error("nope")
        let out = "0x08c379a0000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000046e6f706500000000000000000000000000000000000000000000000000000000";
        let e = analyze_call_trace(
            &json!({"type": "CALL", "from": A, "to": B, "error": "execution reverted", "output": out}),
        )
        .unwrap();
        assert!(!e.success);
        assert_eq!(e.revert_reason.as_deref(), Some("nope"));
    }
}
