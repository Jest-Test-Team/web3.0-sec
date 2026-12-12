//! Proxy resolution as a pure state machine.
//!
//! The resolver never performs I/O. [`step`] inspects the state, and either returns the JSON-RPC
//! requests it still needs (the host executes them, generic `eth_getCode` / `eth_getStorageAt` /
//! `eth_call`, and records each result under the request id) or the finished [`Resolution`].
//! The same logic therefore runs natively, in WASM under Go (wazero) and in Node.
//!
//! Detected patterns: EIP-1967 (implementation, admin, beacon), EIP-1822 (UUPS `PROXIABLE`),
//! OpenZeppelin legacy (`org.zeppelinos.proxy.implementation`), EIP-1167 minimal proxies,
//! EIP-7702 delegation designators, and Safe proxies (singleton in slot 0). Nested proxies are
//! followed up to [`MAX_DEPTH`] levels.

use crate::util::{hex0x, keccak, norm_addr, unhex};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub const MAX_DEPTH: usize = 4;

pub const SLOT_1967_IMPL: &str = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
pub const SLOT_1967_ADMIN: &str = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
pub const SLOT_1967_BEACON: &str = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
pub const SLOT_1822: &str = "0xc5f16f0fcc639fa48a6947836d9850f504798523bf8c9a3a87d5876cf622bcf7";
pub const SLOT_OZ_LEGACY: &str = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
pub const SLOT_ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// `implementation()` selector, called on beacons.
pub const SEL_IMPLEMENTATION: &str = "0x5c60da1b";
/// `masterCopy()` selector present in Safe proxy runtime code.
const SAFE_MASTERCOPY: [u8; 4] = [0xa6, 0x19, 0x48, 0x6e];

/// A JSON-RPC request the host must run. `id` keys the result in [`State::results`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RpcRequest {
    pub id: String,
    pub method: String,
    pub params: Vec<Value>,
}

/// Resolver state. Hosts create it with `address` (and optionally `block`), then add results.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct State {
    pub address: String,
    #[serde(default = "latest")]
    pub block: String,
    /// Request id -> raw JSON-RPC result (hex string). Errors may be recorded as `{"error": ...}`.
    #[serde(default)]
    pub results: Map<String, Value>,
}

fn latest() -> String {
    "latest".into()
}

/// One hop of a proxy chain.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Hop {
    pub address: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub implementation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub beacon: Option<String>,
    pub code_size: usize,
    pub code_hash: String,
}

/// Final result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Resolution {
    pub address: String,
    pub is_proxy: bool,
    /// Address whose code actually executes (the end of the chain).
    pub implementation: String,
    pub chain: Vec<Hop>,
    pub warnings: Vec<String>,
}

/// Either more requests or the answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum Step {
    Need { requests: Vec<RpcRequest> },
    Done { resolution: Resolution },
}

fn word_addr(v: &Value) -> Result<Option<String>, String> {
    let s = v.as_str().ok_or("storage result must be a hex string")?;
    // Nodes may return minimal quantities ("0x0") rather than full words.
    let b = crate::util::parse_uint(s)?.to_bytes_be();
    if b.len() > 32 {
        return Err("storage word longer than 32 bytes".into());
    }
    let mut w = [0u8; 32];
    w[32 - b.len()..].copy_from_slice(&b);
    if w.iter().all(|x| *x == 0) {
        return Ok(None);
    }
    // Only the low 20 bytes are an address; higher bytes set means it is not an address slot.
    if w[..12].iter().any(|x| *x != 0) {
        return Ok(None);
    }
    Ok(Some(hex0x(&w[12..])))
}

fn requests_for(addr: &str, block: &str) -> Vec<RpcRequest> {
    let mut r = vec![RpcRequest {
        id: format!("code:{addr}"),
        method: "eth_getCode".into(),
        params: vec![json!(addr), json!(block)],
    }];
    for (name, slot) in [
        ("impl", SLOT_1967_IMPL),
        ("admin", SLOT_1967_ADMIN),
        ("beacon", SLOT_1967_BEACON),
        ("1822", SLOT_1822),
        ("ozlegacy", SLOT_OZ_LEGACY),
        ("slot0", SLOT_ZERO),
    ] {
        r.push(RpcRequest {
            id: format!("{name}:{addr}"),
            method: "eth_getStorageAt".into(),
            params: vec![json!(addr), json!(slot), json!(block)],
        });
    }
    r
}

/// Recognizes code-embedded delegation (EIP-1167 clones, EIP-7702 designators).
pub fn code_delegate(code: &[u8]) -> Option<(&'static str, String)> {
    if code.len() == 23 && code[..3] == [0xef, 0x01, 0x00] {
        return Some(("eip7702", hex0x(&code[3..])));
    }
    const PRE: [u8; 10] = [0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
    const POST: [u8; 15] = [0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3];
    if code.len() == 45 && code[..10] == PRE && code[30..] == POST {
        return Some(("eip1167", hex0x(&code[10..30])));
    }
    None
}

/// Advances the resolver.
pub fn step(state: &State) -> Result<Step, String> {
    let root = norm_addr(&state.address)?;
    let mut chain: Vec<Hop> = Vec::new();
    let mut warnings = Vec::new();
    let mut cur = root.clone();
    let get = |id: &str| -> Option<&Value> { state.results.get(id) };
    for _ in 0..=MAX_DEPTH {
        if chain.iter().any(|h| h.address == cur) {
            warnings.push(format!("proxy loop at {cur}"));
            break;
        }
        let reqs = requests_for(&cur, &state.block);
        let missing: Vec<RpcRequest> = reqs.iter().filter(|r| get(&r.id).is_none()).cloned().collect();
        if !missing.is_empty() {
            return Ok(Step::Need { requests: missing });
        }
        for r in &reqs {
            if let Some(e) = get(&r.id).and_then(|v| v.get("error")) {
                return Err(format!("{} failed: {e}", r.id));
            }
        }
        let code =
            unhex(get(&format!("code:{cur}")).and_then(Value::as_str).ok_or("eth_getCode result must be a string")?)?;
        let slot = |name: &str| word_addr(get(&format!("{name}:{cur}")).unwrap_or(&Value::Null));
        let mut hop = Hop {
            address: cur.clone(),
            kind: "none".into(),
            implementation: None,
            admin: None,
            beacon: None,
            code_size: code.len(),
            code_hash: hex0x(&keccak(&code)),
        };
        if code.is_empty() {
            if chain.is_empty() {
                hop.kind = "eoa".into();
            } else {
                warnings.push(format!("implementation {cur} has no code"));
            }
            chain.push(hop);
            break;
        }
        hop.admin = slot("admin")?;
        if let Some((kind, target)) = code_delegate(&code) {
            hop.kind = kind.into();
            hop.implementation = Some(target);
        } else if let Some(i) = slot("impl")? {
            hop.kind = "eip1967".into();
            hop.implementation = Some(i);
        } else if let Some(b) = slot("beacon")? {
            hop.kind = "eip1967-beacon".into();
            hop.beacon = Some(b.clone());
            let id = format!("beacon-impl:{b}");
            match get(&id) {
                None => {
                    return Ok(Step::Need {
                        requests: vec![RpcRequest {
                            id,
                            method: "eth_call".into(),
                            params: vec![json!({"to": b, "data": SEL_IMPLEMENTATION}), json!(state.block)],
                        }],
                    });
                }
                Some(v) if v.get("error").is_some() => warnings.push(format!("beacon {b} implementation() failed")),
                Some(v) => hop.implementation = word_addr(v)?,
            }
        } else if let Some(i) = slot("1822")? {
            hop.kind = "eip1822".into();
            hop.implementation = Some(i);
        } else if let Some(i) = slot("ozlegacy")? {
            hop.kind = "oz-legacy".into();
            hop.implementation = Some(i);
        } else if code.windows(4).any(|w| w == SAFE_MASTERCOPY) && code.len() < 1024 {
            if let Some(i) = slot("slot0")? {
                hop.kind = "safe".into();
                hop.implementation = Some(i);
            }
        }
        let next = hop.implementation.clone();
        chain.push(hop);
        match next {
            Some(n) => cur = n,
            None => break,
        }
    }
    if chain.len() > MAX_DEPTH {
        warnings.push(format!("proxy chain deeper than {MAX_DEPTH}; stopped"));
    }
    let implementation = chain.last().map(|h| h.address.clone()).unwrap_or(root.clone());
    let is_proxy = chain.len() > 1;
    Ok(Step::Done { resolution: Resolution { address: root, is_proxy, implementation, chain, warnings } })
}

/// Drives the state machine with a synchronous RPC function. Bounded number of rounds.
pub fn resolve_with<F>(address: &str, block: &str, mut rpc: F) -> Result<Resolution, String>
where
    F: FnMut(&str, &[Value]) -> Result<Value, String>,
{
    let mut st = State { address: address.into(), block: block.into(), results: Map::new() };
    for _ in 0..(MAX_DEPTH + 2) * 2 {
        match step(&st)? {
            Step::Done { resolution } => return Ok(resolution),
            Step::Need { requests } => {
                for r in requests {
                    let v = match rpc(&r.method, &r.params) {
                        Ok(v) => v,
                        Err(e) if r.method == "eth_call" => json!({"error": e}),
                        Err(e) => return Err(e),
                    };
                    st.results.insert(r.id, v);
                }
            }
        }
    }
    Err("proxy resolution did not converge".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn fake(
        code: HashMap<String, String>,
        storage: HashMap<(String, String), String>,
        calls: HashMap<String, String>,
    ) -> impl FnMut(&str, &[Value]) -> Result<Value, String> {
        move |m, p| {
            let a = p[0].as_str().map(|s| s.to_lowercase()).unwrap_or_default();
            Ok(match m {
                "eth_getCode" => json!(code.get(&a).cloned().unwrap_or("0x".into())),
                "eth_getStorageAt" => {
                    json!(storage.get(&(a, p[1].as_str().unwrap().to_string())).cloned().unwrap_or("0x0".into()))
                }
                "eth_call" => json!(calls.get(&p[0]["to"].as_str().unwrap().to_lowercase()).cloned().ok_or("revert")?),
                _ => return Err("unexpected".into()),
            })
        }
    }

    const P: &str = "0x1111111111111111111111111111111111111111";
    const I: &str = "0x2222222222222222222222222222222222222222";
    const B: &str = "0x3333333333333333333333333333333333333333";

    fn word(a: &str) -> String {
        format!("0x000000000000000000000000{}", &a[2..])
    }

    #[test]
    fn eip1967_and_beacon() {
        let code: HashMap<_, _> =
            [(P.into(), "0x6080".into()), (I.into(), "0x6001".into()), (B.into(), "0x6002".into())].into();
        let st: HashMap<_, _> = [((P.into(), SLOT_1967_IMPL.into()), word(I))].into();
        let r = resolve_with(P, "latest", fake(code.clone(), st, HashMap::new())).unwrap();
        assert!(r.is_proxy);
        assert_eq!(r.implementation, I);
        assert_eq!(r.chain[0].kind, "eip1967");

        let st: HashMap<_, _> = [((P.into(), SLOT_1967_BEACON.into()), word(B))].into();
        let calls: HashMap<_, _> = [(B.into(), word(I))].into();
        let r = resolve_with(P, "latest", fake(code, st, calls)).unwrap();
        assert_eq!(r.chain[0].kind, "eip1967-beacon");
        assert_eq!(r.chain[0].beacon.as_deref(), Some(B));
        assert_eq!(r.implementation, I);
    }

    #[test]
    fn clones_eoa_and_loops() {
        let clone = format!("0x363d3d373d3d3d363d73{}5af43d82803e903d91602b57fd5bf3", &I[2..]);
        let code: HashMap<_, _> = [(P.into(), clone), (I.into(), "0x6001".into())].into();
        let r = resolve_with(P, "latest", fake(code, HashMap::new(), HashMap::new())).unwrap();
        assert_eq!(r.chain[0].kind, "eip1167");
        assert_eq!(r.implementation, I);

        let r = resolve_with(P, "latest", fake(HashMap::new(), HashMap::new(), HashMap::new())).unwrap();
        assert!(!r.is_proxy);
        assert_eq!(r.chain[0].kind, "eoa");

        // P -> I -> P loop.
        let code: HashMap<_, _> = [(P.into(), "0x60".into()), (I.into(), "0x61".into())].into();
        let st: HashMap<_, _> =
            [((P.into(), SLOT_1967_IMPL.into()), word(I)), ((I.into(), SLOT_1967_IMPL.into()), word(P))].into();
        let r = resolve_with(P, "latest", fake(code, st, HashMap::new())).unwrap();
        assert!(r.warnings.iter().any(|w| w.contains("loop")));
    }

    #[test]
    fn eip7702_designator() {
        let code: HashMap<_, _> = [(P.into(), format!("0xef0100{}", &I[2..])), (I.into(), "0x6001".into())].into();
        let r = resolve_with(P, "latest", fake(code, HashMap::new(), HashMap::new())).unwrap();
        assert_eq!(r.chain[0].kind, "eip7702");
    }
}
