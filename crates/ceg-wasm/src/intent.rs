//! `intent.*` operations (H2 Transaction Intent Verifier). All I/O-free: proxy resolution is a
//! state machine the host drives with plain JSON-RPC, and simulation results are analyzed here.

use ceg_intent::abi::{decode_call, parse_abi};
use ceg_intent::binding::{self, SignedApproval};
use ceg_intent::eip712::TypedData;
use ceg_intent::erc7730::{self, ClearSign, Registry, Subject};
use ceg_intent::intent::{Intent, Payload, Request};
use ceg_intent::{proxy, simulate};
use ceg_signing::{KeyFile, TrustStore, VerifyPolicy};
use ceg_types::AbiError;
use ceg_wasm_abi::{Registry as Ops, err};
use serde::Deserialize;
use serde_json::{Value, json};

fn inv(e: impl std::fmt::Display) -> AbiError {
    err("invalid_input", e)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decode {
    data: String,
    #[serde(default = "zero_addr")]
    to: String,
    #[serde(default)]
    abi: Option<Value>,
}

fn zero_addr() -> String {
    "0x0000000000000000000000000000000000000000".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Render {
    payload: Value,
    descriptors: Vec<Value>,
    #[serde(default)]
    abi: Option<Value>,
    #[serde(default)]
    registry: Registry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scaffold {
    chain_id: u64,
    address: String,
    abi: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimPlan {
    tx: ceg_intent::tx::Tx,
    #[serde(default = "latest")]
    block: String,
}

fn latest() -> String {
    "latest".into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SimAnalyze {
    method: String,
    result: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bind {
    request: Request,
    key: KeyFile,
    now: u64,
    #[serde(default = "ttl")]
    ttl: u64,
    #[serde(default)]
    acknowledged: Vec<String>,
    #[serde(default)]
    approver: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

fn ttl() -> u64 {
    300
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    approval: SignedApproval,
    payload: Value,
    #[serde(default)]
    intent: Option<Intent>,
    trust: TrustStore,
    #[serde(default)]
    policy: Option<VerifyPolicy>,
    now: u64,
}

fn render(r: Render) -> Result<ClearSign, String> {
    let first = r.descriptors.first().ok_or("descriptors must not be empty")?;
    match Payload::from_json(&r.payload)? {
        Payload::TypedData(v) => {
            let td = TypedData::from_json(&v)?;
            let s = Subject::Typed { data: &td };
            Ok(r.descriptors
                .iter()
                .map(|d| erc7730::render(d, &s, &r.registry))
                .find(|c| c.matched)
                .unwrap_or_else(|| erc7730::render(first, &s, &r.registry)))
        }
        Payload::Tx(tx) => {
            let abi = r.abi.as_ref().map(parse_abi).transpose()?.unwrap_or_default();
            let to = tx.to_addr()?.ok_or("tx has no to")?;
            let value = tx.value()?;
            let call = decode_call(&abi, &to, &tx.data_bytes()?)?;
            let s = Subject::Call {
                chain_id: tx.chain_id(),
                from: tx.from.as_deref(),
                to: &to,
                value: &value,
                call: &call,
            };
            Ok(r.descriptors
                .iter()
                .map(|d| erc7730::render(d, &s, &r.registry))
                .find(|c| c.matched)
                .unwrap_or_else(|| erc7730::render(first, &s, &r.registry)))
        }
    }
}

pub fn ops(r: Ops) -> Ops {
    r.op("intent.version", |_: Value| Ok::<_, AbiError>(json!({"version": ceg_intent::VERSION})))
        .op("intent.verify", |req: Request| ceg_intent::verify(&req).map_err(inv))
        .op("intent.hash_typed_data", |v: Value| TypedData::from_json(&v).and_then(|t| t.hash()).map_err(inv))
        .op("intent.payload_hash", |v: Value| Payload::from_json(&v).and_then(|p| p.hash()).map_err(inv))
        .op("intent.decode_calldata", |d: Decode| {
            let abi = d.abi.as_ref().map(parse_abi).transpose().map_err(inv)?.unwrap_or_default();
            let data = ceg_intent::util::unhex(&d.data).map_err(inv)?;
            decode_call(&abi, &d.to, &data).map_err(|e| err("decode_failed", e))
        })
        .op("intent.render", |r: Render| render(r).map_err(inv))
        .op("intent.lint", |d: Value| Ok::<_, AbiError>(erc7730::lint(&d)))
        .op("intent.scaffold", |s: Scaffold| {
            parse_abi(&s.abi).map(|f| erc7730::scaffold(s.chain_id, &s.address, &f)).map_err(inv)
        })
        .op("intent.proxy_step", |s: proxy::State| proxy::step(&s).map_err(inv))
        .op("intent.simulate_plan", |p: SimPlan| Ok::<_, AbiError>(simulate::plan(&p.tx, &p.block)))
        .op("intent.simulate_analyze", |a: SimAnalyze| simulate::analyze(&a.method, &a.result).map_err(inv))
        .op("intent.bind", |b: Bind| {
            let verdict = ceg_intent::verify(&b.request).map_err(inv)?;
            let rec =
                binding::record_for(&verdict, &b.request.intent, b.now, b.ttl, &b.acknowledged, b.approver, b.nonce)
                    .map_err(|e| err("not_approvable", e))?;
            let key = b.key.signing_key().map_err(inv)?;
            binding::sign(&rec, &key).map_err(inv)
        })
        .op("intent.check_binding", |c: Check| {
            binding::check(&c.approval, &c.payload, c.intent.as_ref(), &c.trust, &c.policy.unwrap_or_default(), c.now)
                .map_err(inv)
        })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn call(op: &str, v: Value) -> Value {
        let out = crate::registry().dispatch(op, v.to_string().as_bytes());
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn typed_data_and_proxy_step() {
        let mail = json!({
            "types": {"EIP712Domain": [{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
                "Person": [{"name":"name","type":"string"},{"name":"wallet","type":"address"}],
                "Mail": [{"name":"from","type":"Person"},{"name":"to","type":"Person"},{"name":"contents","type":"string"}]},
            "primaryType": "Mail",
            "domain": {"name":"Ether Mail","version":"1","chainId":1,"verifyingContract":"0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
            "message": {"from":{"name":"Cow","wallet":"0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},"to":{"name":"Bob","wallet":"0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},"contents":"Hello, Bob!"}
        });
        let h = call("intent.hash_typed_data", mail);
        assert_eq!(h["ok"]["digest"], "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
        let s = call("intent.proxy_step", json!({"address": "0x1111111111111111111111111111111111111111"}));
        assert_eq!(s["ok"]["status"], "need");
        assert_eq!(s["ok"]["requests"].as_array().unwrap().len(), 7);
        let bad = call("intent.decode_calldata", json!({"data": "0xdeadbeef"}));
        assert_eq!(bad["err"]["code"], "decode_failed");
    }
}
