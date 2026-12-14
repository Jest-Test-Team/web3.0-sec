//! `forensic.*` operations (N7 Forensic Parser Security). Input bytes travel as hex. A rejected
//! input is a normal result (`{"valid": false, "error": {code, offset, message}}`), not an ABI
//! error, because a rejection is itself a forensic finding.

use ceg_forensic::{Limits, ParseError, abi, btc, decode_hex, evm_tx, rlp};
use ceg_types::AbiError;
use ceg_wasm_abi::{Registry, err};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    hex: String,
    #[serde(default)]
    limits: Option<Limits>,
    #[serde(default)]
    sig: Option<String>,
    #[serde(default)]
    network: Option<String>,
}

fn outcome(r: Result<Value, ParseError>) -> Value {
    match r {
        Ok(v) => json!({"valid": true, "result": v}),
        Err(e) => json!({"valid": false, "error": e}),
    }
}

fn run(i: Input, f: impl Fn(&[u8], &Limits, &Input) -> Result<Value, ParseError>) -> Result<Value, AbiError> {
    let l = i.limits.unwrap_or_default();
    Ok(outcome(decode_hex(&i.hex).and_then(|b| f(&b, &l, &i))))
}

pub fn ops(r: Registry) -> Registry {
    r.op("forensic.rlp", |i: Input| run(i, |b, l, _| rlp::decode_json(b, l)))
        .op("forensic.evm_tx", |i: Input| run(i, |b, l, _| evm_tx::parse(b, l)))
        .op("forensic.btc_tx", |i: Input| {
            let net = btc::network(i.network.as_deref().unwrap_or("mainnet"))
                .ok_or_else(|| err("invalid_input", "unknown network"))?;
            run(i, move |b, l, _| btc::parse(b, l, &net))
        })
        .op("forensic.abi", |i: Input| {
            if i.sig.is_none() {
                return Err(err("invalid_input", "sig is required"));
            }
            run(i, |b, l, i| abi::decode(i.sig.as_deref().unwrap_or_default(), b, l))
        })
}
