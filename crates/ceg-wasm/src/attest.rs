//! `attest.*` operations (N8 Wallet Runtime Attestation): the verifier shared by the Rust
//! `ceg-attest` binary and the Go `runtime-attestation` agent / `ceg attest verify`.

use ceg_attest::{Evidence, Policy, extend, verify};
use ceg_wasm_abi::{Registry, err};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyInput {
    evidence: Evidence,
    /// Hex.
    nonce: String,
    #[serde(default)]
    policy: Policy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ParseInput {
    attest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayInput {
    event_log: Vec<ceg_attest::Event>,
}

pub fn ops(r: Registry) -> Registry {
    r.op("attest.verify", |i: VerifyInput| {
        let n = hex::decode(i.nonce.trim_start_matches("0x")).map_err(|e| err("invalid_input", e))?;
        Ok(verify(&i.evidence, &n, &i.policy))
    })
    .op("attest.parse_quote", |i: ParseInput| {
        let b = hex::decode(i.attest.trim_start_matches("0x")).map_err(|e| err("invalid_input", e))?;
        ceg_attest::parse_attest(&b).map_err(|e| err("invalid_input", e))
    })
    .op("attest.replay", |i: ReplayInput| {
        let mut pcrs = std::collections::BTreeMap::<String, [u8; 32]>::new();
        for e in &i.event_log {
            let d = hex::decode(e.digest.trim_start_matches("0x")).map_err(|x| err("invalid_input", x))?;
            if d.len() != 32 {
                return Err(err("invalid_input", format!("{}: digest is not SHA-256", e.name)));
            }
            let cur = pcrs.entry(e.pcr.to_string()).or_insert([0; 32]);
            *cur = extend(cur, &d);
        }
        Ok(pcrs.into_iter().map(|(k, v)| (k, hex::encode(v))).collect::<std::collections::BTreeMap<_, _>>())
    })
}
