//! `evidence.*` operations (N1): build, sign, verify, digest and export evidence bundles, plus
//! low-level trie and header helpers. JSON-RPC collection happens in the host (Go/TS), which
//! passes raw node responses here so all consensus encoding lives in one Rust implementation.

use base64::Engine as _;
use ceg_evidence::build::{BundleBuilder, append_custody, sign_bundle};
use ceg_evidence::bundle::*;
use ceg_evidence::{case_uco, eth, keccak256, trie};
use ceg_evidence_verifier::{Anchor, VerifyOptions};
use ceg_signing::{KeyFile, TrustStore, VerifyPolicy};
use ceg_types::{AbiError, SourceProvenance};
use ceg_wasm_abi::{Registry, err};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

fn bad(e: impl std::fmt::Display) -> AbiError {
    err("invalid_input", e)
}

#[derive(Deserialize)]
struct BlockIn {
    chain: String,
    chain_id: u64,
    /// `eth_getBlockByHash(hash, false)` result.
    block: Value,
    #[serde(default)]
    head: Option<u64>,
    #[serde(default)]
    safe: Option<u64>,
    #[serde(default)]
    finalized: Option<u64>,
    #[serde(default)]
    provenance: Vec<SourceProvenance>,
}

#[derive(Deserialize)]
struct TxIn {
    chain: String,
    chain_id: u64,
    block_hash: String,
    tx_hash: String,
    /// All raw transactions of the block in order (`eth_getRawTransactionByHash`).
    raw_txs: Vec<String>,
    /// All receipts of the block (`eth_getBlockReceipts`).
    receipts: Vec<Value>,
    #[serde(default)]
    provenance: Vec<SourceProvenance>,
}

#[derive(Deserialize)]
struct AccountIn {
    chain: String,
    chain_id: u64,
    block_hash: String,
    /// `eth_getProof` result.
    proof: Value,
    #[serde(default)]
    provenance: Vec<SourceProvenance>,
}

#[derive(Deserialize)]
struct IntelIn {
    op: String,
    data: Value,
    #[serde(default)]
    provenance: Vec<SourceProvenance>,
}

#[derive(Deserialize)]
struct FileIn {
    name: String,
    media_type: String,
    /// base64 (standard) content.
    content: String,
    #[serde(default)]
    uri: Option<String>,
}

#[derive(Deserialize)]
struct AssertIn {
    statement: String,
    basis: Basis,
    confidence: f64,
    supports: Vec<String>,
    #[serde(default)]
    method: Option<String>,
}

#[derive(Deserialize)]
struct BuildIn {
    id: String,
    case: CaseInfo,
    /// RFC 3339 time supplied by the host (WASM has no clock).
    at: String,
    actor: String,
    #[serde(default)]
    tool: Option<ToolInfo>,
    #[serde(default)]
    blocks: Vec<BlockIn>,
    #[serde(default)]
    transactions: Vec<TxIn>,
    #[serde(default)]
    accounts: Vec<AccountIn>,
    #[serde(default)]
    intel: Vec<IntelIn>,
    #[serde(default)]
    files: Vec<FileIn>,
    #[serde(default)]
    assertions: Vec<AssertIn>,
    #[serde(default)]
    collected_note: Option<String>,
}

#[derive(Deserialize)]
struct SignIn {
    bundle: EvidenceBundle,
    key: KeyFile,
    actor: String,
    at: String,
}

#[derive(Deserialize)]
struct CustodyIn {
    bundle: EvidenceBundle,
    actor: String,
    action: CustodyAction,
    at: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    key: Option<KeyFile>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct VerifyIn {
    bundle: Value,
    anchors: Vec<Anchor>,
    trust: Option<TrustStore>,
    /// Public key files added to the trust store.
    trust_keys: Vec<KeyFile>,
    policy: Option<VerifyPolicy>,
    /// base64 DER (or PEM text) TSA certificates.
    tsa_certs: Vec<String>,
    /// name -> base64 content.
    files: BTreeMap<String, String>,
    require_anchor: bool,
    require_signature: bool,
    require_timestamp: bool,
}

#[derive(Deserialize)]
struct TrieIn {
    root: String,
    key: String,
    proof: Vec<String>,
}

fn b64d(s: &str) -> Result<Vec<u8>, AbiError> {
    base64::engine::general_purpose::STANDARD.decode(s).map_err(bad)
}

fn build(i: BuildIn) -> Result<EvidenceBundle, AbiError> {
    let mut b = BundleBuilder::new(&i.id, i.case, &i.at, i.tool.unwrap_or_else(ToolInfo::this_crate), &i.actor);
    b.custody(CustodyAction::Collected, &i.at, i.collected_note.as_deref()).map_err(bad)?;
    for blk in i.blocks {
        let n = eth::qty_u64(blk.block["number"].as_str().ok_or_else(|| bad("block has no number"))?).map_err(bad)?;
        let fin = Finality::classify(n, blk.head, blk.safe, blk.finalized, &i.at);
        b.add_block(&blk.chain, blk.chain_id, &blk.block, fin, blk.provenance, &i.at).map_err(bad)?;
    }
    for t in i.transactions {
        b.add_transaction(
            &t.chain,
            t.chain_id,
            &t.block_hash,
            &t.raw_txs,
            &t.receipts,
            &t.tx_hash,
            t.provenance,
            &i.at,
        )
        .map_err(bad)?;
    }
    for a in i.accounts {
        b.add_account(&a.chain, a.chain_id, &a.block_hash, &a.proof, a.provenance, &i.at).map_err(bad)?;
    }
    for x in i.intel {
        b.add_intel(&x.op, x.data, x.provenance, &i.at).map_err(bad)?;
    }
    for f in i.files {
        b.add_file(&f.name, &f.media_type, &b64d(&f.content)?, f.uri, &i.at).map_err(bad)?;
    }
    for a in i.assertions {
        let s: Vec<&str> = a.supports.iter().map(String::as_str).collect();
        b.assert(&a.statement, a.basis, a.confidence, &s, a.method.as_deref()).map_err(bad)?;
    }
    b.seal(&i.at).map_err(bad)
}

fn verify(i: VerifyIn) -> Result<ceg_evidence_verifier::Report, AbiError> {
    let mut trust = i.trust;
    for k in &i.trust_keys {
        trust.get_or_insert_with(TrustStore::new).add(k, &k.kid).map_err(bad)?;
    }
    let opts = VerifyOptions {
        anchors: i.anchors,
        trust,
        policy: i.policy.unwrap_or_default(),
        tsa_certs: i
            .tsa_certs
            .iter()
            .map(|c| {
                let bytes = if c.starts_with("-----BEGIN") { c.as_bytes().to_vec() } else { b64d(c)? };
                ceg_evidence_verifier::rfc3161::cert_der(&bytes).map_err(bad)
            })
            .collect::<Result<_, _>>()?,
        files: i.files.iter().map(|(k, v)| Ok((k.clone(), b64d(v)?))).collect::<Result<_, AbiError>>()?,
        require_anchor: i.require_anchor,
        require_signature: i.require_signature,
        require_timestamp: i.require_timestamp,
    };
    Ok(ceg_evidence_verifier::verify_json(&i.bundle.to_string(), &opts))
}

pub fn ops(r: Registry) -> Registry {
    r.op("evidence.build", build)
        .op("evidence.sign", |i: SignIn| {
            let mut b = i.bundle;
            let key = i.key.signing_key().map_err(bad)?;
            sign_bundle(&mut b, &key, &i.actor, &i.at).map_err(bad)?;
            Ok::<_, AbiError>(b)
        })
        .op("evidence.custody", |i: CustodyIn| {
            let mut b = i.bundle;
            let key = i.key.map(|k| k.signing_key()).transpose().map_err(bad)?;
            append_custody(&mut b, &i.actor, i.action, &i.at, i.note.as_deref(), key.as_ref()).map_err(bad)?;
            Ok::<_, AbiError>(b)
        })
        .op("evidence.verify", verify)
        .op("evidence.digest", |b: EvidenceBundle| b.compute_digest().map_err(bad))
        .op("evidence.export_case", |b: EvidenceBundle| Ok::<_, AbiError>(case_uco::export(&b)))
        .op("evidence.header", |block: Value| {
            let rlp = eth::header_rlp(&block).map_err(bad)?;
            Ok::<_, AbiError>(serde_json::json!({"hash": eth::to_hex(&keccak256(&rlp)), "rlp": eth::to_hex(&rlp)}))
        })
        .op("evidence.trie_verify", |i: TrieIn| {
            let root: [u8; 32] =
                eth::hex_bytes(&i.root).map_err(bad)?.try_into().map_err(|_| bad("root must be 32 bytes"))?;
            let proof = i.proof.iter().map(|p| eth::hex_bytes(p)).collect::<Result<Vec<_>, _>>().map_err(bad)?;
            let v = trie::verify_proof(&root, &eth::hex_bytes(&i.key).map_err(bad)?, &proof)
                .map_err(|e| err("invalid_proof", e))?;
            Ok::<_, AbiError>(v.map(|v| eth::to_hex(&v)))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ceg_evidence::testing::{sample_bundle, sample_key};
    use serde_json::json;

    fn call(op: &str, input: Value) -> Value {
        let out = crate::registry().dispatch(op, input.to_string().as_bytes());
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn build_sign_verify_roundtrip_through_abi() {
        let fx = ceg_evidence::fixture();
        let hash = fx["block"]["hash"].as_str().unwrap();
        let tx0 = fx["tx_hashes"][0].as_str().unwrap();
        let built = call(
            "evidence.build",
            json!({
                "id": "b1", "case": {"case_id": "C1", "title": "T"}, "at": "2026-12-01T00:00:00Z", "actor": "A",
                "blocks": [{"chain": "ethereum", "chain_id": 31337, "block": fx["block"], "finalized": 99999}],
                "transactions": [{"chain": "ethereum", "chain_id": 31337, "block_hash": hash, "tx_hash": tx0, "raw_txs": fx["raw_txs"], "receipts": fx["receipts"]}],
                "accounts": [{"chain": "ethereum", "chain_id": 31337, "block_hash": hash, "proof": fx["account_proof"]}],
                "assertions": [{"statement": "included", "basis": "fact", "confidence": 1.0, "supports": [format!("tx:{tx0}")]}],
            }),
        );
        let bundle = built["ok"].clone();
        assert!(bundle.is_object(), "{built}");
        let key = sample_key().to_key_file();
        let signed = call(
            "evidence.sign",
            json!({"bundle": bundle, "key": key, "actor": "A", "at": "2026-12-01T00:00:01Z"}),
        )["ok"]
            .clone();
        let report = call(
            "evidence.verify",
            json!({"bundle": signed, "anchors": [{"chain_id": 31337, "block_hash": hash}], "trust_keys": [key.public_only()], "require_anchor": true, "require_signature": true}),
        );
        assert_eq!(report["ok"]["valid"], true, "{report}");
        assert_eq!(report["ok"]["anchored"], true);
        assert_eq!(call("evidence.digest", signed.clone())["ok"], signed["digest"]);
        assert!(call("evidence.export_case", signed)["ok"]["@graph"].is_array());
    }

    #[test]
    fn errors_are_structured() {
        let fx = ceg_evidence::fixture();
        let mut block = fx["block"].clone();
        block["hash"] = json!(format!("0x{}", "00".repeat(32)));
        let out = call(
            "evidence.build",
            json!({"id": "x", "case": {"case_id": "c", "title": "t"}, "at": "t", "actor": "a", "blocks": [{"chain": "e", "chain_id": 1, "block": block}]}),
        );
        assert_eq!(out["err"]["code"], "invalid_input");
        let (b, _) = sample_bundle();
        let mut v = serde_json::to_value(&b).unwrap();
        v["case"]["title"] = json!("x");
        assert_eq!(call("evidence.verify", json!({"bundle": v}))["ok"]["valid"], false);
        let h = call("evidence.header", fx["block"].clone());
        assert_eq!(h["ok"]["hash"], fx["block"]["hash"]);
    }
}
