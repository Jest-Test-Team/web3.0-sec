//! Deterministic sample data for tests, examples and downstream crates (not a stable API).
use crate::build::{BundleBuilder, sign_bundle};
use crate::bundle::*;
use crate::fixture;
use ceg_signing::{Algorithm, SigningKey};
use ceg_types::SourceProvenance;
use serde_json::{Value, json};

pub const AT: &str = "2026-12-01T00:00:00Z";

/// The key that signs [`sample_bundle`].
pub fn sample_key() -> SigningKey {
    SigningKey::from_seed(Algorithm::Ed25519, &[42; 32]).expect("key")
}

fn prov(m: &str) -> Vec<SourceProvenance> {
    vec![SourceProvenance {
        provider: "anvil".into(),
        method: m.into(),
        request_id: None,
        retrieved_at: AT.into(),
        response_sha256: None,
        credit_cost: None,
        credit_remaining: None,
    }]
}

/// Sample sealed and signed bundle built from the anvil fixture (seed-42 Ed25519 key).
pub fn sample_bundle() -> (EvidenceBundle, Value) {
    let fx = fixture();
    let block = &fx["block"];
    let hash = block["hash"].as_str().expect("sample");
    let raw: Vec<String> = serde_json::from_value(fx["raw_txs"].clone()).expect("sample");
    let receipts: Vec<Value> = serde_json::from_value(fx["receipts"].clone()).expect("sample");
    let mut b = BundleBuilder::new(
        "bundle-0001",
        CaseInfo {
            case_id: "CASE-2026-001".into(),
            title: "Synthetic phishing drain".into(),
            examiner: Some("Analyst A".into()),
            organization: None,
        },
        AT,
        ToolInfo::this_crate(),
        "Analyst A",
    );
    b.custody(CustodyAction::Collected, AT, Some("collected from local anvil")).expect("sample");
    let n =
        u64::from_str_radix(block["number"].as_str().expect("sample").trim_start_matches("0x"), 16).expect("sample");
    let blk = b
        .add_block(
            "ethereum",
            31337,
            block,
            Finality::classify(n, Some(n + 2), Some(n), Some(n), AT),
            prov("eth_getBlockByHash"),
            AT,
        )
        .expect("sample");
    let tx0 = fx["tx_hashes"][0].as_str().expect("sample");
    let tx2 = fx["tx_hashes"][2].as_str().expect("sample");
    let t0 = b
        .add_transaction("ethereum", 31337, hash, &raw, &receipts, tx0, prov("eth_getRawTransactionByHash"), AT)
        .expect("sample");
    let t2 = b
        .add_transaction("ethereum", 31337, hash, &raw, &receipts, tx2, prov("eth_getRawTransactionByHash"), AT)
        .expect("sample");
    let acct = b.add_account("ethereum", 31337, hash, &fx["account_proof"], prov("eth_getProof"), AT).expect("sample");
    let intel = b
        .add_intel("risk_score", json!({"level": "high", "labels": ["phishing"]}), prov("mock.risk_score"), AT)
        .expect("sample");
    let file = b.add_file("notes.txt", "text/plain", b"examiner notes", None, AT).expect("sample");
    b.assert("Transaction 0 transferred 1 ETH and is included in the block", Basis::Fact, 1.0, &[&t0, &blk], None)
        .expect("sample");
    b.assert("The receiving account held the reported balance at this block", Basis::Fact, 1.0, &[&acct], None)
        .expect("sample");
    b.assert(
        "The sender is likely a phishing drainer",
        Basis::Inference,
        0.7,
        &[&intel, &t0],
        Some("provider label + flow pattern"),
    )
    .expect("sample");
    let _ = (t2, file);
    let mut bundle = b.seal(AT).expect("sample");
    let key = sample_key();
    sign_bundle(&mut bundle, &key, "Analyst A", AT).expect("sample");
    (bundle, fx)
}
