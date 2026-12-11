use ceg_evidence::build::{BundleBuilder, sign_bundle};
use ceg_evidence::bundle::*;
use ceg_evidence::{case_uco, fixture};
use ceg_signing::{Algorithm, SigningKey};
use ceg_types::SourceProvenance;
use serde_json::{Value, json};

const AT: &str = "2026-12-01T00:00:00Z";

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

pub fn build_sample() -> (EvidenceBundle, Value) {
    let fx = fixture();
    let block = &fx["block"];
    let hash = block["hash"].as_str().unwrap();
    let raw: Vec<String> = serde_json::from_value(fx["raw_txs"].clone()).unwrap();
    let receipts: Vec<Value> = serde_json::from_value(fx["receipts"].clone()).unwrap();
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
    b.custody(CustodyAction::Collected, AT, Some("collected from local anvil")).unwrap();
    let n = u64::from_str_radix(block["number"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let blk = b
        .add_block(
            "ethereum",
            31337,
            block,
            Finality::classify(n, Some(n + 2), Some(n), Some(n), AT),
            prov("eth_getBlockByHash"),
            AT,
        )
        .unwrap();
    let tx0 = fx["tx_hashes"][0].as_str().unwrap();
    let tx2 = fx["tx_hashes"][2].as_str().unwrap();
    let t0 = b
        .add_transaction("ethereum", 31337, hash, &raw, &receipts, tx0, prov("eth_getRawTransactionByHash"), AT)
        .unwrap();
    let t2 = b
        .add_transaction("ethereum", 31337, hash, &raw, &receipts, tx2, prov("eth_getRawTransactionByHash"), AT)
        .unwrap();
    let acct = b.add_account("ethereum", 31337, hash, &fx["account_proof"], prov("eth_getProof"), AT).unwrap();
    let intel = b
        .add_intel("risk_score", json!({"level": "high", "labels": ["phishing"]}), prov("mock.risk_score"), AT)
        .unwrap();
    let file = b.add_file("notes.txt", "text/plain", b"examiner notes", None, AT).unwrap();
    b.assert("Transaction 0 transferred 1 ETH and is included in the block", Basis::Fact, 1.0, &[&t0, &blk], None)
        .unwrap();
    b.assert("The receiving account held the reported balance at this block", Basis::Fact, 1.0, &[&acct], None)
        .unwrap();
    b.assert(
        "The sender is likely a phishing drainer",
        Basis::Inference,
        0.7,
        &[&intel, &t0],
        Some("provider label + flow pattern"),
    )
    .unwrap();
    let _ = (t2, file);
    // guard rails
    assert!(b.assert("bad", Basis::Fact, 1.0, &[&intel], None).is_err(), "facts cannot rest on observed claims");
    assert!(b.assert("bad", Basis::Fact, 0.5, &[&t0], None).is_err());
    assert!(b.assert("bad", Basis::Inference, 1.5, &[&t0], None).is_err());
    assert!(b.assert("bad", Basis::Inference, 0.5, &["tx:0xnope"], None).is_err());
    let mut bundle = b.seal(AT).unwrap();
    let key = SigningKey::from_seed(Algorithm::Ed25519, &[42; 32]).unwrap();
    sign_bundle(&mut bundle, &key, "Analyst A", AT).unwrap();
    (bundle, fx)
}

#[test]
fn builds_and_seals_from_fixture() {
    let (bundle, _) = build_sample();
    assert_eq!(bundle.items.len(), 6);
    assert_eq!(bundle.digest.as_deref().unwrap(), bundle.compute_digest().unwrap());
    assert_eq!(bundle.custody.len(), 3); // collected, sealed, signed
    assert!(bundle.custody[0].bundle_digest.is_none() && bundle.custody[1].bundle_digest.is_some());
    assert_eq!(bundle.custody[2].prev.as_deref(), Some(bundle.custody[1].hash.as_str()));
    assert_eq!(bundle.signatures.len(), 1);
    // JSON round trip is lossless and digest-stable
    let back: EvidenceBundle = serde_json::from_str(&serde_json::to_string(&bundle).unwrap()).unwrap();
    assert_eq!(back.compute_digest().unwrap(), bundle.digest.clone().unwrap());
}

#[test]
fn builder_rejects_inconsistent_inputs() {
    let fx = fixture();
    let mut b = BundleBuilder::new(
        "x",
        CaseInfo { case_id: "c".into(), title: "t".into(), examiner: None, organization: None },
        AT,
        ToolInfo::this_crate(),
        "a",
    );
    let mut block = fx["block"].clone();
    block["hash"] = json!(format!("0x{}", "11".repeat(32)));
    assert!(
        b.add_block("ethereum", 1, &block, Finality::classify(1, None, None, None, AT), vec![], AT).is_err(),
        "hash mismatch"
    );
    let hash = fx["block"]["hash"].as_str().unwrap();
    let raw: Vec<String> = serde_json::from_value(fx["raw_txs"].clone()).unwrap();
    let receipts: Vec<Value> = serde_json::from_value(fx["receipts"].clone()).unwrap();
    assert!(
        b.add_transaction("ethereum", 1, hash, &raw, &receipts, fx["tx_hashes"][0].as_str().unwrap(), vec![], AT)
            .is_err(),
        "block must be added first"
    );
    b.add_block("ethereum", 1, &fx["block"], Finality::classify(1, None, None, None, AT), vec![], AT).unwrap();
    let mut short = raw.clone();
    short.pop();
    assert!(
        b.add_transaction("ethereum", 1, hash, &short, &receipts, fx["tx_hashes"][0].as_str().unwrap(), vec![], AT)
            .is_err(),
        "tx root mismatch"
    );
    let mut bad_rcpt = receipts.clone();
    bad_rcpt[0]["cumulativeGasUsed"] = json!("0x1");
    assert!(
        b.add_transaction("ethereum", 1, hash, &raw, &bad_rcpt, fx["tx_hashes"][0].as_str().unwrap(), vec![], AT)
            .is_err(),
        "receipt root mismatch"
    );
    let mut lie = fx["account_proof"].clone();
    lie["balance"] = json!("0x1");
    assert!(b.add_account("ethereum", 1, hash, &lie, vec![], AT).is_err(), "claimed balance must match proof");
}

#[test]
fn case_uco_export_shape() {
    let (bundle, _) = build_sample();
    let doc = case_uco::export(&bundle);
    let graph = doc["@graph"].as_array().unwrap();
    assert!(graph.iter().any(|n| n["@type"] == "case-investigation:Investigation"));
    assert_eq!(graph.iter().filter(|n| n["@type"] == "uco-observable:ObservableObject").count(), 6);
    assert_eq!(graph.iter().filter(|n| n["@type"] == "case-investigation:InvestigativeAction").count(), 3);
    assert_eq!(graph.iter().filter(|n| n["@type"] == "uco-core:Assertion").count(), 3);
    assert!(doc["@context"]["uco-core"].as_str().unwrap().starts_with("https://ontology.unifiedcyberontology.org/"));
}
