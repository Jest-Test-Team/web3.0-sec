//! Export a bundle as CASE/UCO JSON-LD (https://caseontology.org) for exchange with forensic tools.
//!
//! Mapping:
//! - bundle → `case-investigation:Investigation`;
//! - items → `uco-observable:ObservableObject` with `uco-observable:ContentDataFacet` hashes;
//! - provenance → `case-investigation:ProvenanceRecord`;
//! - custody events → `case-investigation:InvestigativeAction`;
//! - assertions → `uco-core:Assertion`.
//!
//! Blockchain-specific fields (proofs, finality, chain ID) and the examiner's basis and confidence
//! use the `ceg:` extension namespace, because UCO 1.x has no native terms for them.

use crate::bundle::*;
use serde_json::{Value, json};

pub const CEG_NS: &str = "https://github.com/Jest-Test-Team/web3.0-sec/ontology/ceg#";

fn kb(id: &str) -> String {
    format!("kb:{}", id.replace([':', '@'], "-"))
}

fn hash(method: &str, value: &str) -> Value {
    json!({"@type": "uco-types:Hash", "uco-types:hashMethod": {"@type": "uco-vocabulary:HashNameVocab", "@value": method}, "uco-types:hashValue": {"@type": "xsd:hexBinary", "@value": value.trim_start_matches("0x")}})
}

/// Convert a bundle to a CASE/UCO JSON-LD document.
pub fn export(bundle: &EvidenceBundle) -> Value {
    let mut graph = vec![];
    let inv_id = kb(&format!("investigation-{}", bundle.case.case_id));
    let item_ids: Vec<String> = bundle.items.iter().map(|i| kb(&i.id)).collect();
    let mut inv = json!({
        "@id": inv_id, "@type": "case-investigation:Investigation",
        "uco-core:name": bundle.case.title,
        "case-investigation:focus": bundle.case.case_id,
        "uco-core:object": item_ids.iter().map(|i| json!({"@id": i})).collect::<Vec<_>>(),
        "ceg:bundleId": bundle.id, "ceg:spec": bundle.spec,
    });
    if let Some(d) = &bundle.digest {
        inv["ceg:bundleDigest"] = hash("SHA256", d);
    }
    graph.push(inv);
    graph.push(json!({"@id": kb("tool"), "@type": "uco-tool:Tool", "uco-core:name": bundle.tool.name, "uco-tool:version": bundle.tool.version}));

    for (item, id) in bundle.items.iter().zip(&item_ids) {
        let mut facets = vec![];
        let mut node = json!({"@id": id, "@type": "uco-observable:ObservableObject", "ceg:collectedAt": {"@type": "xsd:dateTime", "@value": item.collected_at}});
        match &item.kind {
            ItemKind::BlockHeader { chain, chain_id, number, hash: h, finality, .. } => {
                node["ceg:kind"] = json!("BlockHeader");
                node["ceg:chain"] = json!(chain);
                node["ceg:chainId"] = json!(chain_id);
                node["ceg:blockNumber"] = json!(number);
                node["ceg:finality"] = json!(finality.status);
                facets.push(
                    json!({"@type": "uco-observable:ContentDataFacet", "uco-observable:hash": [hash("KECCAK256", h)]}),
                );
            }
            ItemKind::Transaction { chain, chain_id, tx_hash, block_hash, index, .. } => {
                node["ceg:kind"] = json!("Transaction");
                node["ceg:chain"] = json!(chain);
                node["ceg:chainId"] = json!(chain_id);
                node["ceg:transactionIndex"] = json!(index);
                node["ceg:includedIn"] = json!({"@id": kb(&format!("block:{block_hash}"))});
                node["ceg:inclusionProof"] = json!("merkle-patricia(transactionsRoot, receiptsRoot)");
                facets.push(json!({"@type": "uco-observable:ContentDataFacet", "uco-observable:hash": [hash("KECCAK256", tx_hash)]}));
            }
            ItemKind::Account { chain, address, block_hash, balance, nonce, .. } => {
                node["ceg:kind"] = json!("AccountState");
                node["ceg:chain"] = json!(chain);
                node["ceg:address"] = json!(address);
                node["ceg:balanceWei"] = json!(balance);
                node["ceg:nonce"] = json!(nonce);
                node["ceg:atBlock"] = json!({"@id": kb(&format!("block:{block_hash}"))});
            }
            ItemKind::Intel { op, data } => {
                node["ceg:kind"] = json!("ObservedIntelligence");
                node["ceg:operation"] = json!(op);
                node["ceg:observedData"] = json!({"@type": "@json", "@value": data});
            }
            ItemKind::File { name, media_type, sha256, size, .. } => {
                facets.push(json!({"@type": "uco-observable:FileFacet", "uco-observable:fileName": name, "uco-observable:sizeInBytes": size}));
                facets.push(json!({"@type": "uco-observable:ContentDataFacet", "uco-observable:mimeType": media_type, "uco-observable:hash": [hash("SHA256", sha256)]}));
            }
        }
        if !facets.is_empty() {
            node["uco-core:hasFacet"] = json!(facets);
        }
        graph.push(node);
        for (n, p) in item.provenance.iter().enumerate() {
            let mut rec = json!({
                "@id": kb(&format!("provenance-{}-{n}", item.id)), "@type": "case-investigation:ProvenanceRecord",
                "uco-core:object": [{"@id": id}],
                "ceg:provider": p.provider, "ceg:method": p.method,
                "ceg:retrievedAt": {"@type": "xsd:dateTime", "@value": p.retrieved_at},
            });
            if let Some(r) = &p.request_id {
                rec["ceg:requestId"] = json!(r);
            }
            if let Some(h) = &p.response_sha256 {
                rec["ceg:responseHash"] = hash("SHA256", h);
            }
            graph.push(rec);
        }
    }
    for ev in &bundle.custody {
        graph.push(json!({
            "@id": kb(&format!("custody-{}", ev.seq)), "@type": "case-investigation:InvestigativeAction",
            "uco-core:name": format!("{:?}", ev.action).to_lowercase(),
            "uco-action:startTime": {"@type": "xsd:dateTime", "@value": ev.at},
            "uco-action:performer": {"@type": "uco-identity:Identity", "uco-core:name": ev.actor},
            "uco-action:object": [{"@id": inv_id}],
            "ceg:eventHash": hash("SHA256", &ev.hash),
        }));
    }
    for a in &bundle.assertions {
        graph.push(json!({
            "@id": kb(&a.id), "@type": "uco-core:Assertion",
            "uco-core:statement": a.statement,
            "ceg:basis": a.basis, "ceg:confidence": a.confidence,
            "ceg:supportedBy": a.supports.iter().map(|s| json!({"@id": kb(s)})).collect::<Vec<_>>(),
        }));
    }
    json!({
        "@context": {
            "kb": format!("urn:ceg:{}:", bundle.id),
            "case-investigation": "https://ontology.caseontology.org/case/investigation/",
            "uco-core": "https://ontology.unifiedcyberontology.org/uco/core/",
            "uco-observable": "https://ontology.unifiedcyberontology.org/uco/observable/",
            "uco-types": "https://ontology.unifiedcyberontology.org/uco/types/",
            "uco-vocabulary": "https://ontology.unifiedcyberontology.org/uco/vocabulary/",
            "uco-action": "https://ontology.unifiedcyberontology.org/uco/action/",
            "uco-identity": "https://ontology.unifiedcyberontology.org/uco/identity/",
            "uco-tool": "https://ontology.unifiedcyberontology.org/uco/tool/",
            "xsd": "http://www.w3.org/2001/XMLSchema#",
            "ceg": CEG_NS,
        },
        "@graph": graph,
    })
}
