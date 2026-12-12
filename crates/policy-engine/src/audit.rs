//! Hash-chained, PII-free audit trail of decisions.
//!
//! Each record commits to the previous record's hash, the policy hash and the input hash, so
//! deleting, reordering or editing any record (or swapping the policy after the fact) breaks the
//! chain. Records hold no PII: inputs are kept only as hashes.

use crate::bundle::Action;
use crate::decide::Decision;
use ceg_signing::{Signature, SigningKey, TrustStore, VerifyPolicy};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
pub const SIGNING_CONTEXT: &str = "ceg.policy-audit/v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub seq: u64,
    pub at: String,
    pub decision_id: String,
    pub transfer_id: String,
    pub decision: Action,
    pub reason_codes: Vec<String>,
    pub obligations: Vec<String>,
    pub policy_id: String,
    pub policy_version: String,
    pub policy_hash: String,
    pub input_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    pub prev: String,
    /// sha256 of the canonical record without `hash` and `signature`.
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

fn record_hash(r: &Record) -> String {
    let mut c = r.clone();
    c.hash = String::new();
    c.signature = None;
    format!("sha256:{}", hex::encode(Sha256::digest(ceg_jcs::to_vec(&c).unwrap_or_default())))
}

/// Builds the next record. `at` is the decision time (RFC 3339 UTC).
pub fn append(
    prev: Option<&Record>,
    d: &Decision,
    at: &str,
    actor: Option<String>,
    key: Option<&SigningKey>,
) -> Result<Record, String> {
    let mut r = Record {
        seq: prev.map(|p| p.seq + 1).unwrap_or(0),
        at: at.into(),
        decision_id: d.decision_id.clone(),
        transfer_id: d.transfer_id.clone(),
        decision: d.decision,
        reason_codes: d
            .reasons
            .iter()
            .map(|r| r.rule.as_ref().map(|id| format!("RULE:{id}")).unwrap_or(r.code.clone()))
            .collect(),
        obligations: d.obligations.clone(),
        policy_id: d.applied.policy_id.clone(),
        policy_version: d.applied.policy_version.clone(),
        policy_hash: d.applied.policy_hash.clone(),
        input_hash: d.input_hash.clone(),
        actor,
        prev: prev.map(|p| p.hash.clone()).unwrap_or(GENESIS.into()),
        hash: String::new(),
        signature: None,
    };
    r.hash = record_hash(&r);
    if let Some(k) = key {
        r.signature = Some(ceg_signing::sign(k, SIGNING_CONTEXT, r.hash.as_bytes()).map_err(|e| e.to_string())?);
    }
    Ok(r)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainReport {
    pub ok: bool,
    pub records: usize,
    pub head: Option<String>,
    pub problems: Vec<String>,
}

/// Verifies a chain. With `trust`, every record must carry a valid signature.
pub fn verify(records: &[Record], trust: Option<&TrustStore>) -> ChainReport {
    let mut problems = Vec::new();
    let mut prev_hash = GENESIS.to_string();
    for (i, r) in records.iter().enumerate() {
        if r.seq != i as u64 {
            problems.push(format!("record {i}: seq {} out of order", r.seq));
        }
        if r.prev != prev_hash {
            problems.push(format!("record {i}: prev does not match the previous record (deleted or reordered)"));
        }
        if record_hash(r) != r.hash {
            problems.push(format!("record {i}: content does not match its hash (edited)"));
        }
        if let Some(t) = trust {
            match &r.signature {
                None => problems.push(format!("record {i}: unsigned")),
                Some(s) => {
                    let rep = t.verify_set(
                        SIGNING_CONTEXT,
                        r.hash.as_bytes(),
                        std::slice::from_ref(s),
                        &VerifyPolicy::default(),
                    );
                    if !rep.ok {
                        problems.push(format!("record {i}: invalid signature"));
                    }
                }
            }
        }
        prev_hash = r.hash.clone();
    }
    ChainReport {
        ok: problems.is_empty(),
        records: records.len(),
        head: records.last().map(|r| r.hash.clone()),
        problems,
    }
}
