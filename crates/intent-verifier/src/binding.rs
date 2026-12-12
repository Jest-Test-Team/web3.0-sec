//! Cryptographic binding of an approval to the exact payload and intent.
//!
//! An [`ApprovalRecord`] commits to the payload hash (`sha256:` of the canonical transaction, or
//! the `eip712:` signing digest) and the intent hash, and is signed with `ceg-signing` under the
//! context [`CONTEXT`]. A signer (or a co-signer service) only signs a payload whose hash matches
//! a valid, unexpired record, so a payload swapped after review is refused.

use crate::intent::{Decision, Intent, Payload, Verdict};
use ceg_signing::{Signature, SigningKey, TrustStore, VerifyPolicy, VerifyReport};
use serde::{Deserialize, Serialize};

pub const CONTEXT: &str = "ceg.intent-approval/v1";
pub const SPEC: &str = "ceg.intent-approval/1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    pub spec: String,
    pub payload_hash: String,
    pub intent_hash: String,
    pub decision: Decision,
    /// Reason codes accepted by the approver (review items they signed off).
    #[serde(default)]
    pub acknowledged: Vec<String>,
    pub approved_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_id: Option<u64>,
    /// Caller-chosen nonce that makes records unique.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedApproval {
    pub record: ApprovalRecord,
    pub signatures: Vec<Signature>,
}

/// Builds a record from a verdict. Rejected verdicts cannot be bound; review verdicts need every
/// review reason acknowledged explicitly.
pub fn record_for(
    verdict: &Verdict,
    intent: &Intent,
    now: u64,
    ttl_secs: u64,
    acknowledged: &[String],
    approver: Option<String>,
    nonce: Option<String>,
) -> Result<ApprovalRecord, String> {
    if verdict.decision == Decision::Rejected {
        let codes: Vec<&str> =
            verdict.reasons.iter().filter(|r| r.severity == "reject").map(|r| r.code.as_str()).collect();
        return Err(format!("cannot approve a rejected payload ({})", codes.join(", ")));
    }
    let missing: Vec<&str> = verdict
        .reasons
        .iter()
        .filter(|r| r.severity == "review" && !acknowledged.contains(&r.code))
        .map(|r| r.code.as_str())
        .collect();
    if !missing.is_empty() {
        return Err(format!("review items not acknowledged: {}", missing.join(", ")));
    }
    if ttl_secs == 0 || ttl_secs > 86_400 {
        return Err("ttl must be 1..=86400 seconds".into());
    }
    Ok(ApprovalRecord {
        spec: SPEC.into(),
        payload_hash: verdict.payload_hash.clone(),
        intent_hash: intent.hash()?,
        decision: verdict.decision,
        acknowledged: acknowledged.to_vec(),
        approved_at: now,
        expires_at: now + ttl_secs,
        approver,
        chain_id: intent.chain_id,
        nonce,
    })
}

pub fn sign(record: &ApprovalRecord, key: &SigningKey) -> Result<SignedApproval, String> {
    let sig = ceg_signing::sign_json(key, CONTEXT, record).map_err(|e| e.to_string())?;
    Ok(SignedApproval { record: record.clone(), signatures: vec![sig] })
}

/// Outcome of checking a payload against a signed approval.
#[derive(Debug, Clone, Serialize)]
pub struct BindingCheck {
    pub ok: bool,
    pub payload_hash: String,
    pub failures: Vec<String>,
    pub signatures: VerifyReport,
}

/// Verifies that `payload` (and, if given, `intent`) are exactly what `approval` signed, that the
/// approval is unexpired at `now`, and that the signatures satisfy `policy` under `trust`.
pub fn check(
    approval: &SignedApproval,
    payload: &serde_json::Value,
    intent: Option<&Intent>,
    trust: &TrustStore,
    policy: &VerifyPolicy,
    now: u64,
) -> Result<BindingCheck, String> {
    let r = &approval.record;
    let mut failures = Vec::new();
    if r.spec != SPEC {
        failures.push(format!("unknown record spec {:?}", r.spec));
    }
    let ph = Payload::from_json(payload)?.hash()?;
    if ph != r.payload_hash {
        failures.push(format!("payload hash {ph} does not match approved {}", r.payload_hash));
    }
    if let Some(i) = intent {
        let ih = i.hash()?;
        if ih != r.intent_hash {
            failures.push(format!("intent hash {ih} does not match approved {}", r.intent_hash));
        }
    }
    if r.decision == Decision::Rejected {
        failures.push("record carries a rejected decision".into());
    }
    if now < r.approved_at {
        failures.push("approval is not yet valid".into());
    }
    if now >= r.expires_at {
        failures.push(format!("approval expired at {}", r.expires_at));
    }
    let bytes = ceg_jcs::to_vec(r).map_err(|e| e.to_string())?;
    let rep = trust.verify_set(CONTEXT, &bytes, &approval.signatures, policy);
    if !rep.ok {
        failures.push(format!(
            "signatures: {}",
            if rep.policy_failures.is_empty() { "invalid".into() } else { rep.policy_failures.join("; ") }
        ));
    }
    Ok(BindingCheck { ok: failures.is_empty(), payload_hash: ph, failures, signatures: rep })
}
