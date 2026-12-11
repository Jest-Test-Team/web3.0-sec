//! Shared, schema-backed data types for ChainEvidence Guard.
//!
//! Every type here derives [`schemars::JsonSchema`]; `ceg-gen-schemas` writes them to
//! `schemas/` and the TypeScript and Go types are generated from those files.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Supported chain families and networks. `Other` keeps the model open for new chains.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    Ethereum,
    Bitcoin,
    Tron,
    Polygon,
    Arbitrum,
    Optimism,
    Base,
    Bsc,
    Solana,
    #[serde(untagged)]
    Other(String),
}

/// A chain-qualified address.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Address {
    pub chain: Chain,
    pub address: String,
}

/// Coarse risk level, ordered from lowest to highest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    None,
    Low,
    Medium,
    High,
    Severe,
}

impl RiskLevel {
    /// Map a normalized 0-100 score to a level.
    pub fn from_score(score: f64) -> Self {
        match score {
            s if s >= 90.0 => RiskLevel::Severe,
            s if s >= 70.0 => RiskLevel::High,
            s if s >= 40.0 => RiskLevel::Medium,
            s if s > 0.0 => RiskLevel::Low,
            _ => RiskLevel::None,
        }
    }
}

/// Where a piece of data came from and how it was obtained (provenance).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SourceProvenance {
    /// Provider identifier, e.g. `mock`, `ethereum-rpc`, `bcs`.
    pub provider: String,
    /// Endpoint or method used, e.g. `eth_getTransactionReceipt`.
    pub method: String,
    /// Provider request ID, when the provider returns one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// RFC 3339 time the data was retrieved.
    pub retrieved_at: String,
    /// SHA-256 (hex) of the raw response body, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sha256: Option<String>,
    /// API credits charged for this request, when the provider meters usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit_cost: Option<u64>,
    /// Credits remaining after this request, when the provider reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credit_remaining: Option<u64>,
}

/// A risk label attached to an address by a provider.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Label {
    pub name: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    /// Provider's label-set version at retrieval time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// Normalized result of an address risk lookup.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RiskAssessment {
    pub subject: Address,
    /// Normalized score 0-100.
    pub score: f64,
    pub level: RiskLevel,
    #[serde(default)]
    pub labels: Vec<Label>,
    #[serde(default)]
    pub sanctioned: bool,
    pub provenance: SourceProvenance,
}

/// Labels attached to an address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AddressLabels {
    pub subject: Address,
    #[serde(default)]
    pub labels: Vec<Label>,
    /// Provider confidence 0.0-1.0, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub provenance: SourceProvenance,
}

/// One sanctions-list match.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SanctionsHit {
    /// List identifier, e.g. `OFAC-SDN`.
    pub list: String,
    /// Entry identifier within the list.
    pub entry_id: String,
    pub name: String,
    /// List publication or retrieval version, e.g. the SDN publish date.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_version: Option<String>,
}

/// Result of screening an address against sanctions lists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct SanctionsScreening {
    pub subject: Address,
    pub sanctioned: bool,
    #[serde(default)]
    pub hits: Vec<SanctionsHit>,
    pub provenance: SourceProvenance,
}

/// One value transfer in a fund-flow graph. Amounts are decimal strings to avoid float loss.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FlowEdge {
    pub from: String,
    pub to: String,
    /// Asset symbol or contract address; `native` for the chain's native coin.
    pub asset: String,
    pub amount: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_hash: Option<String>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    /// Hop distance from the subject (1 = direct counterparty).
    pub hop: u32,
}

/// Fund-flow query parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
pub struct FlowQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_ts: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_ts: Option<i64>,
    /// Maximum hop depth (default 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Fund flows around an address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FundFlow {
    pub subject: Address,
    #[serde(default)]
    pub edges: Vec<FlowEdge>,
    pub provenance: SourceProvenance,
}

/// A detected behaviour pattern such as `rapid_in_out` or `fan_out`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct BehaviorPattern {
    pub code: String,
    pub severity: RiskLevel,
    pub description: String,
}

/// Transaction-behaviour analysis of an address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TxBehavior {
    pub subject: Address,
    #[serde(default)]
    pub patterns: Vec<BehaviorPattern>,
    pub provenance: SourceProvenance,
}

/// Outcome of a policy or security decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Allow,
    Deny,
    Review,
    StepUp,
}

/// A decision with machine-readable reasons; produced by firewall, intent and policy engines.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Decision {
    pub verdict: Verdict,
    #[serde(default)]
    pub reasons: Vec<Reason>,
    /// Version of the policy or rule set that produced the decision.
    pub policy_version: String,
    pub decided_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Reason {
    pub code: String,
    pub message: String,
}

/// Error envelope returned across the WASM ABI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AbiError {
    pub code: String,
    pub message: String,
}

/// Every schema the generator emits: (file stem, schema).
pub fn all_schemas() -> Vec<(&'static str, schemars::Schema)> {
    vec![
        ("chain", schemars::schema_for!(Chain)),
        ("address", schemars::schema_for!(Address)),
        ("risk-level", schemars::schema_for!(RiskLevel)),
        ("source-provenance", schemars::schema_for!(SourceProvenance)),
        ("label", schemars::schema_for!(Label)),
        ("risk-assessment", schemars::schema_for!(RiskAssessment)),
        ("decision", schemars::schema_for!(Decision)),
        ("abi-error", schemars::schema_for!(AbiError)),
        ("address-labels", schemars::schema_for!(AddressLabels)),
        ("sanctions-screening", schemars::schema_for!(SanctionsScreening)),
        ("flow-query", schemars::schema_for!(FlowQuery)),
        ("fund-flow", schemars::schema_for!(FundFlow)),
        ("tx-behavior", schemars::schema_for!(TxBehavior)),
    ]
}

/// Canonical sample values, written to `schemas/fixtures/` so the Go and TypeScript
/// bindings can prove they round-trip the same JSON (conformance tests).
pub fn fixtures() -> Vec<(&'static str, serde_json::Value)> {
    let prov = SourceProvenance {
        provider: "mock".into(),
        method: "address.risk".into(),
        request_id: Some("req-0001".into()),
        retrieved_at: "2026-01-01T00:00:00Z".into(),
        response_sha256: Some("00".repeat(32)),
        credit_cost: Some(5),
        credit_remaining: Some(995),
    };
    let risk = RiskAssessment {
        subject: Address { chain: Chain::Ethereum, address: "0x000000000000000000000000000000000000dEaD".into() },
        score: 87.5,
        level: RiskLevel::High,
        labels: vec![Label {
            name: "mixer".into(),
            category: "mixing".into(),
            entity: Some("ExampleMixer".into()),
            version: Some("2026.01".into()),
        }],
        sanctioned: false,
        provenance: prov,
    };
    let decision = Decision {
        verdict: Verdict::StepUp,
        reasons: vec![Reason {
            code: "AMOUNT_OVER_THRESHOLD".into(),
            message: "amount exceeds step-up threshold".into(),
        }],
        policy_version: "2026.01.0".into(),
        decided_at: "2026-01-01T00:00:00Z".into(),
    };
    let subject = risk.subject.clone();
    let flow = FundFlow {
        subject: subject.clone(),
        edges: vec![FlowEdge {
            from: subject.address.clone(),
            to: "0x00000000000000000000000000000000000beef1".into(),
            asset: "USDT".into(),
            amount: "1250.000001".into(),
            tx_hash: Some(format!("0x{}", "ab".repeat(32))),
            timestamp: Some(1767225600),
            hop: 1,
        }],
        provenance: risk.provenance.clone(),
    };
    let sanctions = SanctionsScreening {
        subject: subject.clone(),
        sanctioned: true,
        hits: vec![SanctionsHit {
            list: "OFAC-SDN".into(),
            entry_id: "99999".into(),
            name: "EXAMPLE ENTITY".into(),
            list_version: Some("2026-01-01".into()),
        }],
        provenance: risk.provenance.clone(),
    };
    let behavior = TxBehavior {
        subject,
        patterns: vec![BehaviorPattern {
            code: "rapid_in_out".into(),
            severity: RiskLevel::Medium,
            description: "funds leave within minutes of arrival".into(),
        }],
        provenance: risk.provenance.clone(),
    };
    vec![
        ("fund-flow", serde_json::to_value(flow).unwrap()),
        ("sanctions-screening", serde_json::to_value(sanctions).unwrap()),
        ("tx-behavior", serde_json::to_value(behavior).unwrap()),
        ("risk-assessment", serde_json::to_value(risk).unwrap()),
        ("decision", serde_json::to_value(decision).unwrap()),
        (
            "address-other-chain",
            serde_json::to_value(Address { chain: Chain::Other("sui".into()), address: "0x2".into() }).unwrap(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_roundtrip_including_other() {
        let c: Chain = serde_json::from_str("\"ethereum\"").unwrap();
        assert_eq!(c, Chain::Ethereum);
        let o: Chain = serde_json::from_str("\"sui\"").unwrap();
        assert_eq!(o, Chain::Other("sui".into()));
        assert_eq!(serde_json::to_string(&o).unwrap(), "\"sui\"");
    }

    #[test]
    fn risk_level_from_score() {
        assert_eq!(RiskLevel::from_score(0.0), RiskLevel::None);
        assert_eq!(RiskLevel::from_score(10.0), RiskLevel::Low);
        assert_eq!(RiskLevel::from_score(55.0), RiskLevel::Medium);
        assert_eq!(RiskLevel::from_score(75.0), RiskLevel::High);
        assert_eq!(RiskLevel::from_score(95.0), RiskLevel::Severe);
        assert!(RiskLevel::High > RiskLevel::Low);
    }

    #[test]
    fn schemas_are_generated() {
        assert!(all_schemas().len() >= 13);
    }
}
