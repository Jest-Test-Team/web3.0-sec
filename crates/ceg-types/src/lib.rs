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
    vec![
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
        assert!(all_schemas().len() >= 8);
    }
}
