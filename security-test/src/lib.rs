//! ChainEvidence Guard — security-test scaffold (Rust).
//!
//! This crate is the *base code* that the security pipeline scans:
//!   SAST  -> Semgrep + CodeQL (+ SonarQube)
//!   SCA   -> cargo-audit / Snyk / OWASP Dependency-Check
//!   Container & IaC -> Trivy (image) + Checkov + Snyk Container
//!   DAST  -> OWASP ZAP + Nuclei (against a deployed staging target)
//!   Signing & Provenance -> cosign / SLSA (see signing/provenance.md)
//!   Gates & Governance -> OPA policy in policies/security-gate.rego
//!
//! Several functions below contain *intentional, clearly-marked demo flaws*
//! so SAST/secret scanners have something to detect. Do NOT copy them into
//! production code. Each is tagged with `SECURITY-DEMO`.

pub mod auth;
pub mod crypto;
pub mod config;

use anyhow::Result;
use serde::{Deserialize, Serialize};

/// Outcome of a security scan, used by the pipeline gate aggregator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanOutcome {
    pub tool: String,
    pub domain: String,   // sast | sca | container | iac | dast | secret
    pub severity: String, // info | low | medium | high | critical
    pub count: u32,
    pub blocking: bool,
}

/// Evaluate whether a scan outcome should fail the build under the current gate mode.
/// Graduated enforcement: "audit" warns only; "block" fails on High/Critical.
pub fn gate_decision(outcome: &ScanOutcome, mode: &str) -> bool {
    let severe = matches!(
        outcome.severity.as_str(),
        "high" | "critical"
    );
    match mode {
        "block" => severe && outcome.blocking,
        "audit" | _ => false, // warn-only in audit mode
    }
}

/// Aggregate a set of outcomes into a single pass/fail decision for a gate job.
pub fn evaluate_gate(outcomes: &[ScanOutcome], mode: &str) -> Result<bool> {
    let failing = outcomes.iter().any(|o| gate_decision(o, mode));
    Ok(failing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_mode_never_fails() {
        let outcomes = vec![ScanOutcome {
            tool: "demo".into(),
            domain: "sast".into(),
            severity: "critical".into(),
            count: 1,
            blocking: true,
        }];
        assert!(!evaluate_gate(&outcomes, "audit").unwrap());
    }

    #[test]
    fn block_mode_fails_on_critical() {
        let outcomes = vec![ScanOutcome {
            tool: "demo".into(),
            domain: "iac".into(),
            severity: "critical".into(),
            count: 1,
            blocking: true,
        }];
        assert!(evaluate_gate(&outcomes, "block").unwrap());
    }

    #[test]
    fn block_mode_allows_low() {
        let outcomes = vec![ScanOutcome {
            tool: "demo".into(),
            domain: "sca".into(),
            severity: "low".into(),
            count: 5,
            blocking: true,
        }];
        assert!(!evaluate_gate(&outcomes, "block").unwrap());
    }
}
