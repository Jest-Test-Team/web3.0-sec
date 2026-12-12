//! Staged algorithm migration (crypto-agility).
//!
//! A deployment moves through three stages without re-signing old evidence:
//!
//! | Stage | Signers produce | Verifiers accept |
//! |---|---|---|
//! | [`Stage::Classical`] | Ed25519 or P-256 | any one valid signature |
//! | [`Stage::Hybrid`] | the ML-DSA-65+Ed25519 composite, or Ed25519 *and* ML-DSA-65 side by side | at least one quantum-safe **and** at least one classical component |
//! | [`Stage::PostQuantum`] | ML-DSA-65 or the composite | quantum-safe algorithms only; classical-only signatures are refused |
//!
//! Records signed in an earlier stage are verified with that stage's policy, chosen by the
//! record's timestamp through [`Plan::policy_at`].

use crate::{Algorithm, VerifyPolicy};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Classical,
    Hybrid,
    PostQuantum,
}

impl Stage {
    /// The verification policy for this stage.
    pub fn policy(self) -> VerifyPolicy {
        match self {
            Stage::Classical => VerifyPolicy::default(),
            Stage::Hybrid => VerifyPolicy { require_quantum_safe: true, require_classical: true, ..Default::default() },
            Stage::PostQuantum => VerifyPolicy {
                allowed_algorithms: Algorithm::ALL.iter().copied().filter(|a| a.is_quantum_safe()).collect(),
                require_quantum_safe: true,
                ..Default::default()
            },
        }
    }

    /// Algorithms a signer should use in this stage, preferred first.
    pub fn signing_algorithms(self) -> &'static [Algorithm] {
        match self {
            Stage::Classical => &[Algorithm::Ed25519],
            Stage::Hybrid | Stage::PostQuantum => &[Algorithm::MlDsa65Ed25519],
        }
    }
}

/// A migration timeline: each stage starts at an RFC 3339 UTC instant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Plan {
    pub stages: Vec<(String, Stage)>,
}

impl Plan {
    /// The stage in force at `at`; before the first entry, [`Stage::Classical`].
    pub fn stage_at(&self, at: &str) -> Stage {
        let mut cur = Stage::Classical;
        let mut sorted = self.stages.clone();
        sorted.sort();
        for (from, st) in sorted {
            if from.as_str() <= at {
                cur = st;
            }
        }
        cur
    }

    /// The policy for a record signed at `at`, with `at` set for key validity windows.
    pub fn policy_at(&self, at: &str) -> VerifyPolicy {
        VerifyPolicy { at: Some(at.into()), ..self.stage_at(at).policy() }
    }
}
