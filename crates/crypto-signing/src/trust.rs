//! Trust store and verification policy for signature sets.

use crate::{Algorithm, Error, KeyFile, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A trusted public key with metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedKey {
    pub key: KeyFile,
    /// Human-readable owner, e.g. "Forensics Lab A".
    #[serde(default)]
    pub name: String,
    /// RFC 3339 validity window (inclusive start, exclusive end); empty means unbounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default)]
    pub revoked: bool,
    /// Contexts this key may sign; empty means any.
    #[serde(default)]
    pub contexts: Vec<String>,
}

/// Collection of trusted keys indexed by kid.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustStore {
    pub keys: BTreeMap<String, TrustedKey>,
}

impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a key (the public part is stored; secrets are stripped).
    pub fn add(&mut self, key: &KeyFile, name: &str) -> Result<(), Error> {
        key.verifying_key()?; // validates kid
        self.keys.insert(
            key.kid.clone(),
            TrustedKey {
                key: key.public_only(),
                name: name.into(),
                not_before: None,
                not_after: None,
                revoked: false,
                contexts: vec![],
            },
        );
        Ok(())
    }

    pub fn revoke(&mut self, kid: &str) -> bool {
        self.keys.get_mut(kid).map(|k| k.revoked = true).is_some()
    }
}

/// What a signature set must satisfy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPolicy {
    /// Minimum number of valid signatures from distinct trusted keys.
    pub min_signatures: usize,
    /// Every listed algorithm must contribute at least one valid signature (hybrid requirement).
    #[serde(default)]
    pub required_algorithms: Vec<Algorithm>,
    /// Algorithms accepted at all; empty means all known algorithms.
    #[serde(default)]
    pub allowed_algorithms: Vec<Algorithm>,
    /// RFC 3339 time used for validity windows (e.g. the evidence timestamp); None skips the check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    /// At least one valid signature must be quantum-safe (ML-DSA-65 or the composite).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_quantum_safe: bool,
    /// At least one valid signature must carry a classical component (Ed25519, P-256 or the
    /// composite). Together with `require_quantum_safe` this is the hybrid requirement.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_classical: bool,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            min_signatures: 1,
            required_algorithms: vec![],
            allowed_algorithms: vec![],
            at: None,
            require_quantum_safe: false,
            require_classical: false,
        }
    }
}

/// Per-signature outcome.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureCheck {
    pub kid: String,
    pub alg: Algorithm,
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Result of verifying a signature set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub valid_signatures: usize,
    pub checks: Vec<SignatureCheck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_failures: Vec<String>,
}

impl VerifyReport {
    pub fn into_result(self) -> Result<Self, Error> {
        if self.ok { Ok(self) } else { Err(Error::Policy(self.policy_failures.join("; "))) }
    }
}

impl TrustStore {
    /// Verify a set of signatures over `payload` for `context` under `policy`.
    /// RFC 3339 UTC timestamps compare correctly as strings when they share the `Z` form.
    pub fn verify_set(&self, context: &str, payload: &[u8], sigs: &[Signature], policy: &VerifyPolicy) -> VerifyReport {
        let mut checks = Vec::new();
        let mut valid_kids = BTreeSet::new();
        let mut valid_algs = BTreeSet::new();
        for s in sigs {
            let mut c = SignatureCheck { kid: s.kid.clone(), alg: s.alg, valid: false, signer: None, error: None };
            let res: Result<(), Error> = (|| {
                if !policy.allowed_algorithms.is_empty() && !policy.allowed_algorithms.contains(&s.alg) {
                    return Err(Error::Policy(format!("algorithm {} not allowed", s.alg)));
                }
                let tk = self.keys.get(&s.kid).ok_or_else(|| Error::UnknownKey(s.kid.clone()))?;
                c.signer = Some(tk.name.clone());
                if tk.revoked {
                    return Err(Error::KeyNotValid { kid: s.kid.clone(), reason: "revoked".into() });
                }
                if !tk.contexts.is_empty() && !tk.contexts.iter().any(|x| x == context) {
                    return Err(Error::KeyNotValid {
                        kid: s.kid.clone(),
                        reason: format!("not authorized for {context}"),
                    });
                }
                if let Some(at) = &policy.at {
                    if tk.not_before.as_ref().is_some_and(|nb| at < nb)
                        || tk.not_after.as_ref().is_some_and(|na| at >= na)
                    {
                        return Err(Error::KeyNotValid {
                            kid: s.kid.clone(),
                            reason: format!("outside validity at {at}"),
                        });
                    }
                }
                let vk: VerifyingKey = tk.key.verifying_key()?;
                crate::verify(&vk, context, payload, s)
            })();
            match res {
                Ok(()) => {
                    c.valid = true;
                    valid_kids.insert(s.kid.clone());
                    valid_algs.insert(s.alg);
                }
                Err(e) => c.error = Some(e.to_string()),
            }
            checks.push(c);
        }
        let mut failures = Vec::new();
        if valid_kids.len() < policy.min_signatures {
            failures.push(format!(
                "need {} valid signatures from distinct keys, have {}",
                policy.min_signatures,
                valid_kids.len()
            ));
        }
        for a in &policy.required_algorithms {
            if !valid_algs.contains(a) {
                failures.push(format!("missing required {a} signature"));
            }
        }
        if policy.require_quantum_safe && !valid_algs.iter().any(|a| a.is_quantum_safe()) {
            failures.push("missing a valid quantum-safe signature".into());
        }
        if policy.require_classical && !valid_algs.iter().any(|a| a.has_classical_component()) {
            failures.push("missing a valid signature with a classical component".into());
        }
        VerifyReport { ok: failures.is_empty(), valid_signatures: valid_kids.len(), checks, policy_failures: failures }
    }
}
