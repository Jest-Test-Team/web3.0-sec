//! Versioned Travel Rule policy bundles: jurisdiction profiles, FX table, DSL rules.

use crate::decimal::Dec;
use crate::dsl;
use crate::iso::is_country;
use ceg_signing::{Signature, SigningKey, TrustStore, VerifyPolicy, VerifyReport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const SPEC: &str = "ceg.travel-rule-policy/1";
pub const SIGNING_CONTEXT: &str = "ceg.policy-bundle/v1";

/// Decision severity, ordered: the most severe outcome wins.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Review,
    Hold,
    Reject,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Money {
    pub amount: Dec,
    pub currency: String,
}

/// Data required per party: name, account, address, national_id, customer_id, birth, or
/// `one_of(address,national_id,customer_id,birth)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Requirements {
    #[serde(default)]
    pub originator: Vec<String>,
    #[serde(default)]
    pub beneficiary: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Unhosted {
    /// Above this value, ownership of an unhosted wallet must be verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership_verification_above: Option<Money>,
    /// Whether originator/beneficiary data must still be collected for unhosted transfers.
    #[serde(default = "yes")]
    pub collect_data: bool,
}

fn yes() -> bool {
    true
}

fn hold() -> Action {
    Action::Hold
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Jurisdiction {
    pub name: String,
    #[serde(default)]
    pub countries: Vec<String>,
    /// Transfers at or above this value need the full data set.
    pub threshold: Money,
    /// False while the jurisdiction has not implemented the Travel Rule ("sunrise issue").
    #[serde(default = "yes")]
    pub travel_rule_in_force: bool,
    #[serde(default)]
    pub required_above: Requirements,
    #[serde(default)]
    pub required_below: Requirements,
    #[serde(default)]
    pub unhosted: Unhosted,
    /// What to do when a hosted counterparty sits in a jurisdiction without the rule in force.
    #[serde(default = "review")]
    pub sunrise_action: Action,
    /// What to do when required data is missing or invalid.
    #[serde(default = "hold")]
    pub incomplete_action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

fn review() -> Action {
    Action::Review
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    /// DSL condition.
    pub when: String,
    pub then: Action,
    pub reason: String,
    /// Limit to "outgoing" / "incoming".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub obligations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub spec: String,
    pub id: String,
    pub version: String,
    /// RFC 3339 UTC (`…Z`).
    pub effective_from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Key of the jurisdiction this VASP is regulated in.
    pub home: String,
    /// Jurisdiction key used when a counterparty country matches none.
    pub fallback: String,
    /// Travel Rule protocols this VASP can use.
    #[serde(default)]
    pub protocols: Vec<String>,
    /// USD value of one unit of each currency.
    pub fx_usd: BTreeMap<String, Dec>,
    pub jurisdictions: BTreeMap<String, Jurisdiction>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedBundle {
    pub bundle: Bundle,
    #[serde(default)]
    pub signatures: Vec<Signature>,
}

/// A lint finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    pub severity: String,
    pub path: String,
    pub message: String,
}

const FACT_ROOTS: &[&str] =
    &["transfer", "threshold", "home", "counterparty", "originator", "beneficiary", "wallet", "risk", "ivms", "extra"];
const REQS: &[&str] = &["name", "account", "address", "national_id", "customer_id", "birth"];

pub fn is_rfc3339_z(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
        && s.chars().enumerate().all(|(i, c)| matches!(i, 4 | 7 | 10 | 13 | 16 | 19) || c.is_ascii_digit())
}

/// Parses a requirement specifier into the alternatives that satisfy it.
pub fn requirement(spec: &str) -> Result<Vec<String>, String> {
    let alts: Vec<String> = match spec.strip_prefix("one_of(").and_then(|s| s.strip_suffix(')')) {
        Some(inner) => inner.split(',').map(|s| s.trim().to_string()).collect(),
        None => vec![spec.to_string()],
    };
    for a in &alts {
        if !REQS.contains(&a.as_str()) {
            return Err(format!("unknown requirement {a:?} (expected one of {})", REQS.join(", ")));
        }
    }
    Ok(alts)
}

impl Bundle {
    /// `sha256:` of the RFC 8785 canonical form.
    pub fn hash(&self) -> String {
        let b = ceg_jcs::to_vec(self).unwrap_or_default();
        format!("sha256:{}", hex::encode(Sha256::digest(&b)))
    }

    pub fn is_effective(&self, at: &str) -> bool {
        self.effective_from.as_str() <= at && self.effective_until.as_deref().is_none_or(|u| at < u)
    }

    /// Jurisdiction key for a country (first profile listing it, else the fallback).
    pub fn jurisdiction_of(&self, country: Option<&str>) -> &str {
        country
            .and_then(|c| {
                self.jurisdictions.iter().find(|(_, j)| j.countries.iter().any(|x| x == c)).map(|(k, _)| k.as_str())
            })
            .unwrap_or(&self.fallback)
    }

    /// Converts money to USD with the bundle's FX table.
    pub fn to_usd(&self, m: &Money) -> Result<Dec, String> {
        let r = self
            .fx_usd
            .get(&m.currency)
            .ok_or_else(|| format!("no FX rate for {} in policy {} {}", m.currency, self.id, self.version))?;
        Ok(m.amount.mul(r))
    }

    /// Compiled rules (parse errors are lint errors; `compile` refuses a bundle with any).
    pub fn compile(&self) -> Result<Vec<(Rule, dsl::Expr)>, String> {
        let errs: Vec<Finding> = self.lint().into_iter().filter(|f| f.severity == "error").collect();
        if !errs.is_empty() {
            return Err(errs.iter().map(|f| format!("{}: {}", f.path, f.message)).collect::<Vec<_>>().join("; "));
        }
        Ok(self.rules.iter().map(|r| (r.clone(), dsl::parse(&r.when).expect("linted"))).collect())
    }

    /// Structural and semantic checks.
    pub fn lint(&self) -> Vec<Finding> {
        let mut f = Vec::new();
        let mut e = |sev: &str, path: String, msg: String| f.push(Finding { severity: sev.into(), path, message: msg });
        if self.spec != SPEC {
            e("error", "/spec".into(), format!("spec must be {SPEC:?}"));
        }
        if self.id.trim().is_empty() || self.version.trim().is_empty() {
            e("error", "/id".into(), "id and version are required".into());
        }
        if !is_rfc3339_z(&self.effective_from) {
            e("error", "/effective_from".into(), "must be RFC 3339 UTC, e.g. 2026-12-01T00:00:00Z".into());
        }
        if let Some(u) = &self.effective_until {
            if !is_rfc3339_z(u) || u <= &self.effective_from {
                e("error", "/effective_until".into(), "must be RFC 3339 UTC and after effective_from".into());
            }
        }
        for k in [&self.home, &self.fallback] {
            if !self.jurisdictions.contains_key(k) {
                e("error", "/home".into(), format!("jurisdiction {k:?} is not defined"));
            }
        }
        for (c, r) in &self.fx_usd {
            if r.is_negative() || r.is_zero() {
                e("error", format!("/fx_usd/{c}"), "rate must be positive".into());
            }
        }
        let mut seen: BTreeMap<String, String> = BTreeMap::new();
        for (k, j) in &self.jurisdictions {
            let p = format!("/jurisdictions/{k}");
            for c in &j.countries {
                if !is_country(c) {
                    e("error", format!("{p}/countries"), format!("{c:?} is not an ISO 3166-1 alpha-2 code"));
                }
                if let Some(other) = seen.insert(c.clone(), k.clone()) {
                    e("error", format!("{p}/countries"), format!("{c} is also listed under {other}"));
                }
            }
            let mut money = vec![("threshold", &j.threshold)];
            if let Some(m) = &j.unhosted.ownership_verification_above {
                money.push(("unhosted/ownership_verification_above", m));
            }
            for (name, m) in money {
                if m.amount.is_negative() {
                    e("error", format!("{p}/{name}"), "amount must not be negative".into());
                }
                if !self.fx_usd.contains_key(&m.currency) {
                    e("error", format!("{p}/{name}"), format!("no fx_usd rate for {}", m.currency));
                }
            }
            for (side, reqs) in [("required_above", &j.required_above), ("required_below", &j.required_below)] {
                for (who, list) in [("originator", &reqs.originator), ("beneficiary", &reqs.beneficiary)] {
                    for (i, r) in list.iter().enumerate() {
                        if let Err(m) = requirement(r) {
                            e("error", format!("{p}/{side}/{who}/{i}"), m);
                        }
                    }
                }
            }
            if j.reference.is_none() {
                e("warning", p.clone(), "no reference to the regulation this profile encodes".into());
            }
        }
        let mut ids = BTreeSet::new();
        for (i, r) in self.rules.iter().enumerate() {
            let p = format!("/rules/{i}");
            if !ids.insert(&r.id) {
                e("error", format!("{p}/id"), format!("duplicate rule id {:?}", r.id));
            }
            for d in &r.directions {
                if d != "outgoing" && d != "incoming" {
                    e("error", format!("{p}/directions"), format!("{d:?} must be outgoing or incoming"));
                }
            }
            match dsl::parse(&r.when) {
                Err(m) => e("error", format!("{p}/when"), m),
                Ok(x) => {
                    let mut paths = Vec::new();
                    x.paths(&mut paths);
                    for path in paths {
                        let root = path.split('.').next().unwrap_or_default();
                        if !FACT_ROOTS.contains(&root) {
                            e(
                                "error",
                                format!("{p}/when"),
                                format!("unknown fact {path:?}: facts start with {}", FACT_ROOTS.join(", ")),
                            );
                        }
                    }
                }
            }
        }
        f.sort_by(|a, b| a.severity.cmp(&b.severity).then(a.path.cmp(&b.path)));
        f
    }
}

/// Picks the newest bundle effective at `at` (by effective_from, then version string).
pub fn select<'a>(bundles: &'a [Bundle], id: Option<&str>, at: &str) -> Option<&'a Bundle> {
    bundles
        .iter()
        .filter(|b| id.is_none_or(|i| b.id == i) && b.is_effective(at))
        .max_by(|a, b| a.effective_from.cmp(&b.effective_from).then(a.version.cmp(&b.version)))
}

/// Human-readable changes between two versions of a bundle.
pub fn diff(old: &Bundle, new: &Bundle) -> Vec<String> {
    let mut out = Vec::new();
    if old.id != new.id {
        out.push(format!("bundle id {} -> {}", old.id, new.id));
    }
    for (k, j) in &new.jurisdictions {
        match old.jurisdictions.get(k) {
            None => out.push(format!("+ jurisdiction {k} ({})", j.name)),
            Some(o) if o != j => {
                if o.threshold != j.threshold {
                    out.push(format!(
                        "~ {k} threshold {} {} -> {} {}",
                        o.threshold.amount, o.threshold.currency, j.threshold.amount, j.threshold.currency
                    ));
                }
                if o.travel_rule_in_force != j.travel_rule_in_force {
                    out.push(format!(
                        "~ {k} travel_rule_in_force {} -> {}",
                        o.travel_rule_in_force, j.travel_rule_in_force
                    ));
                }
                if o.countries != j.countries {
                    out.push(format!("~ {k} countries changed"));
                }
                if o.required_above != j.required_above || o.required_below != j.required_below {
                    out.push(format!("~ {k} data requirements changed"));
                }
                if o.unhosted != j.unhosted
                    || o.sunrise_action != j.sunrise_action
                    || o.incomplete_action != j.incomplete_action
                {
                    out.push(format!("~ {k} actions changed"));
                }
            }
            _ => {}
        }
    }
    for k in old.jurisdictions.keys().filter(|k| !new.jurisdictions.contains_key(*k)) {
        out.push(format!("- jurisdiction {k}"));
    }
    for r in &new.rules {
        match old.rules.iter().find(|o| o.id == r.id) {
            None => out.push(format!("+ rule {} -> {:?}", r.id, r.then)),
            Some(o) if o != r => out.push(format!("~ rule {}", r.id)),
            _ => {}
        }
    }
    for r in old.rules.iter().filter(|o| !new.rules.iter().any(|r| r.id == o.id)) {
        out.push(format!("- rule {}", r.id));
    }
    if old.fx_usd != new.fx_usd {
        out.push("~ fx_usd rates changed".into());
    }
    out
}

pub fn sign(bundle: &Bundle, key: &SigningKey) -> Result<SignedBundle, String> {
    let s = ceg_signing::sign_json(key, SIGNING_CONTEXT, bundle).map_err(|e| e.to_string())?;
    Ok(SignedBundle { bundle: bundle.clone(), signatures: vec![s] })
}

pub fn verify(sb: &SignedBundle, trust: &TrustStore, policy: &VerifyPolicy) -> Result<VerifyReport, String> {
    let b = ceg_jcs::to_vec(&sb.bundle).map_err(|e| e.to_string())?;
    Ok(trust.verify_set(SIGNING_CONTEXT, &b, &sb.signatures, policy))
}
