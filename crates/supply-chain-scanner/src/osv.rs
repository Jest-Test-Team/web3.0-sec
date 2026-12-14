//! Matching installed npm packages against caller-supplied OSV records
//! (<https://ossf.github.io/osv-schema/>). Accepts one record, an array of records, or an
//! `osv.dev` `querybatch`-style `{"vulns": [...]}` / `{"results": [{"vulns": [...]}]}` object.

use crate::Finding;
use crate::semver::Version;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn records(v: &Value) -> Vec<&Value> {
    match v {
        Value::Array(a) => a.iter().flat_map(records).collect(),
        Value::Object(o) if o.contains_key("affected") => vec![v],
        Value::Object(o) => o.get("vulns").or_else(|| o.get("results")).map(records).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// True when `ver` falls in one OSV `SEMVER`/`ECOSYSTEM` range (introduced/fixed/last_affected events).
fn in_range(range: &Value, ver: &Version) -> bool {
    let Some(events) = range.get("events").and_then(Value::as_array) else { return false };
    let mut affected = false;
    // Events are evaluated in order; OSV requires them sorted by version.
    for e in events {
        if let Some(i) = e.get("introduced").and_then(Value::as_str) {
            if i == "0" || Version::parse(i).is_some_and(|i| *ver >= i) {
                affected = true;
            }
        } else if let Some(f) = e.get("fixed").and_then(Value::as_str) {
            if Version::parse(f).is_some_and(|f| *ver >= f) {
                affected = false;
            }
        } else if let Some(l) = e.get("last_affected").and_then(Value::as_str) {
            if Version::parse(l).is_some_and(|l| *ver > l) {
                affected = false;
            }
        }
    }
    affected
}

fn severity(rec: &Value) -> String {
    let label =
        rec.pointer("/database_specific/severity").and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase();
    match label.as_str() {
        "critical" | "high" | "low" => label,
        "moderate" | "medium" => "medium".into(),
        _ => "high".into(), // unknown severity: treat as high rather than hide it
    }
}

/// Findings for every (package, version) affected by an advisory.
pub fn matches(advisories: &Value, installed: &BTreeMap<String, BTreeSet<String>>) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for rec in records(advisories) {
        let id = rec.get("id").and_then(Value::as_str).unwrap_or("OSV");
        let summary = rec.get("summary").and_then(Value::as_str).unwrap_or_default();
        for aff in rec.get("affected").and_then(Value::as_array).into_iter().flatten() {
            let eco = aff.pointer("/package/ecosystem").and_then(Value::as_str).unwrap_or_default();
            let Some(name) = aff.pointer("/package/name").and_then(Value::as_str) else { continue };
            if !eco.eq_ignore_ascii_case("npm") {
                continue;
            }
            let Some(versions) = installed.get(name) else { continue };
            let explicit: BTreeSet<&str> =
                aff.get("versions").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
            for v in versions {
                let Some(parsed) = Version::parse(v) else { continue };
                let hit = explicit.contains(v.as_str())
                    || aff
                        .get("ranges")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .any(|r| r.get("type").and_then(Value::as_str) != Some("GIT") && in_range(r, &parsed));
                if hit && seen.insert((id.to_string(), name.to_string(), v.clone())) {
                    out.push(Finding {
                        rule: "KNOWN_VULNERABILITY".into(),
                        severity: severity(rec),
                        file: "advisories".into(),
                        line: None,
                        package: Some(name.into()),
                        message: format!(
                            "{name}@{v} is affected by {id}{}",
                            if summary.is_empty() { String::new() } else { format!(": {summary}") }
                        ),
                    });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ranges() {
        let adv = json!({"vulns": [{
            "id": "GHSA-test-0001", "summary": "example",
            "database_specific": {"severity": "MODERATE"},
            "affected": [{"package": {"ecosystem": "npm", "name": "@openzeppelin/contracts"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.9.3"}]}]}]
        }]});
        let mut inst = BTreeMap::new();
        inst.insert(
            "@openzeppelin/contracts".to_string(),
            ["4.8.0", "4.9.3", "3.4.2"].iter().map(|s| s.to_string()).collect(),
        );
        let f = matches(&adv, &inst);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, "medium");
        assert!(f[0].message.contains("4.8.0"));
        let last = json!([{"id": "X", "affected": [{"package": {"ecosystem": "npm", "name": "a"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "1.2.0"}]}]}]}]);
        let mut inst = BTreeMap::new();
        inst.insert("a".to_string(), ["1.2.0", "1.2.1"].iter().map(|s| s.to_string()).collect());
        let f = matches(&last, &inst);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, "high");
    }
}
