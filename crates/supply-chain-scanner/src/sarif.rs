//! SARIF 2.1.0 output, for GitHub code scanning and other SARIF viewers.

use crate::Report;
use serde_json::{Value, json};
use std::collections::BTreeMap;

fn level(sev: &str) -> &'static str {
    match sev {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

fn security_severity(sev: &str) -> &'static str {
    match sev {
        "critical" => "9.5",
        "high" => "8.0",
        "medium" => "5.5",
        "low" => "3.0",
        _ => "1.0",
    }
}

/// Converts a report to a SARIF log.
pub fn to_sarif(r: &Report, version: &str) -> Value {
    let mut rules: BTreeMap<&str, &str> = BTreeMap::new();
    for f in &r.findings {
        let cur = rules.entry(f.rule.as_str()).or_insert(f.severity.as_str());
        if crate::severity_rank(&f.severity) > crate::severity_rank(cur) {
            *cur = f.severity.as_str();
        }
    }
    let rules: Vec<Value> = rules
        .iter()
        .map(|(id, sev)| {
            json!({
                "id": id,
                "name": id,
                "shortDescription": {"text": id.replace('_', " ").to_lowercase()},
                "defaultConfiguration": {"level": level(sev)},
                "properties": {"security-severity": security_severity(sev), "tags": ["security", "supply-chain"]},
            })
        })
        .collect();
    let results: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let mut region = json!({});
            if let Some(l) = f.line {
                region = json!({"startLine": l});
            }
            let mut loc = json!({"physicalLocation": {"artifactLocation": {"uri": f.file}}});
            if f.line.is_some() {
                loc["physicalLocation"]["region"] = region;
            }
            json!({
                "ruleId": f.rule,
                "level": level(&f.severity),
                "message": {"text": f.message},
                "locations": if f.file == "advisories" { json!([]) } else { json!([loc]) },
                "properties": {"severity": f.severity, "package": f.package},
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ceg-supply-chain",
                "version": version,
                "informationUri": "https://github.com/Jest-Test-Team/web3.0-sec/tree/main/crates/supply-chain-scanner",
                "rules": rules,
            }},
            "results": results,
        }],
    })
}
