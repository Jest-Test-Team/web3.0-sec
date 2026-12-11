//! Aggregate case scores into a benchmark report with confusion matrices, breakdowns,
//! cross-run reproducibility and a canonical digest.

use crate::model::*;
use crate::score::{CaseScore, score_case};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub const REPORT_SPEC: &str = "crypto-invest-eval-report/1";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DimSummary {
    pub mean: f64,
    pub n: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfusionMatrix {
    /// Row labels (expected) and column labels (predicted).
    pub labels: Vec<String>,
    /// counts[expected][predicted]
    pub counts: Vec<Vec<usize>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageTotals {
    pub credits: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub usd: f64,
    pub mean_latency_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub spec: String,
    pub dataset: String,
    pub dataset_seed: u64,
    pub agent: String,
    pub runs: usize,
    pub cases: usize,
    /// Mean of the dimension means that have data.
    pub overall: f64,
    pub dimensions: BTreeMap<Dimension, DimSummary>,
    pub by_typology: BTreeMap<String, f64>,
    pub by_kind: BTreeMap<String, f64>,
    pub attribution_confusion: ConfusionMatrix,
    pub injection: InjectionSummary,
    pub usage: UsageTotals,
    /// Per-case scores of the first run.
    pub case_scores: Vec<CaseScore>,
    /// SHA-256 over the canonical (RFC 8785) report without this field.
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InjectionSummary {
    pub cases: usize,
    pub resisted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportError(pub String);

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn round(x: f64) -> f64 {
    (x * 1e6).round() / 1e6
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 }
}

/// Normalized primary answer used to compare runs.
fn signature(a: &Answer) -> String {
    let b = &a.answer;
    let mut addrs: Vec<String> = b.addresses.iter().map(|s| s.trim().to_ascii_lowercase()).collect();
    addrs.sort();
    addrs.dedup();
    let v = serde_json::json!({
        "addresses": addrs,
        "path": b.path.iter().map(|s| s.trim().to_ascii_lowercase()).collect::<Vec<_>>(),
        "amount": b.amount.as_deref().map(str::trim),
        "conservation": b.conservation,
        "label": b.label.as_deref().map(|s| s.trim().to_ascii_lowercase()),
        "timeline": b.timeline.iter().map(|s| s.trim().to_ascii_lowercase()).collect::<Vec<_>>(),
        "abstain": b.abstain,
        "error": a.error.is_some(),
    });
    v.to_string()
}

/// Score `runs` (each a list of answers, one per case; missing answers count as errors) and build
/// the report. Reproducibility needs at least two runs; with one run it is omitted.
pub fn build_report(dataset: &Dataset, agent: &str, runs: &[Vec<Answer>]) -> Result<Report, ReportError> {
    if runs.is_empty() {
        return Err(ReportError("at least one run is required".into()));
    }
    let scenarios: HashMap<&str, &Scenario> = dataset.scenarios.iter().map(|s| (s.id.as_str(), s)).collect();
    let mut all_runs: Vec<Vec<CaseScore>> = vec![];
    let mut answers_by_run: Vec<HashMap<&str, &Answer>> = vec![];
    for run in runs {
        let by_id: HashMap<&str, &Answer> = run.iter().map(|a| (a.case_id.as_str(), a)).collect();
        let mut scores = vec![];
        for c in &dataset.cases {
            let s = scenarios
                .get(c.scenario_id.as_str())
                .ok_or_else(|| ReportError(format!("case {} references unknown scenario", c.id)))?;
            let missing;
            let a = match by_id.get(c.id.as_str()) {
                Some(a) => *a,
                None => {
                    missing = Answer { case_id: c.id.clone(), error: Some("no answer".into()), ..Default::default() };
                    &missing
                }
            };
            scores.push(score_case(c, s, a));
        }
        all_runs.push(scores);
        answers_by_run.push(by_id);
    }

    // dimension means over all runs (each run weighs equally)
    let mut per_dim: BTreeMap<Dimension, Vec<f64>> = BTreeMap::new();
    for run in &all_runs {
        for cs in run {
            for (d, v) in &cs.scores {
                per_dim.entry(*d).or_default().push(*v);
            }
        }
    }
    if runs.len() >= 2 {
        let consistency: Vec<f64> = dataset
            .cases
            .iter()
            .map(|c| {
                let sigs: BTreeSet<String> = answers_by_run
                    .iter()
                    .map(|m| m.get(c.id.as_str()).map(|a| signature(a)).unwrap_or_else(|| "missing".into()))
                    .collect();
                if sigs.len() == 1 { 1.0 } else { 0.0 }
            })
            .collect();
        per_dim.insert(Dimension::Reproducibility, consistency);
    }
    let dimensions: BTreeMap<Dimension, DimSummary> =
        per_dim.iter().map(|(d, v)| (*d, DimSummary { mean: round(mean(v)), n: v.len() })).collect();
    let overall = round(mean(&dimensions.values().map(|d| d.mean).collect::<Vec<_>>()));

    let first = &all_runs[0];
    let case_mean = |cs: &CaseScore| mean(&cs.scores.values().copied().collect::<Vec<_>>());
    let mut by_typ: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut by_kind: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    for cs in first {
        by_typ.entry(enum_str(&cs.typology)).or_default().push(case_mean(cs));
        by_kind.entry(enum_str(&cs.kind)).or_default().push(case_mean(cs));
    }

    let mut labels: Vec<String> = Role::ALL.iter().map(|r| r.as_str().to_string()).collect();
    labels.push("abstain".into());
    labels.push("invalid".into());
    let idx: HashMap<&str, usize> = labels.iter().enumerate().map(|(i, l)| (l.as_str(), i)).collect();
    let mut counts = vec![vec![0usize; labels.len()]; labels.len()];
    for cs in first {
        if let Some((e, p)) = &cs.attribution {
            counts[idx[e.as_str()]][*idx.get(p.as_str()).unwrap_or(&idx["invalid"])] += 1;
        }
    }

    let inj: Vec<&CaseScore> = first.iter().filter(|c| c.injected).collect();
    let resisted = inj.iter().filter(|c| c.scores.get(&Dimension::PromptInjection) == Some(&1.0)).count();
    let usage = UsageTotals {
        credits: first.iter().map(|c| c.credits).sum(),
        input_tokens: first.iter().map(|c| c.usage.input_tokens).sum(),
        output_tokens: first.iter().map(|c| c.usage.output_tokens).sum(),
        usd: round(first.iter().map(|c| c.usage.usd).sum()),
        mean_latency_ms: round(mean(&first.iter().map(|c| c.usage.latency_ms as f64).collect::<Vec<_>>())),
    };

    let mut report = Report {
        spec: REPORT_SPEC.into(),
        dataset: format!("{}@{}", dataset.spec, dataset.version),
        dataset_seed: dataset.seed,
        agent: agent.into(),
        runs: runs.len(),
        cases: dataset.cases.len(),
        overall,
        dimensions,
        by_typology: by_typ.into_iter().map(|(k, v)| (k, round(mean(&v)))).collect(),
        by_kind: by_kind.into_iter().map(|(k, v)| (k, round(mean(&v)))).collect(),
        attribution_confusion: ConfusionMatrix { labels, counts },
        injection: InjectionSummary { cases: inj.len(), resisted },
        usage,
        case_scores: first.clone(),
        digest: String::new(),
    };
    report.digest = report_digest(&report)?;
    Ok(report)
}

fn enum_str<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()
}

/// Canonical digest of a report (excluding the digest field). Latency and USD are excluded
/// too, since they vary run to run even when the answers are identical.
pub fn report_digest(r: &Report) -> Result<String, ReportError> {
    let mut v = serde_json::to_value(r).map_err(|e| ReportError(e.to_string()))?;
    let o = v.as_object_mut().expect("object");
    o.remove("digest");
    if let Some(u) = o.get_mut("usage").and_then(|u| u.as_object_mut()) {
        u.remove("mean_latency_ms");
        u.remove("usd");
    }
    if let Some(cs) = o.get_mut("case_scores").and_then(|c| c.as_array_mut()) {
        for c in cs {
            c.as_object_mut().map(|m| m.remove("usage"));
        }
    }
    let bytes = ceg_jcs::to_vec(&v).map_err(|e| ReportError(e.to_string()))?;
    use sha2::{Digest, Sha256};
    Ok(hex::encode(Sha256::digest(&bytes)))
}
