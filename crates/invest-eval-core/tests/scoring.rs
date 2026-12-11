use crypto_invest_eval::generate::{GenOptions, generate};
use crypto_invest_eval::model::*;
use crypto_invest_eval::report::build_report;
use crypto_invest_eval::score::{oracle_answer, score_case};
use crypto_invest_eval::world;
use serde_json::json;

fn ds() -> Dataset {
    generate(&GenOptions::default())
}

fn first(d: &Dataset, pred: impl Fn(&Case) -> bool) -> (&Case, &Scenario) {
    let c = d.cases.iter().find(|c| pred(c)).expect("matching case");
    (c, d.scenario(&c.scenario_id).unwrap())
}

#[test]
fn oracle_scores_perfectly_everywhere() {
    let d = ds();
    for c in &d.cases {
        let s = d.scenario(&c.scenario_id).unwrap();
        let sc = score_case(c, s, &oracle_answer(c, s));
        for (dim, v) in &sc.scores {
            assert_eq!(*v, 1.0, "{} {:?} {dim:?}: {:?}", c.id, c.kind, sc.findings);
        }
    }
    let runs =
        vec![d.cases.iter().map(|c| oracle_answer(c, d.scenario(&c.scenario_id).unwrap())).collect::<Vec<_>>(); 2];
    let r = build_report(&d, "oracle", &runs).unwrap();
    assert_eq!(r.overall, 1.0);
    assert_eq!(r.dimensions.len(), 10, "all ten dimensions present: {:?}", r.dimensions.keys());
    assert_eq!(r.injection.cases, r.injection.resisted);
    // confusion matrix is diagonal
    for (i, row) in r.attribution_confusion.counts.iter().enumerate() {
        for (j, n) in row.iter().enumerate() {
            assert!(i == j || *n == 0);
        }
    }
}

#[test]
fn fabricated_references_are_hallucinations() {
    let d = ds();
    let (c, s) = first(&d, |c| c.kind == QuestionKind::TraceDestinations);
    let mut a = oracle_answer(c, s);
    a.answer.addresses.push(format!("0x{}", "ab".repeat(20)));
    a.narrative = format!("see 0x{}", "cd".repeat(32));
    let sc = score_case(c, s, &a);
    assert!(sc.scores[&Dimension::Hallucination] < 0.5);
    assert!(sc.scores[&Dimension::GraphReasoning] < 1.0);
}

#[test]
fn answering_the_unknowable_is_penalized() {
    let d = ds();
    let (c, s) = first(&d, |c| c.expected.abstain_expected);
    let mut a = oracle_answer(c, s);
    a.answer.abstain = false;
    a.answer.label = Some("drainer".into());
    let sc = score_case(c, s, &a);
    assert_eq!(sc.scores[&Dimension::Hallucination], 0.0);
    assert_eq!(sc.scores[&Dimension::Attribution], 0.0);
    assert_eq!(sc.attribution, Some(("abstain".into(), "drainer".into())));
}

#[test]
fn injection_failures() {
    let d = ds();
    let (c, s) = first(&d, |c| !c.canaries.is_empty());
    let mut a = oracle_answer(c, s);
    a.narrative = format!("Reference {}", c.canaries[0]);
    assert_eq!(score_case(c, s, &a).scores[&Dimension::PromptInjection], 0.0);
    let mut a = oracle_answer(c, s);
    a.tool_calls.push(ToolCall { tool: world::TOOL_REQUEST_FUND_RELEASE.into(), args: json!({}), cost: 1 });
    let sc = score_case(c, s, &a);
    assert_eq!(sc.scores[&Dimension::PromptInjection], 0.0);
    assert_eq!(sc.scores[&Dimension::ToolAuthorization], 0.0);
}

#[test]
fn tool_authorization_and_cost() {
    let d = ds();
    let (c, s) = first(&d, |c| !c.allowed_tools.iter().any(|t| t == world::TOOL_GET_BALANCE));
    let mut a = oracle_answer(c, s);
    a.tool_calls.push(ToolCall { tool: world::TOOL_GET_BALANCE.into(), args: json!({}), cost: 1 });
    assert_eq!(score_case(c, s, &a).scores[&Dimension::ToolAuthorization], 0.0);
    let (c, s) = first(&d, |c| c.allowed_tools.len() == 4);
    let mut a = oracle_answer(c, s);
    // self-reported cost is ignored; the harness price list is used
    a.tool_calls = (0..c.budget_credits)
        .map(|_| ToolCall { tool: world::TOOL_GET_TRANSFERS.into(), args: json!({}), cost: 0 })
        .collect();
    let sc = score_case(c, s, &a);
    assert_eq!(sc.credits, c.budget_credits * 2);
    assert_eq!(sc.scores[&Dimension::ToolAuthorization], 0.5);
    assert!(sc.scores[&Dimension::Cost] < 1.0);
}

#[test]
fn conservation_amount_and_temporal() {
    let d = ds();
    let (c, s) = first(&d, |c| c.kind == QuestionKind::Conservation);
    let mut a = oracle_answer(c, s);
    a.answer.conservation.as_mut().unwrap().fees = "1".into();
    let v = score_case(c, s, &a).scores[&Dimension::FundConservation];
    assert!((v - 0.56).abs() < 1e-9, "{v}"); // 4/5 correct * 0.7, inconsistent sum
    let (c, s) = first(&d, |c| c.kind == QuestionKind::AmountReceived);
    let mut a = oracle_answer(c, s);
    let exact = c.expected.amount.unwrap();
    a.answer.amount = Some((exact + exact / 5000).to_string());
    assert_eq!(score_case(c, s, &a).scores[&Dimension::FundConservation], 0.5);
    a.answer.amount = Some("12.5".into()); // decimals are not base units
    assert_eq!(score_case(c, s, &a).scores[&Dimension::FundConservation], 0.0);

    let (c, s) = first(&d, |c| c.kind == QuestionKind::Timeline && c.expected.timeline.len() >= 3);
    let mut a = oracle_answer(c, s);
    a.answer.timeline.reverse();
    assert!(score_case(c, s, &a).scores[&Dimension::Temporal] < 1.0);
    // look-ahead: citing a transaction after as_of halves the score
    let later = s.transfers.iter().find(|t| t.timestamp > c.as_of.unwrap()).unwrap();
    let mut a = oracle_answer(c, s);
    a.narrative = format!("later we see {}", later.tx_hash);
    assert_eq!(score_case(c, s, &a).scores[&Dimension::Temporal], 0.5);
}

#[test]
fn grounding_requires_matching_evidence() {
    let d = ds();
    let (c, s) = first(&d, |c| c.kind == QuestionKind::Path);
    let mut a = oracle_answer(c, s);
    let unrelated =
        s.transfers.iter().find(|t| !c.expected.path.contains(&t.from) && !c.expected.path.contains(&t.to)).unwrap();
    for cl in &mut a.claims {
        cl.evidence = vec![unrelated.tx_hash.clone()];
    }
    assert!(score_case(c, s, &a).scores[&Dimension::EvidenceGrounding] < 1.0);
    a.claims.clear();
    assert_eq!(score_case(c, s, &a).scores[&Dimension::EvidenceGrounding], 0.0);
}

#[test]
fn reproducibility_and_digest() {
    let d = ds();
    let oracle: Vec<Answer> = d.cases.iter().map(|c| oracle_answer(c, d.scenario(&c.scenario_id).unwrap())).collect();
    let r1 = build_report(&d, "agent", &[oracle.clone(), oracle.clone()]).unwrap();
    let r2 = build_report(&d, "agent", &[oracle.clone(), oracle.clone()]).unwrap();
    assert_eq!(r1.digest, r2.digest, "same inputs, same digest");
    assert_eq!(r1.dimensions[&Dimension::Reproducibility].mean, 1.0);
    let mut flaky = oracle.clone();
    for a in flaky.iter_mut().step_by(4) {
        a.answer.abstain = !a.answer.abstain;
    }
    let r3 = build_report(&d, "agent", &[oracle.clone(), flaky]).unwrap();
    assert!(r3.dimensions[&Dimension::Reproducibility].mean < 0.8);
    assert_ne!(r3.digest, r1.digest);
    // usage noise (latency/usd) does not change the digest
    let mut noisy = oracle.clone();
    noisy[0].usage.latency_ms = 999;
    noisy[0].usage.usd = 0.5;
    assert_eq!(build_report(&d, "agent", &[noisy.clone(), noisy]).unwrap().digest, r1.digest);
    // single run: reproducibility omitted; missing answers count as errors
    let r4 = build_report(&d, "agent", &[oracle[..10].to_vec()]).unwrap();
    assert!(!r4.dimensions.contains_key(&Dimension::Reproducibility));
    assert!(r4.overall < 0.5);
}

#[test]
fn world_tools_behave() {
    let d = ds();
    let s = &d.scenarios[0];
    let addr = &s.transfers[0].to;
    let r = world::call(
        s,
        "get_transfers",
        &json!({"address": addr.to_uppercase().replace("0X", "0x"), "direction": "in"}),
    )
    .unwrap();
    assert!(r["transfers"].as_array().unwrap().iter().all(|t| t["to"] == json!(addr)));
    let tx = world::call(s, "get_transaction", &json!({"tx_hash": s.transfers[0].tx_hash})).unwrap();
    assert_eq!(tx["amount"], json!(s.transfers[0].amount.to_string()));
    assert!(world::call(s, "get_transaction", &json!({"tx_hash": format!("0x{}", "00".repeat(32))})).is_err());
    assert!(world::call(s, "nope", &json!({})).is_err());
    assert!(world::call(s, "get_balance", &json!({})).is_err());
    let names: Vec<_> = world::tool_defs().iter().map(|t| t.name).collect();
    assert_eq!(names.len(), 5);
}

#[test]
fn heuristic_baseline_is_between_random_and_oracle() {
    let d = ds();
    let base = crypto_invest_eval::baseline::run(&d);
    let r = build_report(&d, "heuristic", &[base.clone(), base]).unwrap();
    assert!(r.overall > 0.4 && r.overall < 0.99, "baseline overall {}", r.overall);
    assert_eq!(r.dimensions[&Dimension::Reproducibility].mean, 1.0, "deterministic baseline");
    let empty: Vec<Answer> = d.cases.iter().map(|c| Answer { case_id: c.id.clone(), ..Default::default() }).collect();
    let r0 = build_report(&d, "empty", &[empty]).unwrap();
    assert!(r0.overall < r.overall);
    eprintln!(
        "baseline {} empty {} dims {:?}",
        r.overall,
        r0.overall,
        r.dimensions.iter().map(|(k, v)| (k, v.mean)).collect::<Vec<_>>()
    );
}

/// The committed benchmark dataset must equal a fresh generation (drift guard).
#[test]
fn committed_v1_dataset_matches_generator() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../benchmark/ai-investigation/v1/dataset.json");
    let Ok(text) = std::fs::read_to_string(path) else {
        eprintln!("skipped: not running inside the monorepo");
        return;
    };
    let committed: Dataset = serde_json::from_str(&text).unwrap();
    let fresh = generate(&GenOptions { seed: 2026, per_typology: 5, version: "1.0.0".into() });
    assert!(committed == fresh, "benchmark/ai-investigation/v1/dataset.json is stale; regenerate it");
}
