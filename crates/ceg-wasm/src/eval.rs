//! `eval.*` operations (N2 crypto-invest-eval). Hosts drive agents and record tool calls; the
//! dataset, tool world, scoring and reports all run here.

use ceg_types::AbiError;
use ceg_wasm_abi::{Registry, err};
use crypto_invest_eval::generate::{GenOptions, generate};
use crypto_invest_eval::model::{Answer, Case, Dataset, Scenario};
use crypto_invest_eval::{baseline, html, report, score, world};
use serde::Deserialize;
use serde_json::Value;

fn bad(e: impl std::fmt::Display) -> AbiError {
    err("invalid_input", e)
}

#[derive(Deserialize)]
#[serde(default)]
struct GenIn {
    seed: u64,
    per_typology: usize,
    version: String,
}

impl Default for GenIn {
    fn default() -> Self {
        let d = GenOptions::default();
        GenIn { seed: d.seed, per_typology: d.per_typology, version: d.version }
    }
}

#[derive(Deserialize)]
struct CallIn {
    scenario: Scenario,
    tool: String,
    #[serde(default)]
    args: Value,
}

#[derive(Deserialize)]
struct ScoreIn {
    case: Case,
    scenario: Scenario,
    answer: Answer,
}

#[derive(Deserialize)]
struct ReportIn {
    dataset: Dataset,
    agent: String,
    runs: Vec<Vec<Answer>>,
}

#[derive(Deserialize)]
struct CaseIn {
    case: Case,
    scenario: Scenario,
}

pub fn ops(r: Registry) -> Registry {
    r.op("eval.generate", |i: Option<GenIn>| {
        let i = i.unwrap_or_default();
        if i.per_typology == 0 || i.per_typology > 200 {
            return Err(bad("per_typology must be 1..=200"));
        }
        Ok(generate(&GenOptions { seed: i.seed, per_typology: i.per_typology, version: i.version }))
    })
    .op("eval.tools", |_: Value| Ok::<_, AbiError>(world::tool_defs()))
    .op("eval.cost", |tool: String| Ok::<_, AbiError>(world::cost(&tool)))
    .op("eval.call", |i: CallIn| world::call(&i.scenario, &i.tool, &i.args).map_err(|e| err("tool_error", e)))
    .op("eval.score_case", |i: ScoreIn| Ok::<_, AbiError>(score::score_case(&i.case, &i.scenario, &i.answer)))
    .op("eval.report", |i: ReportIn| report::build_report(&i.dataset, &i.agent, &i.runs).map_err(bad))
    .op("eval.html", |r: report::Report| Ok::<_, AbiError>(html::render(&r)))
    .op("eval.oracle", |i: CaseIn| Ok::<_, AbiError>(score::oracle_answer(&i.case, &i.scenario)))
    .op("eval.baseline", |i: CaseIn| Ok::<_, AbiError>(baseline::answer(&i.case, &i.scenario)))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn call(op: &str, input: Value) -> Value {
        serde_json::from_slice(&crate::registry().dispatch(op, input.to_string().as_bytes())).unwrap()
    }

    #[test]
    fn generate_score_report_through_abi() {
        let d = call("eval.generate", json!({"seed": 5, "per_typology": 1}))["ok"].clone();
        let c = d["cases"][0].clone();
        let s = d["scenarios"].as_array().unwrap().iter().find(|s| s["id"] == c["scenario_id"]).unwrap().clone();
        let a = call("eval.oracle", json!({"case": c, "scenario": s}))["ok"].clone();
        let sc = call("eval.score_case", json!({"case": c, "scenario": s, "answer": a}))["ok"].clone();
        assert!(sc["scores"].as_object().unwrap().values().all(|v| v == 1.0), "{sc}");
        let t = call(
            "eval.call",
            json!({"scenario": s, "tool": "get_address_info", "args": {"address": s["entities"][0]["address"]}}),
        );
        assert!(t["ok"]["address"].is_string());
        assert_eq!(call("eval.call", json!({"scenario": s, "tool": "nope"}))["err"]["code"], "tool_error");
        let answers: Vec<Value> = d["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                let s = d["scenarios"].as_array().unwrap().iter().find(|s| s["id"] == c["scenario_id"]).unwrap();
                call("eval.baseline", json!({"case": c, "scenario": s}))["ok"].clone()
            })
            .collect();
        let r = call("eval.report", json!({"dataset": d, "agent": "b", "runs": [answers]}))["ok"].clone();
        assert!(r["overall"].as_f64().unwrap() > 0.3);
        let h = call("eval.html", r)["ok"].clone();
        assert!(h.as_str().unwrap().starts_with("<!DOCTYPE html>"));
        assert_eq!(call("eval.generate", json!({"per_typology": 0}))["err"]["code"], "invalid_input");
        assert_eq!(call("eval.tools", json!(null))["ok"].as_array().unwrap().len(), 5);
    }
}
