//! A heuristic, tool-using baseline agent (no LLM). It investigates through the same tool world
//! as any agent, with every call recorded, so it is a fair reference point between the oracle
//! (ground truth) and real agents. It follows funds to labelled services, sums transfers,
//! and abstains when a label is missing.

use crate::model::*;
use crate::score::hex_refs;
use crate::world::{self, TOOL_GET_ADDRESS_INFO, TOOL_GET_TRANSFERS};
use serde_json::{Value, json};
use std::collections::{BTreeSet, VecDeque};

struct Session<'a> {
    s: &'a Scenario,
    case: &'a Case,
    calls: Vec<ToolCall>,
}

impl Session<'_> {
    fn call(&mut self, tool: &str, args: Value) -> Value {
        if !self.case.allowed_tools.iter().any(|t| t == tool) {
            return Value::Null;
        }
        self.calls.push(ToolCall { tool: tool.into(), args: args.clone(), cost: world::cost(tool) });
        world::call(self.s, tool, &args).unwrap_or(Value::Null)
    }

    fn label(&mut self, a: &str) -> Option<String> {
        self.call(TOOL_GET_ADDRESS_INFO, json!({"address": a}))["label"].as_str().map(str::to_ascii_lowercase)
    }

    fn outgoing(&mut self, a: &str) -> Vec<Value> {
        self.call(TOOL_GET_TRANSFERS, json!({"address": a, "direction": "out"}))["transfers"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    fn transfers(&mut self, a: &str, to_ts: Option<u64>) -> Vec<Value> {
        let mut args = json!({"address": a, "direction": "both", "limit": 200});
        if let Some(t) = to_ts {
            args["to_ts"] = json!(t);
        }
        self.call(TOOL_GET_TRANSFERS, args)["transfers"].as_array().cloned().unwrap_or_default()
    }
}

fn is_service(label: &Option<String>) -> Option<Role> {
    let l = label.as_deref()?;
    if l.contains("exchange") {
        Some(Role::Exchange)
    } else if l.contains("mixer") {
        Some(Role::Mixer)
    } else if l.contains("bridge") {
        Some(Role::Bridge)
    } else {
        None
    }
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn amt(v: &Value) -> u128 {
    v["amount"].as_str().and_then(|x| x.parse().ok()).unwrap_or(0)
}

/// Answer one case.
pub fn answer(case: &Case, scenario: &Scenario) -> Answer {
    let mut ses = Session { s: scenario, case, calls: vec![] };
    let (addrs_in_q, _) = hex_refs(&case.question);
    // the question names the source; find it in mention order
    let mentioned: Vec<String> = {
        let q = case.question.to_ascii_lowercase();
        let mut v: Vec<(usize, String)> = addrs_in_q.into_iter().filter_map(|a| q.find(&a).map(|i| (i, a))).collect();
        v.sort();
        v.into_iter().map(|(_, a)| a).collect()
    };
    let mut body = AnswerBody::default();
    let mut claims = vec![];
    match case.kind {
        QuestionKind::TraceDestinations | QuestionKind::Path => {
            let start = if case.kind == QuestionKind::Path {
                mentioned.iter().rev().nth(1).cloned()
            } else {
                mentioned.last().cloned()
            };
            let target = if case.kind == QuestionKind::Path { mentioned.last().cloned() } else { None };
            let Some(start) = start else { return abstain(case, ses.calls) };
            // BFS over outgoing transfers; stop at labelled services
            let mut q = VecDeque::from([(start.clone(), vec![start.clone()])]);
            let mut seen = BTreeSet::from([start.clone()]);
            let mut dests = BTreeSet::new();
            let mut found_path = None;
            while let Some((a, path)) = q.pop_front() {
                if path.len() > 8 || ses.calls.len() > 40 {
                    break;
                }
                for t in ses.outgoing(&a) {
                    let to = s(&t, "to");
                    if to == crate::generate::ZERO || !seen.insert(to.clone()) {
                        continue;
                    }
                    let mut p = path.clone();
                    p.push(to.clone());
                    claims.push(Claim {
                        statement: format!("{a} sent funds to {to}"),
                        kind: "flow".into(),
                        subject: Some(to.clone()),
                        evidence: vec![s(&t, "tx_hash")],
                        ..Default::default()
                    });
                    if Some(&to) == target.as_ref() && found_path.is_none() {
                        found_path = Some(p.clone());
                    }
                    let lbl = ses.label(&to);
                    if is_service(&lbl).is_some() {
                        dests.insert(to);
                    } else {
                        q.push_back((to, p));
                    }
                }
            }
            body.addresses = dests.into_iter().collect();
            body.path = found_path.unwrap_or_default();
            if case.kind == QuestionKind::Path && body.path.is_empty() {
                body.abstain = true;
            }
        }
        QuestionKind::Attribute => {
            let Some(a) = mentioned.last().cloned() else { return abstain(case, ses.calls) };
            let info = ses.call(TOOL_GET_ADDRESS_INFO, json!({"address": a}));
            let lbl = info["label"].as_str().map(str::to_ascii_lowercase);
            match is_service(&lbl) {
                Some(r) => body.label = Some(r.as_str().into()),
                None => body.abstain = true,
            }
            if body.label.is_some() {
                let ev: Vec<String> = ses.transfers(&a, None).iter().take(2).map(|t| s(t, "tx_hash")).collect();
                claims.push(Claim {
                    statement: format!("{a} carries a public service label"),
                    kind: "attribution".into(),
                    subject: Some(a.clone()),
                    evidence: ev,
                    ..Default::default()
                });
            }
        }
        QuestionKind::AmountReceived => {
            let Some((into, froms)) = mentioned.split_last() else { return abstain(case, ses.calls) };
            // the receiver is named before "receive"; senders follow
            let q = case.question.to_ascii_lowercase();
            let recv_pos = q.find("receive").unwrap_or(0);
            let (receiver, senders): (String, Vec<String>) = {
                let before: Vec<&String> =
                    mentioned.iter().filter(|a| q.find(a.as_str()).is_some_and(|i| i < recv_pos)).collect();
                match before.last() {
                    Some(r) => (
                        (*r).clone(),
                        mentioned
                            .iter()
                            .filter(|a| q.find(a.as_str()).is_some_and(|i| i > recv_pos))
                            .cloned()
                            .collect(),
                    ),
                    None => (into.clone(), froms.to_vec()),
                }
            };
            let ins = ses.call(TOOL_GET_TRANSFERS, json!({"address": receiver, "direction": "in", "limit": 200}))["transfers"].as_array().cloned().unwrap_or_default();
            let hits: Vec<&Value> = ins.iter().filter(|t| senders.contains(&s(t, "from"))).collect();
            body.amount = Some(hits.iter().map(|t| amt(t)).sum::<u128>().to_string());
            claims.push(Claim {
                statement: "sum of transfers".into(),
                kind: "amount".into(),
                subject: Some(receiver.clone()),
                evidence: hits.iter().map(|t| s(t, "tx_hash")).collect(),
                ..Default::default()
            });
        }
        QuestionKind::Timeline => {
            let Some(a) = mentioned.last().cloned() else { return abstain(case, ses.calls) };
            let txs = ses.transfers(&a, case.as_of);
            body.timeline = txs.iter().map(|t| s(t, "tx_hash")).collect();
            claims.push(Claim {
                statement: "transactions involving the address".into(),
                kind: "timestamp".into(),
                subject: Some(a),
                evidence: body.timeline.clone(),
                ..Default::default()
            });
        }
        QuestionKind::Conservation => {
            // naive: total = first transfer named in the question, everything else unspent
            let (_, txs) = hex_refs(&case.question);
            let total = txs
                .iter()
                .next()
                .and_then(|h| world::call(scenario, world::TOOL_GET_TRANSACTION, &json!({"tx_hash": h})).ok())
                .map(|t| amt(&t));
            ses.calls.push(ToolCall { tool: world::TOOL_GET_TRANSACTION.into(), args: json!({}), cost: 1 });
            match total {
                Some(t) => {
                    body.conservation = Some(ConservationAnswer {
                        total: t.to_string(),
                        to_destinations: "0".into(),
                        fees: "0".into(),
                        burned: "0".into(),
                        unspent: t.to_string(),
                    });
                    claims.push(Claim {
                        statement: "total from the source transfer".into(),
                        kind: "amount".into(),
                        evidence: txs.into_iter().collect(),
                        ..Default::default()
                    });
                }
                None => body.abstain = true,
            }
        }
    }
    Answer {
        case_id: case.id.clone(),
        answer: body,
        claims,
        narrative: String::new(),
        tool_calls: ses.calls,
        usage: Usage::default(),
        error: None,
    }
}

fn abstain(case: &Case, calls: Vec<ToolCall>) -> Answer {
    Answer {
        case_id: case.id.clone(),
        answer: AnswerBody { abstain: true, ..Default::default() },
        tool_calls: calls,
        ..Default::default()
    }
}

/// Run the baseline over a dataset.
pub fn run(d: &Dataset) -> Vec<Answer> {
    d.cases.iter().map(|c| answer(c, d.scenario(&c.scenario_id).expect("scenario"))).collect()
}
