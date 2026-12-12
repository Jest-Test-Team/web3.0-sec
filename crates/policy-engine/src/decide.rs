//! Pre-transaction Travel Rule decisions.

use crate::bundle::{Action, Bundle, Jurisdiction, Money, requirement};
use crate::decimal::Dec;
use crate::dsl::Val;
use crate::ivms101::{self, Options, PartyFacts};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outgoing,
    Incoming,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WalletType {
    Hosted,
    Unhosted,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Vasp {
    #[serde(default)]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub country: String,
    #[serde(default)]
    pub protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lei: Option<String>,
}

/// One transfer to decide on, before it is broadcast (outgoing) or credited (incoming).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferContext {
    /// Caller's transfer id (kept in the audit trail).
    pub id: String,
    pub direction: Direction,
    /// RFC 3339 UTC.
    pub at: String,
    pub asset: String,
    pub amount: Dec,
    /// Fiat valuation at `at`.
    pub value: Money,
    /// The counterparty VASP (beneficiary VASP for outgoing, originator VASP for incoming).
    #[serde(default)]
    pub counterparty_vasp: Option<Vasp>,
    /// Counterparty wallet type.
    #[serde(default)]
    pub wallet: WalletType,
    #[serde(default)]
    pub wallet_ownership_verified: bool,
    /// IVMS101 IdentityPayload.
    #[serde(default)]
    pub ivms101: Option<Value>,
    /// Screening result, e.g. {"score": 80, "level": "high", "sanctioned": false} (crypto-intel-sdk).
    #[serde(default)]
    pub risk: Option<Value>,
    /// Extra facts for custom rules, available as `extra.*`.
    #[serde(default)]
    pub extra: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Reason {
    pub code: String,
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Applied {
    pub policy_id: String,
    pub policy_version: String,
    pub policy_hash: String,
    pub home: String,
    pub counterparty: String,
    pub threshold: Money,
    pub value_usd: String,
    pub threshold_usd: String,
    pub above_threshold: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Decision {
    pub decision_id: String,
    pub transfer_id: String,
    pub decision: Action,
    pub reasons: Vec<Reason>,
    /// What the VASP must do (transmit data, verify wallet ownership, keep records, ...).
    pub obligations: Vec<String>,
    pub required: Vec<String>,
    pub missing: Vec<String>,
    pub applied: Applied,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ivms101: Option<ivms101::Report>,
    /// `sha256:` of the canonical input (the input itself is not retained: it holds PII).
    pub input_hash: String,
}

fn sha(v: &impl Serialize) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(ceg_jcs::to_vec(v).unwrap_or_default())))
}

fn party_val(p: &PartyFacts) -> Val {
    Val::from_json(&serde_json::to_value(p).unwrap_or_default())
}

fn has(p: &PartyFacts, what: &str) -> bool {
    match what {
        "name" => p.has_name,
        "account" => p.has_account,
        "address" => p.has_address,
        "national_id" => p.has_national_id,
        "customer_id" => p.has_customer_id,
        "birth" => p.has_birth,
        _ => false,
    }
}

/// Decides on a transfer under `bundle`.
pub fn decide(bundle: &Bundle, ctx: &TransferContext) -> Result<Decision, String> {
    let rules = bundle.compile()?;
    let mut reasons: Vec<Reason> = Vec::new();
    let mut obligations: BTreeSet<String> = BTreeSet::new();
    let push = |reasons: &mut Vec<Reason>, code: &str, action: Action, rule: Option<String>, msg: String| {
        reasons.push(Reason { code: code.into(), action, rule, message: msg })
    };

    if !crate::bundle::is_rfc3339_z(&ctx.at) {
        return Err("transfer `at` must be RFC 3339 UTC (…Z)".into());
    }
    if !bundle.is_effective(&ctx.at) {
        push(
            &mut reasons,
            "POLICY_NOT_EFFECTIVE",
            Action::Hold,
            None,
            format!("policy {} {} is not in effect at {}", bundle.id, bundle.version, ctx.at),
        );
    }
    let home: &Jurisdiction = &bundle.jurisdictions[&bundle.home];
    let cp_country = ctx.counterparty_vasp.as_ref().map(|v| v.country.as_str());
    let cp_key = bundle.jurisdiction_of(cp_country).to_string();
    let cp = &bundle.jurisdictions[&cp_key];

    let value_usd = bundle.to_usd(&ctx.value)?;
    let threshold_usd = bundle.to_usd(&home.threshold)?;
    let above = value_usd >= threshold_usd;
    let reqs = if above { &home.required_above } else { &home.required_below };

    // IVMS101.
    let report = ctx.ivms101.as_ref().map(|p| {
        ivms101::validate(
            p,
            &Options {
                require_originator: true,
                require_beneficiary: true,
                require_vasps: false,
                today: Some(ctx.at[..10].to_string()),
            },
        )
    });
    let empty = Value::Null;
    let payload = ctx.ivms101.as_ref().unwrap_or(&empty);
    let orig = ivms101::party_facts(payload, "originator", "originatorPersons");
    let bene = ivms101::party_facts(payload, "beneficiary", "beneficiaryPersons");
    let collect = ctx.wallet != crate::decide::WalletType::Unhosted || home.unhosted.collect_data;
    let mut required = Vec::new();
    let mut missing = Vec::new();
    if collect {
        for (who, list, facts) in [("originator", &reqs.originator, &orig), ("beneficiary", &reqs.beneficiary, &bene)] {
            for r in list {
                let alts = requirement(r)?;
                required.push(format!("{who}.{r}"));
                if !alts.iter().any(|a| has(facts, a)) {
                    missing.push(format!("{who}.{r}"));
                }
            }
        }
    }
    if !required.is_empty() && ctx.ivms101.is_none() {
        push(
            &mut reasons,
            "IVMS101_MISSING",
            home.incomplete_action,
            None,
            "Travel Rule data (IVMS101) is required for this transfer but was not provided".into(),
        );
    } else if !missing.is_empty() {
        push(
            &mut reasons,
            "REQUIRED_DATA_MISSING",
            home.incomplete_action,
            None,
            format!("missing: {}", missing.join(", ")),
        );
    }
    if let Some(r) = &report {
        if !r.valid {
            let codes: BTreeSet<&str> =
                r.issues.iter().filter(|i| i.severity == ivms101::Severity::Error).map(|i| i.code.as_str()).collect();
            push(
                &mut reasons,
                "IVMS101_INVALID",
                home.incomplete_action,
                None,
                format!("{} IVMS101 error(s): {}", r.errors, codes.into_iter().collect::<Vec<_>>().join(", ")),
            );
        }
    }

    // Wallet type.
    match ctx.wallet {
        WalletType::Unhosted => {
            obligations.insert("assess_unhosted_wallet_risk".into());
            if let Some(m) = &home.unhosted.ownership_verification_above {
                if value_usd > bundle.to_usd(m)? && !ctx.wallet_ownership_verified {
                    obligations.insert("verify_wallet_ownership".into());
                    push(
                        &mut reasons,
                        "UNHOSTED_OWNERSHIP_UNVERIFIED",
                        Action::Hold,
                        None,
                        format!(
                            "transfers with an unhosted wallet above {} {} need verified wallet ownership",
                            m.amount, m.currency
                        ),
                    );
                }
            }
        }
        WalletType::Unknown => push(
            &mut reasons,
            "WALLET_TYPE_UNKNOWN",
            Action::Review,
            None,
            "counterparty wallet type is unknown: run VASP discovery or attribution first".into(),
        ),
        WalletType::Hosted => {
            match &ctx.counterparty_vasp {
                None => push(
                    &mut reasons,
                    "COUNTERPARTY_VASP_UNKNOWN",
                    Action::Review,
                    None,
                    "hosted wallet but the counterparty VASP is not identified".into(),
                ),
                Some(v) => {
                    if !cp.travel_rule_in_force {
                        obligations.insert("record_sunrise_exception".into());
                        push(
                            &mut reasons,
                            "COUNTERPARTY_SUNRISE",
                            home.sunrise_action,
                            None,
                            format!(
                                "counterparty jurisdiction {} ({}) has not implemented the Travel Rule",
                                cp.name, v.country
                            ),
                        );
                    }
                    if above
                        && !bundle.protocols.is_empty()
                        && !v.protocols.iter().any(|p| bundle.protocols.contains(p))
                    {
                        push(
                            &mut reasons,
                            "NO_INTEROPERABLE_PROTOCOL",
                            Action::Review,
                            None,
                            format!(
                                "no Travel Rule protocol in common with {} (ours: {})",
                                v.name.clone().unwrap_or(v.id.clone()),
                                bundle.protocols.join(", ")
                            ),
                        );
                    }
                }
            }
            if above {
                obligations.insert(match ctx.direction {
                    Direction::Outgoing => "transmit_travel_rule_data".into(),
                    Direction::Incoming => "screen_received_travel_rule_data".into(),
                });
            }
        }
    }
    obligations.insert("record_keeping".into());

    // Facts for DSL rules. Only booleans, countries and amounts: no PII.
    let mut facts = Val::Map(Default::default());
    let dir = match ctx.direction {
        Direction::Outgoing => "outgoing",
        Direction::Incoming => "incoming",
    };
    facts.set("transfer.direction", Val::Str(dir.into()));
    facts.set("transfer.asset", Val::Str(ctx.asset.clone()));
    facts.set("transfer.amount", Val::Num(ctx.amount.clone()));
    facts.set("transfer.value", Val::Num(ctx.value.amount.clone()));
    facts.set("transfer.currency", Val::Str(ctx.value.currency.clone()));
    facts.set("transfer.value_usd", Val::Num(value_usd.clone()));
    facts.set("transfer.above_threshold", Val::Bool(above));
    facts.set("threshold.amount", Val::Num(home.threshold.amount.clone()));
    facts.set("threshold.currency", Val::Str(home.threshold.currency.clone()));
    facts.set("threshold.usd", Val::Num(threshold_usd.clone()));
    facts.set("home.jurisdiction", Val::Str(bundle.home.clone()));
    facts.set("counterparty.jurisdiction", Val::Str(cp_key.clone()));
    facts.set("counterparty.country", cp_country.map(|c| Val::Str(c.into())).unwrap_or(Val::Null));
    facts.set("counterparty.travel_rule_in_force", Val::Bool(cp.travel_rule_in_force));
    facts.set(
        "counterparty.protocols",
        Val::List(ctx.counterparty_vasp.iter().flat_map(|v| v.protocols.iter().map(|p| Val::Str(p.clone()))).collect()),
    );
    facts.set("counterparty.vasp", ctx.counterparty_vasp.as_ref().map(|v| Val::Str(v.id.clone())).unwrap_or(Val::Null));
    facts.set("wallet.type", Val::Str(format!("{:?}", ctx.wallet).to_lowercase()));
    facts.set("wallet.ownership_verified", Val::Bool(ctx.wallet_ownership_verified));
    facts.set("originator", party_val(&orig));
    facts.set("beneficiary", party_val(&bene));
    facts.set("ivms.present", Val::Bool(ctx.ivms101.is_some()));
    facts.set("ivms.valid", Val::Bool(report.as_ref().is_some_and(|r| r.valid)));
    facts.set("ivms.errors", Val::Num(Dec::parse(&report.as_ref().map(|r| r.errors).unwrap_or(0).to_string())?));
    facts.set("risk", ctx.risk.as_ref().map(Val::from_json).unwrap_or(Val::Null));
    facts.set("extra", ctx.extra.as_ref().map(Val::from_json).unwrap_or(Val::Null));

    for (rule, expr) in &rules {
        if !rule.directions.is_empty() && !rule.directions.iter().any(|d| d == dir) {
            continue;
        }
        match expr.test(&facts) {
            Ok(true) => {
                push(&mut reasons, "RULE", rule.then, Some(rule.id.clone()), rule.reason.clone());
                obligations.extend(rule.obligations.iter().cloned());
            }
            Ok(false) => {}
            Err(e) => push(
                &mut reasons,
                "RULE_ERROR",
                Action::Hold,
                Some(rule.id.clone()),
                format!("rule could not be evaluated (fail-closed): {e}"),
            ),
        }
    }

    let decision = reasons.iter().map(|r| r.action).max().unwrap_or(Action::Allow);
    let policy_hash = bundle.hash();
    let input_hash = sha(ctx);
    let decision_id = sha(&(&policy_hash, &input_hash))[7..39].to_string();
    Ok(Decision {
        decision_id,
        transfer_id: ctx.id.clone(),
        decision,
        reasons,
        obligations: obligations.into_iter().collect(),
        required,
        missing,
        applied: Applied {
            policy_id: bundle.id.clone(),
            policy_version: bundle.version.clone(),
            policy_hash,
            home: bundle.home.clone(),
            counterparty: cp_key,
            threshold: home.threshold.clone(),
            value_usd: value_usd.to_string(),
            threshold_usd: threshold_usd.to_string(),
            above_threshold: above,
        },
        ivms101: report,
        input_hash,
    })
}
