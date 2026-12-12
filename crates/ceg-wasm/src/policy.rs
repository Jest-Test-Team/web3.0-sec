//! `policy.*` operations (H8 Travel Rule Policy Engine): IVMS101 validation, decisions under
//! versioned (optionally signed) policy bundles, policy lint/diff/sign, and the audit chain.

use ceg_policy::audit::{self, Record};
use ceg_policy::bundle::{self, Bundle, SignedBundle};
use ceg_policy::decide::{Decision, TransferContext};
use ceg_policy::dsl;
use ceg_policy::ivms101::{self, Options};
use ceg_signing::{KeyFile, TrustStore, VerifyPolicy};
use ceg_types::AbiError;
use ceg_wasm_abi::{Registry, err};
use serde::Deserialize;
use serde_json::{Value, json};

fn inv(e: impl std::fmt::Display) -> AbiError {
    err("invalid_input", e)
}

/// A plain bundle, or a signed one (`{"bundle": …, "signatures": […]}`).
#[derive(Deserialize)]
#[serde(untagged)]
enum AnyBundle {
    Signed(Box<SignedBundle>),
    Plain(Box<Bundle>),
}

/// Resolves the bundle; with `trust`, a valid signature is mandatory.
fn resolve(b: AnyBundle, trust: Option<&TrustStore>) -> Result<Bundle, AbiError> {
    match (b, trust) {
        (AnyBundle::Signed(sb), Some(t)) => {
            let rep = bundle::verify(&sb, t, &VerifyPolicy::default()).map_err(inv)?;
            if !rep.ok {
                return Err(err("policy_signature_invalid", rep.policy_failures.join("; ")));
            }
            Ok(sb.bundle)
        }
        (AnyBundle::Signed(sb), None) => Ok(sb.bundle.clone()),
        (AnyBundle::Plain(_), Some(_)) => {
            Err(err("policy_unsigned", "a trust store was given but the policy is not signed"))
        }
        (AnyBundle::Plain(b), None) => Ok(*b),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Validate {
    payload: Value,
    #[serde(default)]
    options: Options,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decide {
    policy: AnyBundle,
    transfer: TransferContext,
    #[serde(default)]
    trust: Option<TrustStore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Diff {
    old: Bundle,
    new: Bundle,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Select {
    bundles: Vec<Bundle>,
    #[serde(default)]
    id: Option<String>,
    at: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sign {
    bundle: Bundle,
    key: KeyFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBundle {
    signed: SignedBundle,
    trust: TrustStore,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Append {
    #[serde(default)]
    prev: Option<Record>,
    decision: Decision,
    at: String,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    key: Option<KeyFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditVerify {
    records: Vec<Record>,
    #[serde(default)]
    trust: Option<TrustStore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Eval {
    expr: String,
    #[serde(default)]
    facts: Value,
}

pub fn ops(r: Registry) -> Registry {
    r.op("policy.version", |_: Value| Ok::<_, AbiError>(json!({"version": ceg_policy::VERSION})))
        .op("policy.baseline", |_: Value| serde_json::from_str::<Value>(ceg_policy::BASELINE).map_err(inv))
        .op("policy.validate_ivms101", |v: Validate| Ok::<_, AbiError>(ivms101::validate(&v.payload, &v.options)))
        .op("policy.redact_ivms101", |v: Value| Ok::<_, AbiError>(ivms101::redact(&v)))
        .op("policy.decide", |d: Decide| {
            let b = resolve(d.policy, d.trust.as_ref())?;
            ceg_policy::decide(&b, &d.transfer).map_err(|e| err("decision_failed", e))
        })
        .op("policy.lint", |b: AnyBundle| {
            let b = resolve(b, None)?;
            Ok::<_, AbiError>(json!({"id": b.id, "version": b.version, "hash": b.hash(), "findings": b.lint()}))
        })
        .op("policy.hash", |b: AnyBundle| Ok::<_, AbiError>(resolve(b, None)?.hash()))
        .op("policy.diff", |d: Diff| Ok::<_, AbiError>(bundle::diff(&d.old, &d.new)))
        .op("policy.select", |s: Select| Ok::<_, AbiError>(bundle::select(&s.bundles, s.id.as_deref(), &s.at).cloned()))
        .op("policy.sign", |s: Sign| {
            s.bundle.compile().map_err(|e| err("policy_invalid", e))?;
            bundle::sign(&s.bundle, &s.key.signing_key().map_err(inv)?).map_err(inv)
        })
        .op("policy.verify", |v: VerifyBundle| {
            bundle::verify(&v.signed, &v.trust, &VerifyPolicy::default()).map_err(inv)
        })
        .op("policy.audit_append", |a: Append| {
            let key = a.key.map(|k| k.signing_key()).transpose().map_err(inv)?;
            audit::append(a.prev.as_ref(), &a.decision, &a.at, a.actor, key.as_ref()).map_err(inv)
        })
        .op("policy.audit_verify", |a: AuditVerify| Ok::<_, AbiError>(audit::verify(&a.records, a.trust.as_ref())))
        .op("policy.eval", |e: Eval| {
            let x = dsl::parse(&e.expr).map_err(|m| err("parse_error", m))?;
            x.eval(&dsl::Val::from_json(&e.facts)).map(|v| v.to_json()).map_err(|m| err("eval_error", m))
        })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    fn call(op: &str, v: Value) -> Value {
        serde_json::from_slice(&crate::registry().dispatch(op, v.to_string().as_bytes())).unwrap()
    }

    #[test]
    fn baseline_decides_and_rejects_unsigned_with_trust() {
        let baseline = call("policy.baseline", json!(null))["ok"].clone();
        let lint = call("policy.lint", baseline.clone());
        assert!(lint["ok"]["findings"].as_array().unwrap().iter().all(|f| f["severity"] != "error"));
        let transfer = json!({"id": "t1", "direction": "outgoing", "at": "2026-12-10T00:00:00Z", "asset": "USDC", "amount": "10", "value": {"amount": "10", "currency": "EUR"}, "wallet": "unknown"});
        let d = call("policy.decide", json!({"policy": baseline, "transfer": transfer}));
        assert_eq!(d["ok"]["decision"], "hold", "{d}");
        let d = call("policy.decide", json!({"policy": baseline, "transfer": transfer, "trust": {"keys": {}}}));
        assert_eq!(d["err"]["code"], "policy_unsigned");
        assert_eq!(call("policy.eval", json!({"expr": "a.b >= 2", "facts": {"a": {"b": 3}}}))["ok"], json!(true));
        assert_eq!(call("policy.eval", json!({"expr": "a.b >=", "facts": {}}))["err"]["code"], "parse_error");
    }
}
