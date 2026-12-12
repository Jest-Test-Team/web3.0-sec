use ceg_policy::audit;
use ceg_policy::bundle::{self, Action, Bundle};
use ceg_policy::decide::TransferContext;
use ceg_policy::ivms101::{self, Options, Severity};
use ceg_signing::{Algorithm, SigningKey, TrustStore, VerifyPolicy};
use serde_json::{Value, json};

fn td(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap())
        .unwrap()
}

fn baseline() -> Bundle {
    serde_json::from_str(ceg_policy::BASELINE).unwrap()
}

/// The EU hosted transfer fixture, patched.
fn ctx(patch: impl FnOnce(&mut Value)) -> TransferContext {
    let mut v = td("transfer-eu-hosted.json");
    patch(&mut v);
    serde_json::from_value(v).unwrap()
}

fn codes(d: &ceg_policy::Decision) -> Vec<String> {
    d.reasons.iter().map(|r| r.rule.clone().unwrap_or(r.code.clone())).collect()
}

#[test]
fn ivms101_complete_is_valid() {
    let r = ivms101::validate(
        &td("ivms-complete.json"),
        &Options {
            require_originator: true,
            require_beneficiary: true,
            require_vasps: true,
            today: Some("2026-12-10".into()),
        },
    );
    assert!(r.valid, "{:#?}", r.issues);
}

#[test]
fn ivms101_broken_reports_each_problem_with_pointer() {
    let r = ivms101::validate(
        &td("ivms-broken.json"),
        &Options { require_vasps: true, today: Some("2026-12-10".into()), ..Default::default() },
    );
    assert!(!r.valid);
    let has = |code: &str, ptr: &str| r.issues.iter().any(|i| i.code == code && i.pointer == ptr);
    assert!(has("ONE_PERSON_TYPE", "/originator/originatorPersons/0"), "{:#?}", r.issues);
    assert!(has(
        "INVALID_LEI",
        "/originatingVASP/originatingVASP/legalPerson/nationalIdentification/nationalIdentifier"
    ));
    assert!(has(
        "LEI_COUNTRY_OF_ISSUE",
        "/originatingVASP/originatingVASP/legalPerson/nationalIdentification/countryOfIssue"
    ));
    assert!(has("LEGAL_NAME_REQUIRED", "/originatingVASP/originatingVASP/legalPerson/name/nameIdentifier"));
    assert!(has("INVALID_ADDRESS", "/beneficiary/beneficiaryPersons/0/naturalPerson/geographicAddress/0"));
    assert!(has("SEQUENTIAL_INTEGRITY", "/transferPath/transferPath/1/sequence"));
    assert!(has("INVALID_CODE", "/payloadMetadata/transliterationMethod/0"));
    assert!(has("REQUIRED", "/beneficiaryVASP"));
    assert!(
        r.issues.iter().any(|i| i.code == "UNKNOWN_FIELD" && i.severity == Severity::Warning && i.pointer == "/extra")
    );
    // Checked on the natural person alone (the ONE_PERSON_TYPE error stops descent).
    let np = json!({"originator": {"originatorPersons": [{"naturalPerson": td("ivms-broken.json")["originator"]["originatorPersons"][0]["naturalPerson"]}]}});
    let r2 = ivms101::validate(&np, &Options { today: Some("2026-12-10".into()), ..Default::default() });
    let c: Vec<&str> = r2.issues.iter().map(|i| i.code.as_str()).collect();
    for want in ["INVISIBLE_CHARACTER", "INVALID_DATE", "INVALID_COUNTRY", "LEGAL_NAME_REQUIRED"] {
        assert!(c.contains(&want), "{want} missing: {c:?}");
    }
}

#[test]
fn redaction_hides_pii() {
    let red = ivms101::redact(&td("ivms-complete.json"));
    let s = red.to_string();
    assert!(!s.contains("Müller") && !s.contains("Berlin") && s.contains("sha256:"));
    // NFC and NFD spellings redact identically, so redacted names still match.
    assert_eq!(ivms101::redact(&json!("Mu\u{308}ller")), ivms101::redact(&json!("Müller")));
}

#[test]
fn compliant_eu_transfer_is_allowed_with_obligations() {
    let d = ceg_policy::decide(&baseline(), &ctx(|_| {})).unwrap();
    assert_eq!(d.decision, Action::Allow, "{:#?}", d.reasons);
    assert!(d.applied.above_threshold, "EU threshold is 0");
    assert!(d.obligations.contains(&"transmit_travel_rule_data".to_string()));
    assert!(d.missing.is_empty());
    let s = serde_json::to_string(&d).unwrap();
    assert!(!s.contains("Müller") && !s.contains("Dubois"), "decisions must not carry PII");
    // Deterministic.
    assert_eq!(d.decision_id, ceg_policy::decide(&baseline(), &ctx(|_| {})).unwrap().decision_id);
}

#[test]
fn missing_and_invalid_data_holds() {
    let d = ceg_policy::decide(
        &baseline(),
        &ctx(|v| {
            let np = &mut v["ivms101"]["originator"]["originatorPersons"][0]["naturalPerson"];
            np.as_object_mut().unwrap().retain(|k, _| k == "name");
        }),
    )
    .unwrap();
    assert_eq!(d.decision, Action::Hold);
    assert!(d.missing.iter().any(|m| m.starts_with("originator.one_of")), "{:?}", d.missing);
    let d =
        ceg_policy::decide(&baseline(), &ctx(|v| v.as_object_mut().unwrap().remove("ivms101").map(|_| ()).unwrap()))
            .unwrap();
    assert!(codes(&d).contains(&"IVMS101_MISSING".into()));
    let d = ceg_policy::decide(
        &baseline(),
        &ctx(|v| {
            v["ivms101"]["originator"]["originatorPersons"][0]["naturalPerson"]["countryOfResidence"] = json!("ZZ")
        }),
    )
    .unwrap();
    assert!(codes(&d).contains(&"IVMS101_INVALID".into()));
}

#[test]
fn unhosted_wallet_ownership() {
    let unhosted = |verified: bool, eur: &str| {
        let eur = eur.to_string();
        ctx(move |v| {
            v["wallet"] = json!("unhosted");
            v["counterparty_vasp"] = Value::Null;
            v["wallet_ownership_verified"] = json!(verified);
            v["value"] = json!({"amount": eur, "currency": "EUR"});
        })
    };
    let d = ceg_policy::decide(&baseline(), &unhosted(false, "2000")).unwrap();
    assert_eq!(d.decision, Action::Hold);
    assert!(d.obligations.contains(&"verify_wallet_ownership".into()));
    assert_eq!(ceg_policy::decide(&baseline(), &unhosted(true, "2000")).unwrap().decision, Action::Allow);
    assert_eq!(ceg_policy::decide(&baseline(), &unhosted(false, "999")).unwrap().decision, Action::Allow);
}

#[test]
fn sunrise_protocol_and_risk_rules() {
    let d = ceg_policy::decide(&baseline(), &ctx(|v| v["counterparty_vasp"]["country"] = json!("BR"))).unwrap();
    assert_eq!(d.applied.counterparty, "OTHER");
    assert!(codes(&d).contains(&"COUNTERPARTY_SUNRISE".into()));
    assert_eq!(d.decision, Action::Review);

    let d =
        ceg_policy::decide(&baseline(), &ctx(|v| v["counterparty_vasp"]["protocols"] = json!(["openvasp"]))).unwrap();
    assert!(codes(&d).contains(&"NO_INTEROPERABLE_PROTOCOL".into()));

    let d = ceg_policy::decide(&baseline(), &ctx(|v| v["risk"]["sanctioned"] = json!(true))).unwrap();
    assert_eq!(d.decision, Action::Reject);
    assert!(codes(&d).contains(&"sanctioned-counterparty".into()));
    assert!(d.obligations.contains(&"escalate_to_compliance".into()));

    let d = ceg_policy::decide(&baseline(), &ctx(|v| v["counterparty_vasp"]["country"] = json!("KP"))).unwrap();
    assert_eq!(d.decision, Action::Reject);

    let d = ceg_policy::decide(&baseline(), &ctx(|v| v["risk"] = json!({"score": 90}))).unwrap();
    assert_eq!(d.decision, Action::Review);
}

#[test]
fn thresholds_follow_the_home_jurisdiction() {
    let mut us = baseline();
    us.home = "US".into();
    // 2,500 USD under the US 3,000 USD threshold: no data required, IVMS101 optional.
    let below = ctx(|v| {
        v["value"] = json!({"amount": "2500", "currency": "USD"});
        v.as_object_mut().unwrap().remove("ivms101");
    });
    let d = ceg_policy::decide(&us, &below).unwrap();
    assert!(!d.applied.above_threshold);
    assert_eq!(d.decision, Action::Allow, "{:#?}", d.reasons);
    let above = ctx(|v| {
        v["value"] = json!({"amount": "3000", "currency": "USD"});
        v.as_object_mut().unwrap().remove("ivms101");
    });
    assert_eq!(ceg_policy::decide(&us, &above).unwrap().decision, Action::Hold);
    // Currency conversion: 2,800 EUR is above 3,000 USD at 1.08.
    let eur = ctx(|v| v["value"] = json!({"amount": "2800", "currency": "EUR"}));
    assert!(ceg_policy::decide(&us, &eur).unwrap().applied.above_threshold);
}

#[test]
fn rule_errors_fail_closed_and_lint_catches_mistakes() {
    let mut b = baseline();
    b.rules.push(bundle::Rule {
        id: "bad".into(),
        when: "risk.score".into(),
        then: Action::Review,
        reason: "x".into(),
        directions: vec![],
        obligations: vec![],
    });
    let d = ceg_policy::decide(&b, &ctx(|_| {})).unwrap();
    assert_eq!(d.decision, Action::Hold);
    assert!(d.reasons.iter().any(|r| r.code == "RULE_ERROR"));

    let mut bad = baseline();
    bad.rules.push(bundle::Rule {
        id: "sanctioned-counterparty".into(),
        when: "foo.bar == 1 and (".into(),
        then: Action::Reject,
        reason: "x".into(),
        directions: vec!["sideways".into()],
        obligations: vec![],
    });
    bad.jurisdictions.get_mut("US").unwrap().countries.push("DE".into());
    bad.jurisdictions.get_mut("US").unwrap().threshold.currency = "JPY".into();
    let errs: Vec<String> = bad.lint().into_iter().filter(|f| f.severity == "error").map(|f| f.message).collect();
    assert!(errs.iter().any(|m| m.contains("duplicate rule id")), "{errs:?}");
    assert!(errs.iter().any(|m| m.contains("also listed under")), "{errs:?}");
    assert!(errs.iter().any(|m| m.contains("no fx_usd rate for JPY")), "{errs:?}");
    assert!(errs.iter().any(|m| m.contains("must be outgoing or incoming")), "{errs:?}");
    assert!(ceg_policy::decide(&bad, &ctx(|_| {})).is_err(), "an invalid policy must not decide");
    assert!(baseline().lint().iter().all(|f| f.severity != "error"), "{:?}", baseline().lint());
}

#[test]
fn versions_select_diff_and_sign() {
    let v1 = baseline();
    let mut v2 = baseline();
    v2.version = "2027.01.0".into();
    v2.effective_from = "2027-01-01T00:00:00Z".into();
    v2.jurisdictions.get_mut("SG").unwrap().threshold.amount = ceg_policy::decimal::Dec::parse("1000").unwrap();
    v2.rules.retain(|r| r.id != "possible-structuring");
    let all = [v1.clone(), v2.clone()];
    assert_eq!(bundle::select(&all, Some("ceg-baseline"), "2026-12-31T23:59:59Z").unwrap().version, "2026.12.0");
    assert_eq!(bundle::select(&all, None, "2027-02-01T00:00:00Z").unwrap().version, "2027.01.0");
    assert!(bundle::select(&all, None, "2025-01-01T00:00:00Z").is_none());
    let d = bundle::diff(&v1, &v2);
    assert!(d.iter().any(|l| l.contains("SG threshold 1500 SGD -> 1000 SGD")), "{d:?}");
    assert!(d.iter().any(|l| l == "- rule possible-structuring"));

    let key = SigningKey::from_seed(Algorithm::Ed25519, &[4; 32]).unwrap();
    let signed = bundle::sign(&v1, &key).unwrap();
    let mut trust = TrustStore::new();
    trust.add(&key.verifying_key().to_key_file(), "policy-owner").unwrap();
    assert!(bundle::verify(&signed, &trust, &VerifyPolicy::default()).unwrap().ok);
    let mut tampered = signed.clone();
    tampered.bundle.jurisdictions.get_mut("EU").unwrap().incomplete_action = Action::Allow;
    assert!(!bundle::verify(&tampered, &trust, &VerifyPolicy::default()).unwrap().ok);
    assert_ne!(v1.hash(), tampered.bundle.hash());
}

#[test]
fn audit_chain_detects_edit_delete_and_reorder() {
    let key = SigningKey::from_seed(Algorithm::Ed25519, &[5; 32]).unwrap();
    let mut trust = TrustStore::new();
    trust.add(&key.verifying_key().to_key_file(), "engine").unwrap();
    let b = baseline();
    let mut log: Vec<audit::Record> = Vec::new();
    for (i, patch) in [json!(null), json!(true), json!(null)].into_iter().enumerate() {
        let c = ctx(|v| {
            v["id"] = json!(format!("wd-{i}"));
            if patch == json!(true) {
                v["risk"]["sanctioned"] = json!(true);
            }
        });
        let d = ceg_policy::decide(&b, &c).unwrap();
        let r = audit::append(log.last(), &d, "2026-12-10T10:00:00Z", Some("engine".into()), Some(&key)).unwrap();
        log.push(r);
    }
    assert!(audit::verify(&log, Some(&trust)).ok);
    assert_eq!(log[1].decision, Action::Reject);
    assert!(log[1].reason_codes.contains(&"RULE:sanctioned-counterparty".into()));
    let mut edited = log.clone();
    edited[1].decision = Action::Allow;
    assert!(!audit::verify(&edited, None).ok);
    let mut deleted = log.clone();
    deleted.remove(1);
    assert!(!audit::verify(&deleted, None).ok);
    let mut swapped = log.clone();
    swapped.swap(0, 2);
    assert!(!audit::verify(&swapped, None).ok);
    let mut unsigned = log.clone();
    unsigned[2].signature = None;
    assert!(audit::verify(&unsigned, None).ok && !audit::verify(&unsigned, Some(&trust)).ok);
}
