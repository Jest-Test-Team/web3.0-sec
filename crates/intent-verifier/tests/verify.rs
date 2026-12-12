//! End-to-end checks of intent verification, clear signing and approval binding.

use ceg_intent::abi::Function;
use ceg_intent::binding::{self, SignedApproval};
use ceg_intent::erc7730::{self, Registry, Severity};
use ceg_intent::intent::{Decision, Request};
use ceg_intent::simulate::Effects;
use ceg_intent::util::hex0x;
use ceg_signing::{Algorithm, SigningKey, TrustStore, VerifyPolicy};
use serde_json::{Value, json};

const USDC: &str = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
const ALICE: &str = "0x00000000000000000000000000000000000a11ce";
const BOB: &str = "0x0000000000000000000000000000000000000b0b";
const MALLORY: &str = "0x000000000000000000000000000000000badbad0";
const SAFE: &str = "0x5afe5afe5afe5afe5afe5afe5afe5afe5afe5afe";

fn word_addr(a: &str) -> String {
    format!("{:0>64}", &a[2..])
}

fn call(sig: &str, words: &[String]) -> String {
    let f = Function::parse(sig).unwrap();
    format!("{}{}", hex0x(&f.selector()), words.concat())
}

fn transfer(to: &str, amount: u128) -> String {
    call("transfer(address,uint256)", &[word_addr(to), format!("{amount:064x}")])
}

fn testdata(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap())
        .unwrap()
}

fn req(v: Value) -> Request {
    serde_json::from_value(v).unwrap()
}

fn codes(r: &ceg_intent::Verdict) -> Vec<String> {
    r.reasons.iter().map(|r| r.code.clone()).collect()
}

fn send_intent() -> Value {
    json!({"action": "transfer", "chain_id": 1, "from": ALICE, "token": USDC, "decimals": 6, "amount": "100", "recipient": BOB})
}

#[test]
fn matching_transfer_is_approved_and_clear_signed() {
    let r = ceg_intent::verify(&req(json!({
        "intent": send_intent(),
        "payload": {"tx": {"chainId": 1, "from": ALICE, "to": USDC, "data": transfer(BOB, 100_000_000)}},
        "descriptors": [testdata("erc20-descriptor.json")],
        "registry": {"address_book": {BOB: "Bob (saved)"}}
    })))
    .unwrap();
    assert_eq!(r.decision, Decision::Approved, "{:?}", r.reasons);
    let cs = r.clear_sign.unwrap();
    assert_eq!(cs.intent.as_deref(), Some("Send"));
    assert_eq!(cs.fields[1].value, "100 USDC");
    assert!(cs.fields[0].value.starts_with("Bob (saved)"));
    assert!(r.payload_hash.starts_with("sha256:"));
}

#[test]
fn swapped_recipient_and_amount_are_rejected() {
    let r = ceg_intent::verify(&req(json!({
        "intent": send_intent(),
        "payload": {"tx": {"chainId": 1, "from": ALICE, "to": USDC, "data": transfer(MALLORY, 100_000_001)}}
    })))
    .unwrap();
    assert_eq!(r.decision, Decision::Rejected);
    assert!(codes(&r).contains(&"RECIPIENT_MISMATCH".into()));
    assert!(codes(&r).contains(&"AMOUNT_MISMATCH".into()));
}

#[test]
fn wrong_chain_wrong_token_and_value_are_rejected() {
    let r = ceg_intent::verify(&req(json!({
        "intent": send_intent(),
        "payload": {"tx": {"chainId": 56, "to": MALLORY, "value": "1", "data": transfer(BOB, 100_000_000)}}
    })))
    .unwrap();
    let c = codes(&r);
    for want in ["CHAIN_MISMATCH", "TOKEN_MISMATCH", "UNEXPECTED_NATIVE_VALUE"] {
        assert!(c.contains(&want.to_string()), "{want} missing from {c:?}");
    }
}

#[test]
fn unlimited_approval_is_rejected_unless_allowed() {
    let data = call("approve(address,uint256)", &[word_addr(MALLORY), "f".repeat(64)]);
    let payload = json!({"tx": {"chainId": 1, "to": USDC, "data": data}});
    let r = ceg_intent::verify(&req(json!({"intent": {"action": "approve", "chain_id": 1, "token": USDC, "spender": MALLORY, "amount_raw": "1000"}, "payload": payload, "descriptors": [testdata("erc20-descriptor.json")]}))).unwrap();
    assert_eq!(r.decision, Decision::Rejected);
    assert!(codes(&r).contains(&"UNLIMITED_APPROVAL".into()));
    assert_eq!(r.clear_sign.unwrap().fields[1].value, "Unlimited");
    // A transfer intent must never yield an approval.
    let r = ceg_intent::verify(&req(json!({"intent": send_intent(), "payload": payload}))).unwrap();
    assert!(codes(&r).contains(&"ACTION_MISMATCH".into()));
    let r = ceg_intent::verify(&req(json!({"intent": {"action": "approve", "token": USDC, "spender": MALLORY, "allow_unlimited": true}, "payload": payload}))).unwrap();
    assert_eq!(r.decision, Decision::Approved, "{:?}", r.reasons);
}

fn permit(spender: &str, value: &str, deadline: u64) -> Value {
    json!({
        "types": {
            "EIP712Domain": [{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
            "Permit": [{"name":"owner","type":"address"},{"name":"spender","type":"address"},{"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}]
        },
        "primaryType": "Permit",
        "domain": {"name": "USD Coin", "version": "2", "chainId": 1, "verifyingContract": USDC},
        "message": {"owner": ALICE, "spender": spender, "value": value, "nonce": 0, "deadline": deadline}
    })
}

#[test]
fn permit_phishing_is_rejected() {
    // User thinks they are "logging in" (sign_typed of some message), but signs a Permit.
    let unlimited = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    let r = ceg_intent::verify(&req(json!({
        "intent": {"action": "sign_typed", "chain_id": 1, "from": ALICE, "primary_type": "Login"},
        "payload": {"typed_data": permit(MALLORY, unlimited, 4_102_444_800)},
        "descriptors": [testdata("permit-descriptor.json")]
    })))
    .unwrap();
    let c = codes(&r);
    assert_eq!(r.decision, Decision::Rejected);
    for want in ["PERMIT_SIGNATURE", "UNLIMITED_APPROVAL", "PRIMARY_TYPE_MISMATCH"] {
        assert!(c.contains(&want.to_string()), "{want} missing from {c:?}");
    }
    assert!(r.payload_hash.starts_with("eip712:0x"));
    let cs = r.clear_sign.unwrap();
    assert!(cs.matched && cs.hidden.is_empty(), "{cs:?}");
    assert_eq!(cs.fields[2].value, "2100-01-01T00:00:00Z");

    // A bounded permit that matches an approve intent is fine, but not with a far deadline.
    let ok = ceg_intent::verify(&req(json!({
        "intent": {"action": "approve", "chain_id": 1, "token": USDC, "spender": BOB, "decimals": 6, "amount": "50", "max_validity_secs": 3600},
        "payload": {"typed_data": permit(BOB, "50000000", 1_000_000_600)},
        "now": 1_000_000_000u64
    })))
    .unwrap();
    assert_eq!(ok.decision, Decision::Approved, "{:?}", ok.reasons);
    let far = ceg_intent::verify(&req(json!({
        "intent": {"action": "approve", "chain_id": 1, "token": USDC, "spender": BOB, "decimals": 6, "amount": "50", "max_validity_secs": 3600},
        "payload": {"typed_data": permit(BOB, "50000000", 2_000_000_000)},
        "now": 1_000_000_000u64
    })))
    .unwrap();
    assert!(codes(&far).contains(&"VALIDITY_TOO_LONG".into()));
}

fn exec_transaction(to: &str, value: u128, data: &str, operation: u8) -> String {
    // execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)
    let inner = data.trim_start_matches("0x");
    let inner_len = inner.len() / 2;
    let padded = format!("{inner}{}", "0".repeat((64 - inner.len() % 64) % 64));
    let sig_off = 10 * 32 + 32 + padded.len() / 2;
    let words = [
        word_addr(to),
        format!("{value:064x}"),
        format!("{:064x}", 10 * 32),
        format!("{operation:064x}"),
        format!("{:064x}", 0),
        format!("{:064x}", 0),
        format!("{:064x}", 0),
        word_addr("0x0000000000000000000000000000000000000000"),
        word_addr("0x0000000000000000000000000000000000000000"),
        format!("{sig_off:064x}"),
        format!("{inner_len:064x}"),
        padded,
        format!("{:064x}", 0),
    ];
    call("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)", &words)
}

#[test]
fn safe_inner_calls_are_unwrapped() {
    let ok = ceg_intent::verify(&req(json!({
        "intent": send_intent(),
        "payload": {"tx": {"chainId": 1, "to": SAFE, "data": exec_transaction(USDC, 0, &transfer(BOB, 100_000_000), 0)}}
    })))
    .unwrap();
    assert_eq!(ok.decision, Decision::Approved, "{:?}", ok.reasons);
    assert_eq!(ok.decoded.as_ref().unwrap().inner.len(), 1);

    let bad = ceg_intent::verify(&req(json!({
        "intent": send_intent(),
        "payload": {"tx": {"chainId": 1, "to": SAFE, "data": exec_transaction(USDC, 0, &transfer(MALLORY, 100_000_000), 1)}}
    })))
    .unwrap();
    let c = codes(&bad);
    assert!(c.contains(&"DELEGATECALL".into()) && c.contains(&"RECIPIENT_MISMATCH".into()), "{c:?}");

    // Native transfer through a Safe.
    let native = ceg_intent::verify(&req(json!({
        "intent": {"action": "transfer", "token": "native", "amount": "1.5", "recipient": BOB, "max_native": "0"},
        "payload": {"tx": {"to": SAFE, "data": exec_transaction(BOB, 1_500_000_000_000_000_000, "0x", 0)}}
    })))
    .unwrap();
    assert_eq!(native.decision, Decision::Approved, "{:?}", native.reasons);
}

#[test]
fn simulation_catches_hidden_drain() {
    // The calldata looks like the intended swap, but simulation shows an extra token leaving.
    let router = "0x7a250d5630b4cf539739df2c5dacb4c659f2488d";
    let weth = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2";
    let sim: Effects = serde_json::from_value(json!({
        "success": true, "source": "eth_simulateV1", "log_count": 3, "approvals": [], "privileged": [],
        "deltas": [
            {"holder": ALICE, "asset": {"token": USDC, "standard": "erc20"}, "delta": "-100000000"},
            {"holder": ALICE, "asset": {"token": weth, "standard": "erc20"}, "delta": "30000000000000000"},
            {"holder": ALICE, "asset": {"token": "0xdac17f958d2ee523a2206206994597c13d831ec7", "standard": "erc20"}, "delta": "-5000000000"}
        ]
    }))
    .unwrap();
    let base = json!({
        "intent": {"action": "swap", "chain_id": 1, "from": ALICE, "contract": router, "max_spend": {"token": USDC, "decimals": 6, "amount": "100"}, "min_receive": {"token": weth, "decimals": 18, "amount": "0.03"}},
        "payload": {"tx": {"chainId": 1, "from": ALICE, "to": router, "data": call("multicall(bytes[])", &[format!("{:064x}", 32), format!("{:064x}", 0)])}},
    });
    let mut v = base.clone();
    v["simulation"] = serde_json::to_value(&sim).unwrap();
    let r = ceg_intent::verify(&req(v)).unwrap();
    assert!(codes(&r).contains(&"UNEXPECTED_OUTFLOW".into()), "{:?}", r.reasons);

    // Without simulation a generic call can at best be reviewed.
    let r = ceg_intent::verify(&req(base)).unwrap();
    assert_eq!(r.decision, Decision::Review);
    assert!(codes(&r).contains(&"NOT_SIMULATED".into()));
}

#[test]
fn approval_binding_round_trip_and_tamper() {
    let request = req(
        json!({"intent": send_intent(), "payload": {"tx": {"chainId": 1, "from": ALICE, "to": USDC, "data": transfer(BOB, 100_000_000)}}}),
    );
    let verdict = ceg_intent::verify(&request).unwrap();
    let key = SigningKey::from_seed(Algorithm::Ed25519, &[7u8; 32]).unwrap();
    let rec =
        binding::record_for(&verdict, &request.intent, 1_000, 300, &[], Some("ops".into()), Some("n1".into())).unwrap();
    let signed: SignedApproval = binding::sign(&rec, &key).unwrap();
    let mut trust = TrustStore::new();
    trust.add(&key.verifying_key().to_key_file(), "ops").unwrap();
    let pol = VerifyPolicy::default();

    let ok = binding::check(&signed, &request.payload, Some(&request.intent), &trust, &pol, 1_100).unwrap();
    assert!(ok.ok, "{:?}", ok.failures);
    // Same tx, different JSON spelling: still bound.
    let respelled = json!({"tx": {"chain_id": "0x1", "from": ALICE.to_uppercase().replace("0X", "0x"), "to": USDC, "input": transfer(BOB, 100_000_000)}});
    assert!(binding::check(&signed, &respelled, None, &trust, &pol, 1_100).unwrap().ok);

    let swapped = json!({"tx": {"chainId": 1, "from": ALICE, "to": USDC, "data": transfer(MALLORY, 100_000_000)}});
    assert!(!binding::check(&signed, &swapped, None, &trust, &pol, 1_100).unwrap().ok);
    assert!(!binding::check(&signed, &request.payload, None, &trust, &pol, 1_300).unwrap().ok, "expired");
    let mut forged = signed.clone();
    forged.record.expires_at += 10_000;
    assert!(
        !binding::check(&forged, &request.payload, None, &trust, &pol, 1_100).unwrap().ok,
        "record edited after signing"
    );

    // Rejected verdicts and unacknowledged reviews cannot be bound.
    let bad = ceg_intent::verify(&req(json!({"intent": send_intent(), "payload": swapped}))).unwrap();
    assert!(binding::record_for(&bad, &request.intent, 1_000, 300, &[], None, None).is_err());
}

#[test]
fn lint_reports_structural_and_type_errors() {
    let d = erc7730::lint(&testdata("bad-descriptor.json"));
    let errs: Vec<&str> = d.iter().filter(|x| x.severity == Severity::Error).map(|x| x.message.as_str()).collect();
    assert!(errs.iter().any(|m| m.contains("20-byte")), "{errs:?}");
    assert!(errs.iter().any(|m| m.contains("does not fit parameter type address")), "{errs:?}");
    assert!(errs.iter().any(|m| m.contains("\"recipient\" is not a parameter")), "{errs:?}");
    assert!(errs.iter().any(|m| m.contains("mint(address,uint256) is not in the contract ABI")), "{errs:?}");
    assert!(errs.iter().any(|m| m.contains("required \"amount\"")), "{errs:?}");
    assert!(erc7730::lint(&testdata("erc20-descriptor.json")).iter().all(|x| x.severity != Severity::Error));
    assert!(erc7730::lint(&testdata("permit-descriptor.json")).iter().all(|x| x.severity != Severity::Error));
    let _ = Registry::default();
}

fn transfer_auth(to: &str, value: &str, valid_before: u64) -> Value {
    json!({
        "types": {
            "EIP712Domain": [{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
            "TransferWithAuthorization": [{"name":"from","type":"address"},{"name":"to","type":"address"},{"name":"value","type":"uint256"},{"name":"validAfter","type":"uint256"},{"name":"validBefore","type":"uint256"},{"name":"nonce","type":"bytes32"}]
        },
        "primaryType": "TransferWithAuthorization",
        "domain": {"name": "USD Coin", "version": "2", "chainId": 1, "verifyingContract": USDC},
        "message": {"from": ALICE, "to": to, "value": value, "validAfter": "0", "validBefore": valid_before.to_string(), "nonce": format!("0x{}", "11".repeat(32))}
    })
}

#[test]
fn eip3009_payment_authorizations_follow_the_intent() {
    // x402 "exact" payments sign EIP-3009 TransferWithAuthorization.
    let pay = |intent: Value, td: Value| {
        ceg_intent::verify(&req(json!({"intent": intent, "payload": {"typed_data": td}, "now": 1_000_000_000})))
            .unwrap()
    };
    let intent = json!({"action": "transfer", "chain_id": 1, "from": ALICE, "token": USDC, "decimals": 6, "recipient": BOB,
                        "max_spend": {"token": USDC, "decimals": 6, "amount": "0.50"}, "max_validity_secs": 600});
    let ok = pay(intent.clone(), transfer_auth(BOB, "100000", 1_000_000_300));
    assert_eq!(ok.decision, Decision::Approved, "{:?}", ok.reasons);
    assert!(ok.summary.contains("EIP-3009"));

    let r = pay(intent.clone(), transfer_auth(MALLORY, "100000", 1_000_000_300));
    assert!(codes(&r).contains(&"RECIPIENT_MISMATCH".into()));
    let r = pay(intent.clone(), transfer_auth(BOB, "600000", 1_000_000_300));
    assert!(codes(&r).contains(&"AMOUNT_EXCEEDS_INTENT".into()));
    let r = pay(intent.clone(), transfer_auth(BOB, "100000", 1_000_086_400));
    assert!(codes(&r).contains(&"VALIDITY_TOO_LONG".into()));
    // A "login" signature that is really a token transfer is caught.
    let r = pay(
        json!({"action": "sign_typed", "chain_id": 1, "primary_type": "Login"}),
        transfer_auth(MALLORY, "1", 1_000_000_300),
    );
    assert_eq!(r.decision, Decision::Rejected);
    assert!(codes(&r).contains(&"TRANSFER_AUTHORIZATION".into()), "{:?}", codes(&r));
}
