use ceg_evidence::build::append_custody;
use ceg_evidence::bundle::*;
use ceg_evidence::testing::{AT, sample_bundle, sample_key};
use ceg_evidence_verifier::{Anchor, Status, VerifyOptions, verify, verify_json};
use ceg_signing::{Algorithm, SigningKey, TrustStore};
use serde_json::{Value, json};

fn trust() -> TrustStore {
    let mut t = TrustStore::new();
    t.add(&sample_key().verifying_key().to_key_file(), "Analyst A").unwrap();
    t
}

fn opts(bundle: &EvidenceBundle) -> VerifyOptions {
    let block = bundle.items.iter().find_map(|i| match &i.kind {
        ItemKind::BlockHeader { hash, .. } => Some(hash.clone()),
        _ => None,
    });
    VerifyOptions {
        anchors: vec![Anchor { chain_id: 31337, block_hash: block.unwrap(), source: "test".into() }],
        trust: Some(trust()),
        files: [("notes.txt".to_string(), b"examiner notes".to_vec())].into(),
        require_anchor: true,
        require_signature: true,
        ..Default::default()
    }
}

#[test]
fn genuine_bundle_verifies() {
    let (b, _) = sample_bundle();
    let r = verify(&b, &opts(&b));
    let fails: Vec<_> = r.failures().collect();
    assert!(r.valid, "{fails:#?}");
    assert!(r.anchored && r.signed && !r.timestamped);
    assert_eq!((r.facts, r.inferences, r.observed_claims), (2, 1, 1));
    // deterministic: same input -> identical report
    assert_eq!(serde_json::to_string(&r).unwrap(), serde_json::to_string(&verify(&b, &opts(&b))).unwrap());
}

#[test]
fn unanchored_and_untrusted_are_reported() {
    let (b, _) = sample_bundle();
    let r = verify(&b, &VerifyOptions::default());
    assert!(r.valid, "defaults only warn");
    assert!(!r.anchored && !r.signed);
    assert!(r.checks.iter().any(|c| c.check == "anchor" && c.status == Status::Warn));
    let mut o = opts(&b);
    o.anchors[0].block_hash = format!("0x{}", "ab".repeat(32));
    assert!(!verify(&b, &o).valid, "wrong anchor with require_anchor fails");
    let mut o = opts(&b);
    o.anchors[0].chain_id = 1;
    assert!(!verify(&b, &o).valid, "anchor for another chain does not count");
    let mut o = opts(&b);
    let mut t = trust();
    t.revoke(&sample_key().kid());
    o.trust = Some(t);
    assert!(!verify(&b, &o).valid, "revoked signer");
    let mut o = opts(&b);
    o.trust = Some(TrustStore::new());
    assert!(!verify(&b, &o).valid, "unknown signer");
}

/// Every mutation of a sealed bundle must be detected (tamper suite).
#[test]
fn tamper_suite() {
    let (b, _) = sample_bundle();
    let o = opts(&b);
    let base: Value = serde_json::to_value(&b).unwrap();
    let flip_hex = |s: &str| -> String {
        let mut c: Vec<char> = s.chars().collect();
        let i = c.len() - 3;
        c[i] = if c[i] == '0' { '1' } else { '0' };
        c.into_iter().collect()
    };
    let tx = |v: &Value| v["items"].as_array().unwrap().iter().position(|i| i["type"] == "transaction").unwrap();
    let acct = |v: &Value| v["items"].as_array().unwrap().iter().position(|i| i["type"] == "account").unwrap();
    let blk = |v: &Value| v["items"].as_array().unwrap().iter().position(|i| i["type"] == "block_header").unwrap();
    type Mut = Box<dyn Fn(&mut Value)>;
    let muts: Vec<(&str, Mut)> = vec![
        ("case title", Box::new(|v| v["case"]["title"] = json!("Other case"))),
        ("created_at", Box::new(|v| v["created_at"] = json!("2027-01-01T00:00:00Z"))),
        ("tool version", Box::new(|v| v["tool"]["version"] = json!("9.9.9"))),
        ("spec", Box::new(|v| v["spec"] = json!("ceg-evidence/0"))),
        ("digest", Box::new(move |v| v["digest"] = json!(flip_hex(v["digest"].as_str().unwrap())))),
        (
            "remove digest",
            Box::new(|v| {
                v.as_object_mut().unwrap().remove("digest");
            }),
        ),
        (
            "drop item",
            Box::new(|v| {
                v["items"].as_array_mut().unwrap().pop();
            }),
        ),
        (
            "intel data",
            Box::new(|v| {
                let i = v["items"].as_array().unwrap().iter().position(|i| i["type"] == "intel").unwrap();
                v["items"][i]["data"]["level"] = json!("low");
            }),
        ),
        ("provenance", Box::new(|v| v["items"][0]["provenance"][0]["provider"] = json!("someone-else"))),
        (
            "raw tx",
            Box::new(move |v| {
                let i = tx(v);
                v["items"][i]["raw_tx"] = json!(flip_hex(v["items"][i]["raw_tx"].as_str().unwrap()));
            }),
        ),
        (
            "receipt",
            Box::new(move |v| {
                let i = tx(v);
                v["items"][i]["receipt"] = json!(flip_hex(v["items"][i]["receipt"].as_str().unwrap()));
            }),
        ),
        (
            "tx index",
            Box::new(move |v| {
                let i = tx(v);
                v["items"][i]["index"] = json!(5);
            }),
        ),
        (
            "tx proof node",
            Box::new(move |v| {
                let i = tx(v);
                let n = v["items"][i]["tx_proof"][0].as_str().unwrap().to_string();
                v["items"][i]["tx_proof"][0] = json!(flip_hex(&n));
            }),
        ),
        (
            "tx proof dropped",
            Box::new(move |v| {
                let i = tx(v);
                v["items"][i]["tx_proof"] = json!([]);
            }),
        ),
        (
            "tx block",
            Box::new(move |v| {
                let i = tx(v);
                v["items"][i]["block_hash"] = json!(format!("0x{}", "cd".repeat(32)));
            }),
        ),
        (
            "tx hash",
            Box::new(move |v| {
                let i = tx(v);
                v["items"][i]["tx_hash"] = json!(format!("0x{}", "01".repeat(32)));
            }),
        ),
        (
            "header rlp",
            Box::new(move |v| {
                let i = blk(v);
                v["items"][i]["header_rlp"] = json!(flip_hex(v["items"][i]["header_rlp"].as_str().unwrap()));
            }),
        ),
        (
            "header number",
            Box::new(move |v| {
                let i = blk(v);
                v["items"][i]["number"] = json!(1);
            }),
        ),
        (
            "finality",
            Box::new(move |v| {
                let i = blk(v);
                v["items"][i]["finality"]["status"] = json!("latest");
            }),
        ),
        (
            "balance",
            Box::new(move |v| {
                let i = acct(v);
                v["items"][i]["balance"] = json!("0x1");
            }),
        ),
        (
            "nonce",
            Box::new(move |v| {
                let i = acct(v);
                v["items"][i]["nonce"] = json!(99);
            }),
        ),
        (
            "account address",
            Box::new(move |v| {
                let i = acct(v);
                v["items"][i]["address"] = json!("0x000000000000000000000000000000000000c0de");
            }),
        ),
        ("assertion statement", Box::new(|v| v["assertions"][0]["statement"] = json!("Something else"))),
        ("assertion basis", Box::new(|v| v["assertions"][2]["basis"] = json!("fact"))),
        ("assertion confidence", Box::new(|v| v["assertions"][2]["confidence"] = json!(0.99))),
        ("custody actor", Box::new(|v| v["custody"][0]["actor"] = json!("Mallory"))),
        (
            "custody reorder",
            Box::new(|v| {
                let c = v["custody"].as_array_mut().unwrap();
                c.swap(0, 1);
            }),
        ),
        (
            "custody drop first",
            Box::new(|v| {
                v["custody"].as_array_mut().unwrap().remove(0);
            }),
        ),
        (
            "custody signature",
            Box::new(move |v| {
                let s = v["custody"][2]["signature"]["sig"].as_str().unwrap().to_string();
                v["custody"][2]["signature"]["sig"] = json!(format!("A{}", &s[1..]));
            }),
        ),
        (
            "bundle signature",
            Box::new(|v| {
                let s = v["signatures"][0]["sig"].as_str().unwrap().to_string();
                v["signatures"][0]["sig"] = json!(format!("{}A", &s[..s.len() - 1]));
            }),
        ),
        ("strip signatures", Box::new(|v| v["signatures"] = json!([]))),
        ("signature kid", Box::new(|v| v["signatures"][0]["kid"] = json!("0000000000000000"))),
    ];
    let mut undetected = vec![];
    for (name, m) in &muts {
        let mut v = base.clone();
        m(&mut v);
        let r = verify_json(&v.to_string(), &o);
        if r.valid {
            undetected.push(*name);
        }
    }
    assert!(undetected.is_empty(), "undetected tampering: {undetected:?}");
    assert!(muts.len() >= 30);
}

#[test]
fn resealed_tampering_still_needs_signatures() {
    // Attacker edits content and recomputes digest + custody hashes but cannot re-sign.
    let (mut b, _) = sample_bundle();
    b.case.title = "Forged".into();
    b.digest = Some(b.compute_digest().unwrap());
    b.custody.truncate(1);
    append_custody(&mut b, "Mallory", CustodyAction::Sealed, AT, None, None).unwrap();
    let r = verify(&b, &opts(&b));
    assert!(!r.valid && !r.signed);
    // and re-signing with a different key is rejected by the trust store
    let rogue = SigningKey::from_seed(Algorithm::Ed25519, &[7; 32]).unwrap();
    b.signatures = vec![ceg_signing::sign(&rogue, SIGN_CONTEXT, b.digest.clone().unwrap().as_bytes()).unwrap()];
    assert!(!verify(&b, &opts(&b)).valid);
}

#[test]
fn malformed_json_is_a_failed_report() {
    for bad in ["", "{}", "[]", "{\"spec\":1}", "nul"] {
        let r = verify_json(bad, &VerifyOptions::default());
        assert!(!r.valid, "{bad}");
    }
}

#[cfg(feature = "rfc3161")]
mod rfc3161 {
    use ceg_evidence_verifier::rfc3161::{TsError, cert_der, verify};

    fn td(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/testdata/tsa/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn digest() -> [u8; 32] {
        let mut d = [0u8; 32];
        hex::decode_to_slice(String::from_utf8(td("digest.hex")).unwrap().trim(), &mut d).unwrap();
        d
    }

    #[test]
    fn openssl_tokens_verify_with_pinned_certs() {
        for alg in ["ec", "rsa"] {
            let token = td(&format!("token-{alg}.der"));
            let cert = cert_der(&td(&format!("tsa-{alg}.crt"))).unwrap();
            assert_eq!(cert, td(&format!("tsa-{alg}.der")));
            let info = verify(&token, &digest(), &[cert]).unwrap_or_else(|e| panic!("{alg}: {e}"));
            assert_eq!(info.policy, "1.3.6.1.4.1.99999.1");
            assert!(info.gen_time.ends_with('Z'));
        }
    }

    #[test]
    fn rejects_wrong_digest_wrong_cert_and_tampering() {
        let token = td("token-ec.der");
        let ec = td("tsa-ec.der");
        let rsa = td("tsa-rsa.der");
        let mut other = digest();
        other[0] ^= 1;
        assert_eq!(verify(&token, &other, std::slice::from_ref(&ec)), Err(TsError::ImprintMismatch));
        assert!(matches!(verify(&token, &digest(), &[rsa]), Err(TsError::BadSignature | TsError::Format(_))));
        assert!(verify(&token, &digest(), &[]).is_err());
        // Security property: no byte flip can produce a *different* accepted timestamp, and every
        // flip inside the signed TSTInfo or the trailing signature is detected. Unsigned, unused
        // fields (embedded cert, sid, digestAlgorithms) may change without effect, because the
        // pinned certificate is what the verifier trusts.
        let original = verify(&token, &digest(), std::slice::from_ref(&ec)).unwrap();
        // Offsets in testdata/tsa/token-ec.der (from `openssl asn1parse`): TSTInfo content,
        // SignerInfo signedAttrs and signature.
        assert_eq!(token.len(), 1054, "fixture changed; update offsets");
        let signed = [60..154, 802..969, 981..1054];
        let mut detected = 0;
        for i in 0..token.len() {
            let mut t = token.clone();
            t[i] ^= 0x01;
            match verify(&t, &digest(), std::slice::from_ref(&ec)) {
                Err(_) => detected += 1,
                Ok(info) => {
                    assert!(!signed.iter().any(|r| r.contains(&i)), "flip at byte {i} in signed content undetected");
                    assert_eq!(info, original, "flip at byte {i} changed the accepted timestamp");
                }
            }
        }
        assert!(detected > token.len() / 3, "{detected}/{}", token.len());
        for len in [0, 1, 10, token.len() / 2] {
            assert!(verify(&token[..len], &digest(), std::slice::from_ref(&ec)).is_err());
        }
    }
}

/// Full flow with a real RFC 3161 token over the bundle digest, produced by an OpenSSL TSA.
#[cfg(feature = "rfc3161")]
#[test]
fn bundle_with_openssl_tsa_timestamp() {
    use base64::Engine as _;
    use std::process::Command;
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("skipped: openssl not installed");
        return;
    }
    let (mut b, _) = sample_bundle();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let cfg = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tsa/tsa.cnf")).unwrap();
    std::fs::write(d.join("tsa.cnf"), cfg).unwrap();
    std::fs::write(d.join("serial"), "01\n").unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("openssl").args(args).current_dir(d).output().unwrap();
        assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    run(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "tsa-ec.key"]);
    run(&[
        "req",
        "-new",
        "-x509",
        "-key",
        "tsa-ec.key",
        "-out",
        "tsa-ec.crt",
        "-days",
        "2",
        "-config",
        "tsa.cnf",
        "-extensions",
        "v3_tsa",
    ]);
    let digest = b.digest.clone().unwrap();
    run(&["ts", "-query", "-digest", &digest, "-sha256", "-cert", "-no_nonce", "-out", "q.tsq"]);
    run(&["ts", "-reply", "-config", "tsa.cnf", "-queryfile", "q.tsq", "-out", "r.tsr"]);
    run(&["ts", "-reply", "-in", "r.tsr", "-token_out", "-out", "t.der"]);
    let token = std::fs::read(d.join("t.der")).unwrap();
    b.timestamps.push(TimestampToken {
        kind: "rfc3161".into(),
        tsa: "test-tsa".into(),
        token: base64::engine::general_purpose::STANDARD.encode(&token),
    });
    let mut o = opts(&b);
    o.require_timestamp = true;
    o.tsa_certs =
        vec![ceg_evidence_verifier::rfc3161::cert_der(&std::fs::read(d.join("tsa-ec.crt")).unwrap()).unwrap()];
    let r = verify(&b, &o);
    assert!(r.valid && r.timestamped, "{:#?}", r.failures().collect::<Vec<_>>());
    // timestamps are outside the digest, but a token for another digest is rejected
    b.case.title.push('!');
    b.digest = Some(b.compute_digest().unwrap());
    assert!(!verify(&b, &o).timestamped);
    // unpinned TSA is rejected
    let (mut b2, _) = sample_bundle();
    b2.timestamps.push(TimestampToken {
        kind: "rfc3161".into(),
        tsa: "test-tsa".into(),
        token: base64::engine::general_purpose::STANDARD.encode(&token),
    });
    let mut o2 = opts(&b2);
    o2.require_timestamp = true;
    o2.tsa_certs = vec![std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/tsa/tsa-ec.der")).unwrap()];
    assert!(!verify(&b2, &o2).valid);
}
