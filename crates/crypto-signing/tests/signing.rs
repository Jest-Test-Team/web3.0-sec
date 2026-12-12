use ceg_signing::manifest::{Manifest, SignedManifest};
use ceg_signing::*;

fn key(alg: Algorithm, b: u8) -> SigningKey {
    SigningKey::from_seed(alg, &[b; 32]).unwrap()
}

#[test]
fn many_keys_always_verify() {
    // regression: ECDSA signatures must be low-S normalized or ~50% would be rejected
    for alg in Algorithm::ALL {
        for b in 0..64u8 {
            let k = key(*alg, b);
            let s = sign(&k, "ctx", &[b]).unwrap();
            verify(&k.verifying_key(), "ctx", &[b], &s).unwrap();
        }
    }
}

#[test]
fn sign_verify_both_algorithms() {
    for alg in Algorithm::ALL {
        let k = key(*alg, 7);
        let s = sign(&k, "evidence-bundle", b"payload").unwrap();
        assert_eq!(s.alg, *alg);
        verify(&k.verifying_key(), "evidence-bundle", b"payload", &s).unwrap();
        // wrong payload, wrong context, wrong key all fail
        assert!(verify(&k.verifying_key(), "evidence-bundle", b"payloaD", &s).is_err());
        assert!(verify(&k.verifying_key(), "file-manifest", b"payload", &s).is_err(), "domain separation");
        assert!(verify(&key(*alg, 8).verifying_key(), "evidence-bundle", b"payload", &s).is_err());
    }
}

#[test]
fn deterministic_keys_and_signatures() {
    for alg in Algorithm::ALL {
        let a = key(*alg, 1);
        let b = key(*alg, 1);
        assert_eq!(a.kid(), b.kid());
        assert_eq!(sign(&a, "c", b"m").unwrap(), sign(&b, "c", b"m").unwrap(), "{alg} signing is deterministic");
    }
    assert_ne!(key(Algorithm::Ed25519, 1).kid(), key(Algorithm::EcdsaP256Sha256, 1).kid());
}

#[test]
fn key_file_roundtrip_and_tamper() {
    for alg in Algorithm::ALL {
        let k = key(*alg, 3);
        let f = k.to_key_file();
        let json = serde_json::to_string(&f).unwrap();
        let back: KeyFile = serde_json::from_str(&json).unwrap();
        assert_eq!(back.signing_key().unwrap().kid(), k.kid());
        assert!(back.public_only().secret.is_none());
        let mut bad = f.clone();
        bad.kid = "00".repeat(16);
        assert!(bad.verifying_key().is_err(), "kid must match key");
        let mut swapped = f.clone();
        swapped.secret = key(*alg, 4).to_key_file().secret;
        assert!(swapped.signing_key().is_err(), "secret must match public key");
    }
}

#[test]
fn json_signing_is_key_order_independent() {
    let k = key(Algorithm::Ed25519, 9);
    let a: serde_json::Value = serde_json::from_str(r#"{"b":1,"a":[1,2]}"#).unwrap();
    let b: serde_json::Value = serde_json::from_str(r#"{"a":[1,2],"b":1}"#).unwrap();
    let s = sign_json(&k, "ctx", &a).unwrap();
    verify_json(&k.verifying_key(), "ctx", &b, &s).unwrap();
}

#[test]
fn high_s_ecdsa_signatures_are_rejected() {
    use p256_order::N;
    let k = key(Algorithm::EcdsaP256Sha256, 5);
    let s = sign(&k, "ctx", b"m").unwrap();
    let mut raw = b64::decode(&s.sig).unwrap();
    // s' = n - s produces the malleable twin of a valid signature
    let s_part = num_bigint_sub(&N, &raw[32..]);
    raw[32..].copy_from_slice(&s_part);
    let twin = Signature { sig: b64::encode(&raw), ..s };
    assert!(verify(&k.verifying_key(), "ctx", b"m", &twin).is_err());
}

mod p256_order {
    pub const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6,
        0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];
}

fn num_bigint_sub(a: &[u8; 32], b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = a[i] as i16 - b[i] as i16 - borrow;
        borrow = if d < 0 {
            d += 256;
            1
        } else {
            0
        };
        out[i] = d as u8;
    }
    out
}

#[test]
fn trust_policy_hybrid_and_revocation() {
    let ed = key(Algorithm::Ed25519, 1);
    let ec = key(Algorithm::EcdsaP256Sha256, 2);
    let mut trust = TrustStore::new();
    trust.add(&ed.to_key_file(), "lab-ed").unwrap();
    trust.add(&ec.to_key_file(), "lab-ec").unwrap();
    let payload = b"bundle";
    let sigs = vec![sign(&ed, "evidence-bundle", payload).unwrap(), sign(&ec, "evidence-bundle", payload).unwrap()];

    let hybrid = VerifyPolicy {
        min_signatures: 2,
        required_algorithms: vec![Algorithm::Ed25519, Algorithm::EcdsaP256Sha256],
        ..Default::default()
    };
    assert!(trust.verify_set("evidence-bundle", payload, &sigs, &hybrid).ok);
    assert!(!trust.verify_set("evidence-bundle", payload, &sigs[..1], &hybrid).ok, "missing algorithm");

    // the same key signing twice does not count as two signatures
    let dup = vec![sigs[0].clone(), sigs[0].clone()];
    let r =
        trust.verify_set("evidence-bundle", payload, &dup, &VerifyPolicy { min_signatures: 2, ..Default::default() });
    assert!(!r.ok && r.valid_signatures == 1);

    trust.revoke(&ec.kid());
    let r = trust.verify_set("evidence-bundle", payload, &sigs, &hybrid);
    assert!(!r.ok && r.checks[1].error.as_deref().unwrap().contains("revoked"));

    // unknown key and disallowed algorithm
    let stranger = sign(&key(Algorithm::Ed25519, 99), "evidence-bundle", payload).unwrap();
    let r = trust.verify_set("evidence-bundle", payload, &[stranger], &VerifyPolicy::default());
    assert!(!r.ok && r.checks[0].error.as_deref().unwrap().contains("unknown key"));
    let only_ec = VerifyPolicy { allowed_algorithms: vec![Algorithm::EcdsaP256Sha256], ..Default::default() };
    assert!(!trust.verify_set("evidence-bundle", payload, &sigs[..1], &only_ec).ok);
}

#[test]
fn validity_windows_and_contexts() {
    let k = key(Algorithm::Ed25519, 1);
    let mut trust = TrustStore::new();
    trust.add(&k.to_key_file(), "lab").unwrap();
    let tk = trust.keys.get_mut(&k.kid()).unwrap();
    tk.not_before = Some("2026-01-01T00:00:00Z".into());
    tk.not_after = Some("2027-01-01T00:00:00Z".into());
    tk.contexts = vec!["evidence-bundle".into()];
    let s = sign(&k, "evidence-bundle", b"x").unwrap();
    let at = |t: &str| VerifyPolicy { at: Some(t.into()), ..Default::default() };
    assert!(trust.verify_set("evidence-bundle", b"x", std::slice::from_ref(&s), &at("2026-06-01T00:00:00Z")).ok);
    assert!(!trust.verify_set("evidence-bundle", b"x", std::slice::from_ref(&s), &at("2025-06-01T00:00:00Z")).ok);
    assert!(!trust.verify_set("evidence-bundle", b"x", std::slice::from_ref(&s), &at("2027-01-01T00:00:00Z")).ok);
    let s2 = sign(&k, "file-manifest", b"x").unwrap();
    assert!(!trust.verify_set("file-manifest", b"x", &[s2], &VerifyPolicy::default()).ok, "context not authorized");
}

#[test]
fn manifest_sign_verify_diff_and_cosign() {
    let ed = key(Algorithm::Ed25519, 1);
    let ec = key(Algorithm::EcdsaP256Sha256, 2);
    let mut trust = TrustStore::new();
    trust.add(&ed.to_key_file(), "release").unwrap();
    trust.add(&ec.to_key_file(), "release-ec").unwrap();
    let m = Manifest::from_entries(
        "agent v1",
        "2026-01-01T00:00:00Z",
        [("bin/agent", &b"ELF..."[..]), ("README", &b"hi"[..])],
    );
    assert_eq!(m.files[0].path, "README");
    let mut sm = m.clone().sign(&[&ed]).unwrap();
    assert!(sm.verify(&trust, &VerifyPolicy::default()).unwrap().ok);

    // tamper with the manifest after signing
    let mut tampered: SignedManifest = sm.clone();
    tampered.manifest.files[1].sha256 = "00".repeat(32);
    assert!(!tampered.verify(&trust, &VerifyPolicy::default()).unwrap().ok);

    // migration: co-sign with a second algorithm and require both
    sm.cosign(&ec).unwrap();
    let both = VerifyPolicy {
        min_signatures: 2,
        required_algorithms: vec![Algorithm::Ed25519, Algorithm::EcdsaP256Sha256],
        ..Default::default()
    };
    assert!(sm.verify(&trust, &both).unwrap().ok);

    let observed = Manifest::from_entries("x", "t", [("bin/agent", &b"ELF!!!"[..]), ("extra", &b"?"[..])]).files;
    let d = m.diff(&observed);
    assert_eq!(d.modified, vec!["bin/agent"]);
    assert_eq!(d.missing, vec!["README"]);
    assert_eq!(d.unexpected, vec!["extra"]);
}

#[test]
fn manifest_from_dir() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("sub")).unwrap();
    std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
    std::fs::write(dir.path().join("sub/b.bin"), b"bb").unwrap();
    let m = Manifest::from_dir("dir", "t", dir.path()).unwrap();
    assert_eq!(m.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["a.txt", "sub/b.bin"]);
    std::fs::write(dir.path().join("a.txt"), b"A").unwrap();
    assert_eq!(m.diff(&ceg_signing::manifest::scan(dir.path()).unwrap()).modified, vec!["a.txt"]);
}

#[test]
fn registry_metadata() {
    for a in Algorithm::ALL {
        let i = a.info();
        assert_eq!(i.quantum_safe, a.is_quantum_safe());
        assert_eq!(serde_json::to_value(a).unwrap(), serde_json::json!(a.as_str()));
        assert_eq!(Algorithm::parse(a.as_str()), Some(*a));
        // Declared sizes match real keys and signatures.
        let k = key(*a, 5);
        assert_eq!(k.verifying_key().to_bytes().len(), i.public_key_bytes, "{a} public key size");
        let s = sign(&k, "ctx", b"m").unwrap();
        assert_eq!(b64::decode(&s.sig).unwrap().len(), i.signature_bytes, "{a} signature size");
    }
}

#[test]
fn pq_key_files_round_trip_and_reject_tampering() {
    for alg in [Algorithm::MlDsa65, Algorithm::MlDsa65Ed25519] {
        let k = key(alg, 11);
        let kf = k.to_key_file();
        assert_eq!(b64::decode(kf.secret.as_ref().unwrap()).unwrap().len(), 32, "compact seed secret");
        let k2 = kf.signing_key().unwrap();
        assert_eq!(k2.kid(), k.kid());
        let s = sign(&k2, "ctx", b"m").unwrap();
        verify(&kf.verifying_key().unwrap(), "ctx", b"m", &s).unwrap();
        // Wrong secret for the public key is refused.
        let mut other = kf.clone();
        other.secret = key(alg, 12).to_key_file().secret;
        assert!(other.signing_key().is_err());
        // Truncated public key is refused.
        let mut pk = b64::decode(&kf.public).unwrap();
        pk.pop();
        assert!(VerifyingKey::from_bytes(alg, &pk).is_err());
        // Algorithm confusion: an ML-DSA signature relabelled as composite fails.
        let mut confused = s.clone();
        confused.alg = if alg == Algorithm::MlDsa65 { Algorithm::MlDsa65Ed25519 } else { Algorithm::MlDsa65 };
        assert!(verify(&kf.verifying_key().unwrap(), "ctx", b"m", &confused).is_err());
    }
}

#[test]
fn staged_migration_policies() {
    use ceg_signing::migration::{Plan, Stage};
    let ed = key(Algorithm::Ed25519, 1);
    let ml = key(Algorithm::MlDsa65, 2);
    let comp = key(Algorithm::MlDsa65Ed25519, 3);
    let mut trust = TrustStore::new();
    for (k, n) in [(&ed, "ed"), (&ml, "ml"), (&comp, "composite")] {
        trust.add(&k.to_key_file(), n).unwrap();
    }
    let p = b"evidence";
    let s = |k: &SigningKey| sign(k, "evidence-bundle", p).unwrap();
    let ok = |sigs: &[Signature], st: Stage| trust.verify_set("evidence-bundle", p, sigs, &st.policy()).ok;

    // Classical: anything valid.
    assert!(ok(&[s(&ed)], Stage::Classical));
    assert!(ok(&[s(&comp)], Stage::Classical));
    // Hybrid: classical-only and PQ-only are refused; dual signatures or the composite pass.
    assert!(!ok(&[s(&ed)], Stage::Hybrid));
    assert!(!ok(&[s(&ml)], Stage::Hybrid));
    assert!(ok(&[s(&ed), s(&ml)], Stage::Hybrid));
    assert!(ok(&[s(&comp)], Stage::Hybrid));
    // A forged (invalid) PQ half does not satisfy hybrid.
    let mut forged = s(&ml);
    forged.sig = s(&comp).sig;
    assert!(!ok(&[s(&ed), forged], Stage::Hybrid));
    // Post-quantum: classical signatures are not even counted.
    assert!(!ok(&[s(&ed)], Stage::PostQuantum));
    assert!(ok(&[s(&ml)], Stage::PostQuantum));
    assert!(ok(&[s(&ed), s(&comp)], Stage::PostQuantum));

    // Timeline: old evidence keeps verifying under the policy of its own time.
    let plan = Plan {
        stages: vec![
            ("2027-01-01T00:00:00Z".into(), Stage::Hybrid),
            ("2029-01-01T00:00:00Z".into(), Stage::PostQuantum),
        ],
    };
    assert_eq!(plan.stage_at("2026-06-01T00:00:00Z"), Stage::Classical);
    assert_eq!(plan.stage_at("2027-01-01T00:00:00Z"), Stage::Hybrid);
    assert_eq!(plan.stage_at("2030-01-01T00:00:00Z"), Stage::PostQuantum);
    assert!(trust.verify_set("evidence-bundle", p, &[s(&ed)], &plan.policy_at("2026-06-01T00:00:00Z")).ok);
    assert!(!trust.verify_set("evidence-bundle", p, &[s(&ed)], &plan.policy_at("2028-06-01T00:00:00Z")).ok);
}
