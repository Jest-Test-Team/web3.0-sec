use std::{hint::black_box, time::Instant};

use ceg_evidence::testing::{sample_bundle, sample_key};
use ceg_evidence_verifier::{Anchor, VerifyOptions, verify};
use ceg_signing::TrustStore;

fn main() {
    const ITERATIONS: u32 = 1_000;
    let (bundle, fixture) = sample_bundle();
    let mut trust = TrustStore::new();
    trust.add(&sample_key().verifying_key().to_key_file(), "Analyst A").expect("fixture trust");
    let options = VerifyOptions {
        anchors: vec![Anchor {
            chain_id: 31337,
            block_hash: fixture["block"]["hash"].as_str().expect("fixture block hash").into(),
            source: "synthetic fixture".into(),
        }],
        trust: Some(trust),
        files: [("notes.txt".into(), b"examiner notes".to_vec())].into(),
        require_anchor: true,
        require_signature: true,
        ..Default::default()
    };

    let start = Instant::now();
    for _ in 0..ITERATIONS {
        let report = black_box(verify(black_box(&bundle), black_box(&options)));
        assert!(report.valid && report.anchored && report.signed, "{report:?}");
        assert_eq!((report.facts, report.inferences, report.observed_claims), (2, 1, 1));
    }
    let ns_per_op = start.elapsed().as_secs_f64() * 1e9 / f64::from(ITERATIONS);
    println!("verify_signed_bundle {ITERATIONS} {ns_per_op:.2} ns/op");
}
