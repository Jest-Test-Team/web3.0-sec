//! Speed of keygen, sign and verify for every registered algorithm.
//! Run: `cargo bench -p ceg-signing`.
use ceg_signing::{Algorithm, SigningKey, sign, verify};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

fn bench(c: &mut Criterion) {
    let payload = vec![7u8; 1024];
    for alg in Algorithm::ALL {
        let mut g = c.benchmark_group(alg.as_str());
        g.bench_function("keygen", |b| b.iter(|| SigningKey::from_seed(*alg, black_box(&[9; 32])).unwrap()));
        let k = SigningKey::from_seed(*alg, &[9; 32]).unwrap();
        let vk = k.verifying_key();
        g.bench_function("sign_1KiB", |b| b.iter(|| sign(&k, "bench", black_box(&payload)).unwrap()));
        let s = sign(&k, "bench", &payload).unwrap();
        g.bench_function("verify_1KiB", |b| b.iter(|| verify(&vk, "bench", black_box(&payload), &s).unwrap()));
        g.finish();
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
