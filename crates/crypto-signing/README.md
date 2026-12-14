**English** | [繁體中文](README.zh-TW.md)

# ceg-signing — PQC Evidence Signing SDK

Crypto-agile signing for forensic evidence, audit logs, software releases and agent binaries.

- **Algorithms** (in a registry that records standard, status, quantum safety and sizes):
  - Ed25519 (RFC 8032);
  - ECDSA P-256/SHA-256 (FIPS 186-5);
  - **ML-DSA-65 (FIPS 204)**, deterministic variant, checked against the NIST ACVP vectors;
  - **ML-DSA-65 + Ed25519 composite** (`ml-dsa-65+ed25519`). Both halves sign one label-bound message representative, and both must verify, so the signature holds while either algorithm is unbroken. Its structure follows draft-ietf-lamps-pq-composite-sigs, but the encoding is CEG's own until the draft is final.

  Every algorithm uses the same wire format, and every secret is a 32-byte seed.
- **Domain separation:** signatures cover `"CEG-SIG-v1" 0 context 0 SHA-256(payload)`, so an
  evidence signature can never be replayed as a release signature.
- **Key IDs** bind an algorithm to a public key. Key files are portable JSON.
- **Trust policies:**
  - minimum distinct signers;
  - required algorithms (hybrid);
  - allowed algorithms;
  - validity windows;
  - per-key contexts;
  - revocation;
  - `require_quantum_safe` / `require_classical` (hybrid).
- **Staged migration** (`migration::Stage` / `Plan`, `ceg-sign verify --stage`):

  | Stage | Verifiers accept |
  |---|---|
  | `classical` | any valid signature |
  | `hybrid` | the composite, or Ed25519 *and* ML-DSA-65 side by side |
  | `post-quantum` | quantum-safe algorithms only |

  A `Plan` picks the stage by the record's timestamp, so old evidence keeps verifying under the rules of its own time.
- **Manifests:** sign every file under a directory and detect modified, missing or unexpected files.
- **Deterministic:** Ed25519, RFC 6979 ECDSA (low-S normalized; high-S twins are rejected) and the
  ML-DSA deterministic variant. No RNG is needed to sign, including in wasm32.
- **Benchmarks:** `cargo bench -p ceg-signing` (criterion) and
  `cargo run --release -p ceg-signing --example alg_report` (sizes, speed, peak heap). Results are in
  [`docs/benchmarks/n6-signing.md`](../../docs/benchmarks/n6-signing.md).
- **Bindings:** the same code runs in Node and Go through the `signing` WASM module
  (`signing.keygen`, `signing.sign`, `signing.verify_set`, `jcs.canonicalize`, `hash.sha256`).

```sh
cargo install ceg-signing --features cli
ceg-sign keygen --alg ed25519 --out lab.key.json
ceg-sign pubkey lab.key.json > lab.pub.json
ceg-sign manifest-sign ./release --subject "agent v1.2.0" --key lab.key.json --out release.manifest.json
ceg-sign manifest-verify ./release --manifest release.manifest.json --trust lab.pub.json

# post-quantum hybrid
ceg-sign keygen --alg ml-dsa-65+ed25519 --out pq.key.json
ceg-sign pubkey pq.key.json > pq.pub.json
ceg-sign sign --key pq.key.json --context release --out app.sig app.tar.gz
ceg-sign verify --trust pq.pub.json --context release --sig app.sig --stage hybrid app.tar.gz
ceg-sign algorithms
```

```rust
use ceg_signing::{Algorithm, SigningKey, sign_json, TrustStore, VerifyPolicy};
let key = SigningKey::generate(Algorithm::Ed25519)?;
let sig = sign_json(&key, "evidence-bundle", &bundle)?;
```
