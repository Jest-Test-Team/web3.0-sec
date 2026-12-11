# ceg-signing — PQC Evidence Signing SDK

Crypto-agile signing for forensic evidence, audit logs, software releases and agent binaries.

- **Algorithms:** Ed25519 (RFC 8032) and ECDSA P-256/SHA-256 (FIPS 186-5), in an algorithm registry
  that records status and quantum safety. **ML-DSA-65 (FIPS 204)** and classical + post-quantum
  hybrid signatures are added on the same wire format (roadmap phase 4).
- **Domain separation:** signatures cover `"CEG-SIG-v1" 0 context 0 SHA-256(payload)`, so an
  evidence signature can never be replayed as a release signature.
- **Key IDs** bind an algorithm to a public key. Key files are portable JSON.
- **Trust policies:**
  - minimum distinct signers;
  - required algorithms (hybrid);
  - allowed algorithms;
  - validity windows;
  - per-key contexts;
  - revocation.
- **Manifests:** sign every file under a directory and detect modified, missing or unexpected files.
- **Deterministic:** Ed25519 and RFC 6979 ECDSA, with low-S normalization; high-S twins are rejected.
- **Bindings:** the same code runs in Node and Go through the `signing` WASM module
  (`signing.keygen`, `signing.sign`, `signing.verify_set`, `jcs.canonicalize`, `hash.sha256`).

```sh
cargo install ceg-signing --features cli
ceg-sign keygen --alg ed25519 --out lab.key.json
ceg-sign pubkey lab.key.json > lab.pub.json
ceg-sign manifest-sign ./release --subject "agent v1.2.0" --key lab.key.json --out release.manifest.json
ceg-sign manifest-verify ./release --manifest release.manifest.json --trust lab.pub.json
```

```rust
use ceg_signing::{Algorithm, SigningKey, sign_json, TrustStore, VerifyPolicy};
let key = SigningKey::generate(Algorithm::Ed25519)?;
let sig = sign_json(&key, "evidence-bundle", &bundle)?;
```
