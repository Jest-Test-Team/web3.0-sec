**English** | [繁體中文](README.zh-TW.md)

# ceg-signing (npm): post-quantum-ready signing

This package provides crypto-agile signatures for evidence, audit logs, software releases and agent binaries:
- **ML-DSA-65** (FIPS 204);
- an **ML-DSA-65 + Ed25519 composite** that holds while either algorithm is unbroken;
- Ed25519 and ECDSA P-256.

It also covers trust policies, staged classical-to-post-quantum migration, and signed file manifests.

The Rust core (`ceg-signing`) is embedded as WASM. The package has **zero dependencies** and no install scripts, and it runs in Node ≥ 20 and in browsers (create the `Signer` inside a Web Worker). Signatures are byte-identical to the Rust crate and the Go module (`go/signing`). ML-DSA output is checked against NIST ACVP vectors and against Go's `crypto/mldsa`.

## 10-minute quickstart

```sh
npm i ceg-signing
npx ceg-sign-js keygen --out pq.key.json                 # ML-DSA-65 + Ed25519 by default
npx ceg-sign-js pubkey pq.key.json > pq.pub.json
npx ceg-sign-js manifest-sign ./dist --subject "app v1.2.0" --key pq.key.json --out dist.manifest.json
npx ceg-sign-js manifest-verify ./dist --manifest dist.manifest.json --trust pq.pub.json --stage post-quantum
```

```ts
import { Signer, trustStore } from "ceg-signing";

const s = new Signer();
const key = s.keygen("ml-dsa-65+ed25519");                // seed from crypto.getRandomValues
const sig = s.sign(key, "evidence-bundle", { json: bundle });   // RFC 8785 canonical JSON
const trust = trustStore([{ key: s.publicKey(key), name: "Lab A" }]);
const report = s.verify(trust, "evidence-bundle", { json: bundle }, [sig], s.stagePolicy("hybrid"));
```

## Migration stages

| Stage | Verifiers accept |
|---|---|
| `classical` | any valid signature |
| `hybrid` | the composite, or Ed25519 *and* ML-DSA-65 side by side |
| `post-quantum` | quantum-safe algorithms only |

`s.stagePolicy({ stages: [["2027-01-01T00:00:00Z", "hybrid"]] }, record.at)` picks the policy that was in force when a record was signed, so old evidence keeps verifying.

## Sizes

| Algorithm | Public key | Signature |
|---|---:|---:|
| `ed25519` | 32 B | 64 B |
| `ecdsa-p256-sha256` | 33 B | 64 B |
| `ml-dsa-65` | 1952 B | 3309 B |
| `ml-dsa-65+ed25519` | 1984 B | 3373 B |

Every secret is a 32-byte seed. For speed and memory, see [`docs/benchmarks/n6-signing.md`](../../docs/benchmarks/n6-signing.md).

License: Apache-2.0
