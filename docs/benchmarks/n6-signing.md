**English** | [繁體中文](n6-signing.zh-TW.md)

# N6 signing benchmarks

These numbers cover every algorithm in the `ceg-signing` registry. All signatures use the same domain-separated preimage (`"CEG-SIG-v1" 0 context 0 SHA-256(payload)`) over a 1 KiB payload.

**How measured:**
- Machine: Apple M3 (arm64), Rust 1.100, `--release`, single thread, 2026-12-12.
- Speed: criterion (`cargo bench -p ceg-signing`), cross-checked with `cargo run --release -p ceg-signing --example alg_report`.
- Peak heap: a counting global allocator in `alg_report`. It reports the heap above the baseline during each operation. Stack use is not counted.

| Algorithm | Public key (B) | Signature (B) | Key file secret (B) | Keygen (µs) | Sign 1 KiB (µs) | Verify (µs) | Peak heap keygen / sign / verify (KiB) |
|---|---:|---:|---:|---:|---:|---:|---|
| Ed25519 | 32 | 64 | 32 | 27.0 | 27.4 | 30.7 | 0.0 / 0.2 / 0.1 |
| ECDSA P-256 / SHA-256 | 33 | 64 | 32 | 167.1 | 169.0 | 176.0 | 0.0 / 0.2 / 0.1 |
| ML-DSA-65 | 1952 | 3309 | 32 | 91.6 | 193.0 | 33.7 | 136.3 / 44.1 / 9.8 |
| ML-DSA-65 + Ed25519 (composite) | 1984 | 3373 | 32 | 116.9 | 271.7 | 62.7 | 136.3 / 48.1 / 9.9 |

**Reading the table:**
- **Verification cost is not the obstacle.** ML-DSA-65 verifies about as fast as Ed25519 and 5× faster than P-256. The composite costs roughly the sum of its two parts.
- **Size is the real cost.** Signatures grow ~52× (64 B to 3.3 KB). An evidence bundle with three signers carries about 10 KB of signatures instead of 200 B. On-chain anchoring should therefore store the bundle digest only, never the signatures.
- **Signing is deterministic** (the FIPS 204 deterministic variant). Rejection sampling makes ML-DSA signing time vary with the message, so a mean over many messages is more representative than one run.
- **Secrets stay small.** ML-DSA keys are stored as the 32-byte FIPS 204 seed ξ. The 4 KB expanded key is rebuilt on load, which accounts for the 136 KiB keygen peak (mostly the expanded matrix Â). Long-lived signers should keep the loaded key rather than reload it for every signature.

**Correctness:** ML-DSA-65 key generation and deterministic signing reproduce the NIST ACVP vectors in `crates/crypto-signing/testdata/acvp-ml-dsa-65.json` (keyGen tcId 26 and 27; sigGen tgId 3, external/pure/deterministic with a context string).
