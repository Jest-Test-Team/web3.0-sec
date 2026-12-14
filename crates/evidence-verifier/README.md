**English** | [繁體中文](README.zh-TW.md)

# ceg-evidence-verifier

An offline, deterministic verifier for `ceg-evidence/1` bundles, plus the `ceg-evidence` CLI. It is product N1 of ChainEvidence Guard.

## Checks

Each check is reported as `PASS`, `WARN` or `FAIL`.

| Check | What is verified |
|---|---|
| `digest` | Recomputes the bundle digest from its RFC 8785 canonical form |
| `header-hash` | keccak(header RLP) equals the block hash, and the block number matches |
| `anchor` | The block hash is trusted (`--anchor`, or `--anchor-rpc` with several endpoints that agree). Trust also extends back through `parentHash` links. |
| `tx-inclusion` / `receipt-inclusion` | Merkle-Patricia proofs against the header's `transactionsRoot` and `receiptsRoot`. The raw transaction must hash to `tx_hash`. |
| `account-proof` | `eth_getProof` account and storage proofs against `stateRoot`, including proofs that an account is absent |
| `provenance` | Every observed claim names its source |
| `assertion` | Every cited item exists, and facts rest only on verifiable items |
| `custody-link` / `custody-signature` | Events are hash-linked, contiguous and bound to the digest. Signatures are checked when present. |
| `signatures` | `ceg-signing` trust store and policy: a minimum count, distinct keys, revocation, validity windows |
| `rfc3161` | The token's imprint matches the digest, and the CMS signature verifies against a **pinned** TSA certificate (ECDSA P-256 or RSA) |

Exit codes: `0` valid, `1` invalid, `2` usage error.

By default, a missing anchor, signature or timestamp is only a warning. `--strict` (or the `--require-*` flags) turns each of these into a failure.

## Quickstart (10 minutes)

```bash
make infra-up                                    # local anvil
cargo install --path crates/crypto-signing --features cli
cargo install --path crates/evidence-verifier --features cli
ceg-sign keygen --alg ed25519 --out analyst.json && ceg-sign pubkey analyst.json > analyst.pub.json

ceg-evidence collect --rpc http://127.0.0.1:8545 --tx 0x<hash> --account 0x<addr> \
  --case-id CASE-1 --title "Drain investigation" --examiner "Analyst A" --key analyst.json -o bundle.json
ceg-evidence custody bundle.json --action transferred --actor "Lab B" --key analyst.json
ceg-evidence anchor --rpc https://rpc-a.example --rpc https://rpc-b.example --block finalized   # -> chain:hash
ceg-evidence verify bundle.json --anchor 1:0x<hash> --trust-key analyst.pub.json --require-anchor
ceg-evidence export-case bundle.json -o bundle.case.jsonld
```

`ceg-evidence timestamp --tsa-url <URL>` sends **only the digest** to the TSA you name. Adding `--tsa-cert tsa.pem` to `verify` pins that TSA's certificate.

## Library

```rust
let report = ceg_evidence_verifier::verify(&bundle, &VerifyOptions { anchors, trust: Some(store), require_anchor: true, ..Default::default() });
assert!(report.valid && report.anchored);
```

## Tamper suite

`tests/verify.rs` makes 32 independent edits to a sealed, signed bundle. The edits touch:
- metadata and the digest;
- items, provenance, raw transaction and receipt bytes, proof nodes;
- headers, finality, balance and nonce;
- assertions;
- custody order, content and signatures;
- bundle signatures.

The verifier must reject every one. A separate test re-seals a forged bundle with a valid digest and custody chain and shows the trust store still rejects it.

For the RFC 3161 parser, the test flips every byte of a token. A flip inside the signed TSTInfo, the signed attributes or the signature must always be detected. No flip anywhere may produce a different accepted timestamp.

Test TSA material is in `testdata/tsa`. It is self-signed and for tests only.

## Scope

- RFC 3161 certificate path building and revocation are out of scope. Pinning the TSA certificate is the trust decision.
- Anchors from `--anchor-rpc` are as trustworthy as the endpoints are independent.
