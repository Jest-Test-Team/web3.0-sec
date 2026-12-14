**English** | [繁體中文](README.zh-TW.md)

# ceg-evidence

Builds **verifiable blockchain evidence bundles** (`ceg-evidence/1`). It is product N1 of ChainEvidence Guard.

A bundle keeps three kinds of content apart.

| Kind | Examples | Strength |
|---|---|---|
| **Verifiable facts** | block headers; transactions and receipts with Merkle-Patricia inclusion proofs; account and storage state from `eth_getProof`; file hashes | Checked cryptographically offline against a trusted block hash |
| **Observed claims** | risk scores, labels, sanctions hits, fund flows from intel providers | Provenance only: provider, method, request ID, response hash, time |
| **Assertions** | "tx X moved 1 ETH" (fact), "sender is likely a drainer" (inference, 0.7) | Each one cites the items that support it. A *fact* may cite only verifiable items. |

The bundle digest is SHA-256 of the RFC 8785 canonical form of its sealed core. Signatures (via `ceg-signing`), RFC 3161 timestamps and hash-linked chain-of-custody events are all bound to that digest.

## What it does

- Canonical RLP with strict decoding: no non-minimal encodings, and nesting depth is limited.
- Ethereum Merkle-Patricia trie:
  - computes roots;
  - generates proofs;
  - verifies both inclusion and **exclusion** proofs;
  - is tested against the `ethereum/tests` trie vectors.
- Header RLP for every fork through Prague. The header hash must equal the block hash the node reported.
- Receipts encoded per EIP-2718. The transactions root and receipts root are rebuilt and compared with the header.
- `BundleBuilder` refuses inconsistent input. It rejects:
  - a header hash mismatch;
  - lists that do not reproduce the header roots;
  - a claimed balance or nonce that differs from the account proof;
  - a fact that rests on an observed claim.
- Exports CASE/UCO JSON-LD (`case_uco::export`).

## Quickstart (10 minutes)

```rust
use ceg_evidence::build::{BundleBuilder, sign_bundle};
use ceg_evidence::bundle::*;

let mut b = BundleBuilder::new("bundle-1", CaseInfo { case_id: "CASE-1".into(), title: "Drain".into(), examiner: None, organization: None },
    "2026-12-01T00:00:00Z", ToolInfo::this_crate(), "Analyst A");
let blk = b.add_block("ethereum", 1, &block_json, Finality::classify(n, head, safe, fin, now), prov, now)?;
let tx  = b.add_transaction("ethereum", 1, block_hash, &raw_txs, &receipts, tx_hash, prov, now)?;
b.assert("tx included in block", Basis::Fact, 1.0, &[&tx, &blk], None)?;
let mut bundle = b.seal(now)?;
sign_bundle(&mut bundle, &key, "Analyst A", now)?;
```

The `ceg-evidence` CLI in [`ceg-evidence-verifier`](../evidence-verifier) wraps this into `collect`, `sign`, `timestamp` and `verify` commands.

## Limits (by design)

- **A state proof is not an inclusion proof.** An account proof shows a balance at a block. It shows nothing about which transactions produced that balance.
- **Off-chain labels cannot be proven on-chain.** They are kept as observed claims with provenance.
- **Proofs need an anchor.** Without a block hash trusted independently (several RPC endpoints, an explorer, a light client), the proofs only show the bundle is consistent with itself.
- **Finality is recorded as the collecting node reported it.**

## Tests

- `cargo test -p ceg-evidence` runs offline against a captured anvil fixture.
- `CEG_IT=1 cargo test -p ceg-evidence --test anvil` (needs `make infra-up`) reproduces the header hash, the transactions and receipts roots, and `eth_getProof` from a live node.
