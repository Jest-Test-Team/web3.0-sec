**English** | [繁體中文](README.zh-TW.md)

# ceg-evidence

**Verifiable blockchain evidence bundles** for Node.js and browsers. It is product N1 of ChainEvidence Guard.

- Collect Ethereum transactions and account state into a sealed `ceg-evidence/1` bundle. The bundle includes Merkle-Patricia **inclusion proofs** checked against the block header.
- Add signatures, chain-of-custody events and RFC 3161 timestamps.
- Verify offline.
- Export CASE/UCO JSON-LD.

**Zero runtime dependencies and no install scripts.** The Rust core ships as an embedded WebAssembly module. It is the same code as the Rust `ceg-evidence` CLI and the Go `go/evidence` package.

```bash
npm install ceg-evidence
```

## Quickstart (10 minutes)

```ts
import { EvidenceEngine, Rpc, collect, anchorFrom } from "ceg-evidence";

const eng = new EvidenceEngine();
const rpc = new Rpc("http://127.0.0.1:8545");            // e.g. local anvil: make infra-up
const input = await collect(rpc, { case: { case_id: "CASE-1", title: "Drain" }, actor: "Analyst", txs: [txHash], accounts: [addr] });
let bundle = eng.build(input);                            // re-checks every proof against the headers
const key = eng.keygen(crypto.getRandomValues(new Uint8Array(32)));
bundle = eng.sign(bundle, key, "Analyst");

const anchor = await anchorFrom([new Rpc(urlA), new Rpc(urlB)], 1, blockNumber);   // independent sources
const report = eng.verify({ bundle, anchors: [anchor], trustKeys: [{ ...key, secret: undefined }], requireAnchor: true });
console.log(report.valid, report.anchored, report.checks);
```

There is also a CLI: `npx ceg-evidence-js verify bundle.json --anchor 1:0x… --trust-key analyst.pub.json --require-anchor`. It exits with `0` for valid, `1` for invalid and `2` for a usage error.

## What a valid report means

| Field | Meaning |
|---|---|
| `valid` | No check failed: the digest, header hashes, proofs, custody chain and signatures (when a trust store is given) all hold. |
| `anchored` | Every block traces to a hash you trust. Without an anchor, the proofs only show the bundle is consistent with itself. |
| `facts` / `inferences` / `observed_claims` | Kept separate. Intel labels are observed claims with provenance, and nothing on-chain can prove them. |

A state proof is not an inclusion proof. It shows a balance at a block. It does not show which transaction moved the funds.

`collect` records only the RPC hostname in provenance, because RPC URLs often embed API keys.
