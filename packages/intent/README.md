**English** | [繁體中文](README.zh-TW.md)

# ceg-intent

**Transaction intent verifier** for wallets, agents and co-signers. Check that a transaction or EIP-712 signature does what the user asked before anyone signs it. It is product H2 of ChainEvidence Guard.

- EIP-712 validation and signing digest.
- ERC-7730 clear-signing rendering, with hidden-parameter detection, plus a descriptor linter.
- Calldata decoding, including nested Safe `execTransaction` and `multicall`.
- Proxy resolution: EIP-1967, beacon, EIP-1822, clones, EIP-7702, Safe.
- Simulation (`eth_simulateV1`, falling back to `debug_traceCall`) with per-holder asset deltas.
- `approved` / `review` / `rejected` verdicts with reason codes (`RECIPIENT_MISMATCH`, `UNLIMITED_APPROVAL`, `PERMIT_SIGNATURE`, `DELEGATECALL`, `UNEXPECTED_OUTFLOW`, …).
- Signed approvals bound to the payload hash.

**Zero runtime dependencies and no install scripts.** The Rust core ships as embedded WebAssembly. It is the same code as the Rust crate `ceg-intent` and the Go module `go/intent`.

```bash
npm install ceg-intent
```

## Quickstart (10 minutes)

```ts
import { IntentVerifier, Rpc } from "ceg-intent";

const v = new IntentVerifier();
const verdict = await v.verifyOnline(new Rpc("http://127.0.0.1:8545"), {
  intent: { action: "transfer", chain_id: 1, token: USDC, decimals: 6, amount: "100", recipient: BOB, from: ME },
  payload: { tx: { chainId: 1, from: ME, to: USDC, data: calldata } },
  descriptors: [erc7730Descriptor],                 // from a registry you trust
});
if (verdict.decision !== "approved") throw new Error(verdict.reasons.map((r) => r.code).join(", "));
const approval = v.bind(request, approverKey, { ttl: 300 });
// at the signer
v.checkBinding(approval, payload, [approverPublicKey]).ok;
```

### MCP server for agents

`npx ceg-intent-js mcp` serves read-only tools over stdio:
- `verify_intent`
- `hash_typed_data`
- `decode_calldata`
- `render_clear_signing`
- `lint_erc7730`
- `resolve_proxy`
- `simulate_transaction`

Set `CEG_EVM_RPC_URL` to enable the online tools. No tool signs or broadcasts anything.

### CLI

```bash
npx ceg-intent-js verify request.json --descriptor d.json    # exit 0 approved, 2 review, 3 rejected
npx ceg-intent-js lint descriptor.json
npx ceg-intent-js hash-typed typed-data.json
```

Reason codes and limits: see the [crate README](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/crates/intent-verifier#readme).
