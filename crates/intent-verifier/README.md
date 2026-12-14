**English** | [繁體中文](README.zh-TW.md)

# ceg-intent: Transaction Intent Verifier

`ceg-intent` checks that what a wallet is about to sign is what the user meant. It is product H2 of ChainEvidence Guard.

You give it the user's **intent** (for example "send 100 USDC to Bob") and the exact **payload** (a transaction or EIP-712 typed data). It returns `approved`, `review` or `rejected`, with machine-readable reason codes. An approval can then be signed and **bound to the payload hash**, so a payload that is swapped after review is refused at signing time.

| Feature | Module |
|---|---|
| EIP-712 validation, `encodeType`, `hashStruct`, signing digest (spec vector tested) | `eip712` |
| ERC-7730 clear-signing rendering (`tokenAmount`, `addressName`, `date`, `enum`, …), hidden-parameter detection, descriptor lint, scaffolding | `erc7730` |
| Bounded ABI calldata decoding, with nested Safe `execTransaction` and `multicall` | `abi` |
| Proxy resolution: EIP-1967 (impl/admin/beacon), EIP-1822, OZ legacy, EIP-1167 clones, EIP-7702 delegation, Safe | `proxy` |
| Simulation through `eth_simulateV1` (traceTransfers), with a `debug_traceCall` callTracer fallback; asset deltas, approvals, privileged effects | `simulate` |
| Intent vs payload comparison | `intent` |
| Signed approval records bound to the payload and intent hashes (`ceg-signing`) | `binding` |

The library does no I/O. Proxy resolution is a state machine: it returns the JSON-RPC calls it needs, and the host runs them. That lets the same core run natively, in Go (`go/intent`, through wazero) and in Node (`ceg-intent` on npm). The `rpc` feature (on by default, used by the CLI) adds a small blocking JSON-RPC client.

## Quickstart (10 minutes)

```bash
cargo install ceg-intent        # or: cargo run -p ceg-intent --
ceg-intent verify go/intent/examples/transfer-request.json --descriptor crates/intent-verifier/testdata/erc20-descriptor.json
ceg-intent verify go/intent/examples/permit-phishing-request.json   # exit 3: PERMIT_SIGNATURE, UNLIMITED_APPROVAL
ceg-intent verify request.json --rpc http://127.0.0.1:8545          # also resolves proxies and simulates
ceg-intent lint my-descriptor.json --strict
ceg-intent approve request.json --key approver.json --ttl 300 -o approval.json
ceg-intent check --approval approval.json --payload payload.json --trust approver.pub.json
```

`verify` exits with `0` for approved, `2` for review, `3` for rejected and `4` for an error.

```rust
use ceg_intent::{verify, Request, Decision};
let req: Request = serde_json::from_value(serde_json::json!({
    "intent": {"action": "transfer", "chain_id": 1, "token": usdc, "decimals": 6, "amount": "100", "recipient": bob},
    "payload": {"tx": {"chainId": 1, "to": usdc, "data": calldata}}
}))?;
let verdict = verify(&req)?;
assert_eq!(verdict.decision, Decision::Approved);
```

## Intent actions and reason codes

The intent `action` is one of:
- `transfer` (a token, or `"native"`)
- `approve`
- `revoke`
- `swap` (`max_spend` / `min_receive`)
- `contract_call` (`contract`, `function`, `expected_implementation`)
- `sign_typed` (`primary_type`)

| Severity | Codes |
|---|---|
| reject | `CHAIN_MISMATCH`, `SIGNER_MISMATCH`, `ACTION_MISMATCH`, `TOKEN_MISMATCH`, `RECIPIENT_MISMATCH`, `AMOUNT_MISMATCH`, `AMOUNT_EXCEEDS_INTENT`, `SPENDER_MISMATCH`, `UNLIMITED_APPROVAL`, `SET_APPROVAL_FOR_ALL`, `TARGET_MISMATCH`, `FUNCTION_MISMATCH`, `UNEXPECTED_NATIVE_VALUE`, `DELEGATECALL`, `PRIVILEGED_CALL`, `EIP7702_DELEGATION`, `IMPLEMENTATION_MISMATCH`, `PERMIT_SIGNATURE`, `TRANSFER_AUTHORIZATION`, `PRIMARY_TYPE_MISMATCH`, `DOMAIN_MISMATCH`, `VALIDITY_TOO_LONG`, `SIMULATION_REVERTED`, `PRIVILEGED_EFFECT`, `UNEXPECTED_OUTFLOW`, `OUTFLOW_EXCEEDS_INTENT`, `RECIPIENT_UNDERPAID`, `RECEIVE_BELOW_MINIMUM`, `UNEXPECTED_APPROVAL` |
| review | `UNDECODED_CALLDATA`, `NO_CLEAR_SIGNING`, `HIDDEN_PARAMETERS`, `UPGRADEABLE_TARGET`, `EMBEDDED_APPROVAL`, `NOT_SIMULATED`, `CHAIN_UNSPECIFIED`, `DOMAIN_NO_CHAIN`, `DOMAIN_NO_CONTRACT`, `RECIPIENT_UNSPECIFIED` |

EIP-3009 `TransferWithAuthorization` / `ReceiveWithAuthorization` (the signature that x402 "exact" EVM payments use) is checked like a transfer: the payee must equal `recipient`, the value must equal `amount` or stay within `max_spend`, and `validBefore` must respect `max_validity_secs`. Under any other intent such a signature is rejected as `TRANSFER_AUTHORIZATION`.

`require_clear_signing: true` turns the clear-signing review codes into rejections.

An approval record can be created for a `review` verdict only when the approver acknowledges every review code (`--ack CODE`). A `rejected` verdict can never be bound.

## Limits

- Simulation shows what happens **at the simulated block**. State can change before inclusion, so pair it with slippage bounds (`min_receive`) and short approval lifetimes.
- ERC-7730 rendering is only as trustworthy as the descriptor. Load descriptors from a source you trust, such as a vetted registry, not from the dapp that asks for the signature.
- Address names come from your `registry.address_book`, never from on-chain metadata.

## Tests

- `cargo test -p ceg-intent` covers the EIP-712 spec vector, decoding edge cases, and attack scenarios: recipient swap, unlimited approval, permit phishing, Safe delegatecall, a hidden drain caught by simulation, and binding tamper.
- `CEG_IT=1 cargo test -p ceg-intent --test anvil` runs the anvil tests: proxy resolution set up through `anvil_setCode`/`anvil_setStorageAt`, and native-transfer and revert simulation.
