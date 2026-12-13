**English** | [繁體中文](README.zh-TW.md)

# crosschain-monitor (H6: Cross-chain Risk Monitor)

Reconciles the two legs of every bridge transfer: **lock → mint** and **burn → release**. Legs
are matched by `transfer_id` (the message ID or nonce) across chains. The monitor alerts on the
failure modes behind most bridge losses.

| Rule | Severity | Meaning |
|---|---|---|
| `UNBACKED_MINT` / `UNBACKED_RELEASE` | critical | destination leg with no source leg after the SLA (in `check`: by the end of the input) |
| `REPLAYED_MESSAGE` | critical | one transfer executed twice on the destination |
| `AMOUNT_INFLATED` | critical | destination amount above the source amount |
| `SUPPLY_INVARIANT` | critical | minted − burned > locked − released for a bridge and token (once per breach) |
| `ACTIVITY_WHILE_PAUSED` | critical | mint or release while the bridge is paused |
| `LEG_KIND_MISMATCH`, `TOKEN_MISMATCH` | critical | lock completed by a release, or a different token |
| `VALIDATOR_SET_CHANGED` | high; critical if the threshold drops or is not a majority | guardian/validator set or threshold changed |
| `RECIPIENT_MISMATCH`, `CHAIN_MISMATCH` | high | paid to someone else, or on another chain |
| `BRIDGE_PAUSED`, `DUPLICATE_SOURCE_EVENT` | high | pause; a transfer ID reused on the source side |
| `AMOUNT_SHORTFALL` | medium | destination received more than `fee_tolerance` (default 1%) less |
| `STUCK_TRANSFER` | medium | source leg with no destination after the SLA (default 30m) |
| `LARGE_TRANSFER` | medium | at or above the per-token `large_transfer` limit |

Amounts are exact decimals. Legs that arrive out of order are reconciled when the second one
arrives, and `check` sorts its input by event time.

## Install

```bash
go install github.com/Jest-Test-Team/web3.0-sec/agents/crosschain-monitor/cmd/crosschain-monitor@latest   # or: ceg crosschain …
```

## CLI

```bash
# Batch reconciliation of a complete event file (alerts are JSON lines on stdout)
crosschain-monitor check -config examples/config.json examples/bridge-events.jsonl
# stderr: 14 events, 8 alerts map[critical:5 high:1 medium:2]   -> exit 3

# Live: poll eth_getLogs on each configured contract (after `confirmations` blocks)
crosschain-monitor sources -config examples/config.json     # print each source's topic0
crosschain-monitor watch -config examples/config.json -webhook https://soc.example/hooks/bridge
# or feed normalized events from another pipeline:
some-indexer | crosschain-monitor watch -config examples/config.json -stdin
```

Exit codes: 0 OK, 1 error, 2 usage, 3 (`check`) an alert at or above `-fail-on` (default `high`).

## Event format (`check`, `watch -stdin`)

```json
{"bridge":"examplebridge","kind":"lock","transfer_id":"t1","src_chain":"ethereum","dst_chain":"arbitrum",
 "chain":"ethereum","token":"USDC","amount":"100","from":"0x…","to":"0x…","tx_hash":"0x…","time":"2026-12-01T10:00:00Z"}
```

`kind` is `lock`, `mint`, `burn`, `release`, `validator_change` (with `threshold`, `old_threshold`
and `validators`), `pause` or `unpause`.

## Sources (`watch`)

Each source maps one contract event to bridge events. The event signature is parsed and its
topic0 is computed (keccak-256). Indexed and data parameters of static ABI types are decoded
(address, bool, uintN, intN, bytesN), and `amount` is scaled by `decimals`. See
[`examples/config.json`](examples/config.json):

```json
{"name":"eth-lock","chain":"ethereum","rpc":"http://127.0.0.1:8545","bridge":"examplebridge",
 "contract":"0x…","kind":"lock","token":"USDC","decimals":6,"dst_chain":"arbitrum",
 "event":"Locked(bytes32 indexed id, address indexed from, address to, uint256 amount)",
 "fields":{"transfer_id":"id","from":"from","to":"to","amount":"amount"}}
```
