**English** | [繁體中文](README.zh-TW.md)

# crypto-intel-collector (E4)

A Go library and agent for SIEM, SOAR and SOC pipelines. It polls crypto intelligence providers and
EVM chains, and turns what it sees into **one normalized event stream** (`ceg.event/1`, JSON Lines).

It is part of [ChainEvidence Guard](../../README.md). It also works on its own:

```sh
go install github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/cmd/intel-collector@latest
```

In the monorepo the same agent runs as `ceg collect`. The detection rules and the SIEM output formats (OCSF,
CEF, syslog, OpenTelemetry, webhook) are in the [On-chain SIEM Connector](../../agents/siem-connector),
which is built on this package.

## Sources

**Intelligence** (`IntelSource`)
- Runs risk score, labels, sanctions and fund flow through [crypto-intel-sdk](../intel-sdk). The providers can be mock, the OFAC SDN list, BCS (unofficial), EVM, Esplora, TronGrid or any CEG API.
- Emits an event only when the answer **changes**: risk level or score, labels added or removed, or a sanctions hit. The first observation is flagged `initial`.
- Fund-flow edges become `transfer` events and are de-duplicated by transaction.
- Every call goes through the SDK's API Credit Guard. When the budget runs out, the cycle stops instead of overspending.

**EVM JSON-RPC** (`EVMSource`)
- Checks each new block's parent hash and keeps a window of recent block hashes. When a block is replaced, it emits **`chain.reorg`**, listing the depth, the fork block and the events it had emitted from the orphaned blocks, then re-reads the new branch.
- ERC-20 and ERC-721 `Transfer` events to or from watched wallets, with symbol and decimals read from the contract.
- `Approval` and `ApprovalForAll`, with unlimited allowances (≥ 2^128) and revocations flagged.
- EIP-1967 proxy events: `Upgraded`, `AdminChanged` and `BeaconUpgraded`.
- Safe owner, threshold, module and guard changes. This covers both Safe 1.3 (non-indexed) and Safe 1.4 (indexed) arguments.
- Stablecoin issuer actions:
  - freezes: USDT `AddedBlackList`, `RemovedBlackList` and `DestroyedBlackFunds`; USDC `Blacklisted` and `UnBlacklisted`;
  - pauses: `Pause` and `Unpause`;
  - supply changes: `Issue`, `Redeem`, `Mint` and `Burn`.
- Native balances of watched wallets: the new balance, the previous one and the delta.
- Optional `confirmations` setting, and `max_blocks` per poll.

**JSONL ingest** (`IngestSource`) tails files written by other systems, such as a custody platform
(`custody.tx`) or the Agent Payment Firewall (`agent.spend`).
- A line can be a full event or just its payload.
- The source checkpoints the byte offset and detects log rotation.
- Partial last lines are read again on the next poll. Invalid lines are counted and skipped.

## Delivery guarantees
- **Stable IDs:** an event ID is `sha256(source, kind, key)`, so the same log seen twice has the same ID.
- **De-duplication:** the collector remembers recently emitted IDs and drops repeats.
- **Atomic state:** each cycle's cursors and seen IDs are saved to a state file (mode 0600) only after the sink accepted the batch. If the sink fails, the cursors roll back and the same events are produced again on the next cycle. A restart resumes with no gaps and no repeats.

## Event format
Each event has an envelope: `spec_version`, `id`, `kind`, `time`, `observed_at`, `source`, `chain`, `subject`, `tags`, `block`, `tx_hash`, `log_index` and `provenance`.
The kind-specific payload goes in `data`.

- The JSON Schema is [`schemas/events/chain-event.schema.json`](../../schemas/events/chain-event.schema.json).
- `intel-collector -kinds` lists the kinds.
- `intel-collector -validate events.jsonl` checks a file, rejecting unknown fields and missing required ones.

## Quickstart (no API key, no node)
```sh
cd go/intel-collector/examples
go run ../cmd/intel-collector -config mock-only.json -once          # mock intelligence
go run ../cmd/intel-collector -config mock-only.json -once | go run ../cmd/intel-collector -validate -
```
With a chain, run `make infra-up` from the repo root for a local anvil. Then:
```sh
CEG_EVM_RPC_URL=http://127.0.0.1:8545 go run ../cmd/intel-collector -config collector.json
```
RPC URLs are read from the environment variable named by `rpc_url_env`, which keeps API keys out of config files. Provider
credentials use the SDK's variables (`BCS_API_KEY`, `OFAC_SDN_PATH`, …).

## Library
```go
src := &collector.EVMSource{RPC: &evm.RPC{URL: url}, Watch: []collector.Watch{{Address: "0x…", Tags: []string{"treasury"}}},
	Stablecoins: []collector.Stablecoin{collector.USDTEthereum, collector.USDCEthereum}}
c := &collector.Collector{Sources: []collector.Source{src}, Sink: mySink, State: collector.NewState(0)}
events, err := c.Once(ctx) // or c.Run(ctx)
```
`collector/evmtest` is an in-memory EVM JSON-RPC chain that can mine blocks with logs and reorganize its tip. Use it for tests and demos.

## Tests
- `go test ./...` runs the unit tests: decoding, reorgs, confirmations, sink replay, state persistence, credit budget, ingest rotation and the CLI.
- `make infra-up && CEG_IT=1 go test -tags integration ./...` reproduces a real anvil reorg with `evm_snapshot` and `evm_revert`.

License: Apache-2.0.
