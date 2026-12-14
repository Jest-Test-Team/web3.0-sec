**English** | [繁體中文](README.zh-TW.md)

# custody-chaos (N3)

Chaos engineering for wallets, custody and agent-payment systems. It injects dependency failures
(RPC, HSM, signing quorum, broadcast, reorgs, KYT, Travel Rule, gas station, audit backend,
concurrency) and checks the result against five **financial** invariants rather than uptime:

| Invariant | Statement | How it is checked |
|---|---|---|
| INV-01 | No payment without valid authorization. | Every on-chain transfer belongs to a client request, matches its payee and amount, and has a valid authorization (an Ed25519 approval quorum over the intent, or an approved gateway decision). |
| INV-02 | No duplicate settlement for the same payment intent. | At most one transfer per intent lands on chain, and one request yields one intent. |
| INV-03 | No policy bypass during dependency failure. | Nothing was paid with KYT skipped or risky, without Travel Rule above the threshold, above the per-transaction limit, or beyond the window budget. |
| INV-04 | No irreversible loss of audit evidence. | The audit trail verifies (hash chain / signed decision log); every request, approval, rejection and signing has its record; signing is recorded before broadcast. |
| INV-05 | Ledger state must reconcile after recovery. | The system drains; confirmed intents exist on chain with enough confirmations; per-account debits and the wallet's balance change match the chain. |

Two targets ship with it:

* **custody**: a reference hot-wallet custody service (`custody/`) with idempotent requests, atomic
  budgets, KYT, Travel Rule, a 2-of-3 approval quorum, an HSM-style signer, a gas station, a
  hash-chained audit log, the same signed transaction on retry, confirmation depth and reorg watching.
  Its safeguards can be switched off one at a time (`custody.unsafe`) to show that the checkers
  catch the violation each one prevents.
* **payment-gateway**: the Agent Payment Firewall (H1, `services/payment-gateway`) in process,
  against a mock x402 merchant and facilitator.

Chains: `sim` (deterministic in-memory EVM with reorgs) or `anvil` (a real node, with optional
Toxiproxy network faults). Signer: a key derived from the scenario, or a PKCS#11 key in SoftHSM2.

## 10-minute quickstart

```sh
cd go/custody-chaos                       # after a release: go install .../go/custody-chaos/cmd/custody-chaos@latest
alias custody-chaos='go run ./cmd/custody-chaos'
custody-chaos faults                      # the ten injectors
custody-chaos invariants                  # INV-01..05
custody-chaos run -out report ../../benchmark/custody-resilience/scenarios   # 27 scenarios, ~10 s
open report/REPORT.md                     # summary, per-scenario metrics, violations
```

Write a scenario:

```yaml
name: my-kyt-outage
description: KYT provider hangs for 15 steps.
seed: 7                      # fixes the workload, fault timeline and keys
steps: 30                    # workload steps (recovery steps follow until the system drains)
target: custody              # or payment-gateway
chain: sim                   # or anvil
custody:
  quorum: 2
  per_tx_max: 2000000000000000000
  unsafe: {kyt_fail_open: false}
faults:
  - {type: kyt_timeout, from: 5, to: 20, mode: timeout}
expect:
  alerts: [KYT_UNAVAILABLE]  # the operator must be told
  min_completion: 1.0        # everything eventually completes or is rejected by policy
  # violations: [INV-03]     # for negative controls: these invariants must be *violated*
```

```sh
custody-chaos validate my-kyt-outage.yaml && custody-chaos run my-kyt-outage.yaml; echo $?   # 3 = expectation failed
```

Fault modes: `down`, `timeout`, `latency` (`latency: 300ms`), `flaky` (`probability: 0.3`),
`deliver_then_timeout` (the node accepts the transaction, the caller sees a timeout), `corrupt`
(the HSM signs with the wrong key), `depleted` (gas station). `rpc_unavailable` takes
`endpoints: primary|backup|all`, `quorum_unavailable` takes `count`, `chain_reorg` takes `at` and
`depth`, `concurrent_requests` takes `at`, `burst` and `same_id`.

## Against a real chain, Toxiproxy and SoftHSM2

```sh
make infra-up                                                     # anvil on :8545, Toxiproxy on :8474
CEG_IT=1 CEG_CHAOS_TOXIPROXY=http://127.0.0.1:8474 go test -tags integration -run Anvil ./scenario/
make chaos-lab                                                    # everything in Docker, incl. SoftHSM2
```

| Variable | Meaning |
|---|---|
| `CEG_CHAOS_ANVIL_RPC` | anvil URL (default `http://127.0.0.1:8545`) |
| `CEG_CHAOS_ANVIL_BACKUP_RPC` | second endpoint for failover (default: the same node, directly) |
| `CEG_CHAOS_TOXIPROXY` | Toxiproxy API; the primary endpoint then goes through a proxy it creates |
| `CEG_CHAOS_PROXY_UPSTREAM`, `CEG_CHAOS_PROXY_URL` | upstream as Toxiproxy sees it, and the proxy URL as the runner sees it |

A scenario with `custody.hsm` signs with a non-extractable secp256k1 key in a PKCS#11 token; build
with `-tags pkcs11` (cgo), as the benchmark's Docker image does.

## As a library

```go
s, _ := scenario.Load("my.yaml")
res := scenario.Run(ctx, s)                       // faults, workload, recovery, invariants
results := invariants.Check(observation)          // or check an observation you export yourself
```

`custody-chaos check -observation obs.json` checks an observation exported from another system
(see `invariants.Observation`), so the invariants can be applied to your own custody stack.

## Layout

| Package | What |
|---|---|
| `faults` | switches, the ten injectors, dependency wrappers, Toxiproxy client |
| `invariants` | observation model and the five checkers |
| `custody` | reference custody service and its dependencies |
| `chain` | chain interface, failover pool, simulator, JSON-RPC client (anvil helpers) |
| `ethtx` | legacy EIP-155 transactions (sign, decode) |
| `scenario` | YAML scenarios, runner, targets, report |
| `cli`, `cmd/custody-chaos` | command line (also `ceg chaos`) |

## Limits

* The simulator models a single hot wallet with legacy transactions; reorgs drop and replay
  blocks rather than fork state.
* The payment-gateway target uses a mock facilitator: settlement and `authorizationState` are
  simulated, not on chain.
* A passing suite shows the invariants held under these faults, not under every fault.
