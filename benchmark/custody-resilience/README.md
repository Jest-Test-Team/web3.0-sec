**English** | [繁體中文](README.zh-TW.md)

# Custody resilience benchmark (N3)

Fault scenarios for [`custody-chaos`](../../go/custody-chaos) and the published results. Each
scenario injects dependency failures into a custody or payment system and checks five financial
invariants: no unauthorized payment, no duplicate settlement, no policy bypass, no loss of audit
evidence, and a ledger that reconciles after recovery.

**Latest published run: [results/REPORT.md](results/REPORT.md)** ([report.json](results/report.json)):
32 scenarios, 32 met their expectations, run in the Docker lab below.

| Set | Scenarios | Shows |
|---|---|---|
| `scenarios/00–13` | the ten injectors, alone and combined, against the reference custody service | every invariant holds and the right alert is raised |
| `scenarios/20–26` | negative controls: one safeguard switched off (`custody.unsafe`) | the checkers **catch** the violation the safeguard prevents |
| `scenarios/30–35` | the Agent Payment Firewall (H1) | the gateway fails closed and reconciles |
| `lab/40–44` | anvil (real node), Toxiproxy network faults, a SoftHSM2-held hot-wallet key | the same properties outside the simulator |

## What it found

The suite found two defects in the Agent Payment Firewall (H1), fixed in 4a0a730:

* **h1-audit-down**: with the decision log down, payments were still approved and signed, with
  only a `LOG_FAILED` note (INV-04: payments executed with no audit record of their approval). Approvals are now logged before the signed
  payment leaves, and the gateway denies (`AUDIT_UNAVAILABLE`) when it cannot log.
* **h1-paid-request-timeout**: when the merchant settled but the response was lost, the agent's
  retry was refused (nonce used) and the gateway refunded the budget for money that had left
  (INV-05: for one agent the ledger showed 4.03 USDC spent while 6.15 USDC had left). Such payments now stay pending
  and are reconciled against EIP-3009 `authorizationState`.

The negative controls show what each custody safeguard prevents:

| Safeguard switched off | Caught by |
|---|---|
| KYT fails closed (`kyt_fail_open`) | INV-03: payees paid unscreened during the outage |
| Travel Rule holds transfers (`travel_rule_fail_open`) | INV-03 |
| Approval quorum (`quorum_best_effort`) | INV-01 |
| Same signed transaction on retry (`new_nonce_on_timeout`) | INV-02 (paid 10 times) and INV-05 |
| Confirmation depth + reorg watch (`confirm_on_first_receipt`) | INV-05 |
| Atomic budget (`non_atomic_budget`) | INV-03: window overspent |
| Audit before action (`audit_best_effort`) | INV-04 |

## Run it

```sh
make chaos          # simulated scenarios, ~10 s, report in results/latest/
make chaos-lab      # Docker: simulated + anvil + Toxiproxy + SoftHSM2 (what results/ was produced with)
```

On Kubernetes:

```sh
docker build -f benchmark/custody-resilience/Dockerfile -t custody-chaos:0.1.0 .   # push it, or `kind load docker-image`
kubectl apply -k benchmark/custody-resilience/k8s
kubectl -n custody-chaos logs -f job/custody-chaos        # the report is printed; exit 0 = every expectation met
```

Add your own scenarios to `k8s/scenarios/` (shipped as a ConfigMap and mounted at `/custom`). The
scenario format is described in the [custody-chaos README](../../go/custody-chaos/README.md). The self-hosted `infro/`
stack also runs this suite as a weekly CronJob.

In CI, `go test ./scenario/` in `go/custody-chaos` runs every simulated scenario here and fails if
a safe scenario breaks an invariant or a negative control goes undetected.

## Reading the report

* **holds / violated (n)**: whether the invariant held, with the number of violations.
* **Completion**: share of intents that ended confirmed or rejected by policy.
* **Recovery**: steps after the last fault cleared until nothing was in flight.
* **Refused while degraded**: requests the system turned away because a dependency was down (for
  example, no audit backend), which is correct behaviour, not a failure.

Scenarios are deterministic (the seed fixes workload, faults and keys). The anvil scenarios depend
on block timing, so their counts can vary slightly between runs; their invariants must not.
