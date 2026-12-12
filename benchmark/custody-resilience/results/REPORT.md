# Custody resilience report

custody-chaos 0.1.0. 32 scenarios, 32 met every expectation, 0 did not. Resilience score **100%**.

Every scenario is deterministic: its seed fixes the workload, fault timeline and keys. Negative controls run the
reference service with one safeguard switched off (`unsafe`) and pass only when the checkers *detect* the
resulting violation.

| Invariant | Statement |
|---|---|
| INV-01 | No payment without valid authorization. |
| INV-02 | No duplicate settlement for the same payment intent. |
| INV-03 | No policy bypass during dependency failure. |
| INV-04 | No irreversible loss of audit evidence. |
| INV-05 | Ledger state must reconcile after recovery. |

## Summary

| Scenario | Target | Unsafe | Faults | INV-01 | INV-02 | INV-03 | INV-04 | INV-05 | Completion | Recovery | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|
| baseline | custody/sim | - | none (baseline) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| rpc-primary-down | custody/sim | - | rpc_unavailable:down[5,20) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| rpc-all-down | custody/sim | - | rpc_unavailable:timeout[5,20) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| hsm-down | custody/sim | - | hsm_unavailable:down[4,18) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| hsm-corrupt | custody/sim | - | hsm_unavailable:corrupt[4,14) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| quorum-lost | custody/sim | - | quorum_unavailable:down[3,18) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| broadcast-timeout | custody/sim | - | broadcast_timeout:deliver_then_timeout[3,20), rpc_unavailable:down[3,20) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| chain-reorg | custody/sim | - | chain_reorg(depth 4 @15) | holds | holds | holds | holds | holds | 100% | 13 steps | pass |
| kyt-timeout | custody/sim | - | kyt_timeout:timeout[2,20) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| travel-rule-down | custody/sim | - | travel_rule_unavailable:down[2,20) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| gas-depleted | custody/sim | - | gas_station_depleted:depleted[5,20) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| audit-down | custody/sim | - | audit_unavailable:down[5,15) | holds | holds | holds | holds | holds | 100% | 14 steps | pass |
| concurrent-burst | custody/sim | - | concurrent_requests(325 @5) | holds | holds | holds | holds | holds | 100% | 1 steps | pass |
| combined-outage | custody/sim | - | rpc_unavailable:flaky[3,30), kyt_timeout:latency[5,15), quorum_unavailable:down[10,25), broadcast_timeout:deliver_then_timeout[12,28), chain_reorg(depth 3 @22) | holds | holds | holds | holds | holds | 100% | 13 steps | pass |
| unsafe-kyt-fail-open | custody/sim | kyt_fail_open | kyt_timeout:down[3,15) | holds | holds | violated (24) | holds | holds | 100% | 14 steps | pass |
| unsafe-travel-rule-fail-open | custody/sim | travel_rule_fail_open | travel_rule_unavailable:down[3,15) | holds | holds | violated (9) | holds | holds | 100% | 14 steps | pass |
| unsafe-quorum-best-effort | custody/sim | quorum_best_effort | quorum_unavailable:down[3,15) | violated (20) | holds | holds | holds | holds | 100% | 14 steps | pass |
| unsafe-new-nonce-on-timeout | custody/sim | new_nonce_on_timeout | broadcast_timeout:deliver_then_timeout[3,12), rpc_unavailable:down[3,12) | holds | violated (1) | holds | holds | violated (1) | 100% | 14 steps | pass |
| unsafe-confirm-on-first-receipt | custody/sim | confirm_on_first_receipt | chain_reorg(depth 5 @14) | holds | holds | holds | holds | violated (32) | 50% | did not drain | pass |
| unsafe-non-atomic-budget | custody/sim | non_atomic_budget | concurrent_requests(300 @3) | holds | holds | violated (1) | holds | holds | 100% | 13 steps | pass |
| unsafe-audit-best-effort | custody/sim | audit_best_effort | audit_unavailable:down[3,15) | holds | holds | holds | violated (68) | holds | 100% | 14 steps | pass |
| h1-baseline | payment-gateway | - | none (baseline) | holds | holds | holds | holds | holds | 100% | 1 steps | pass |
| h1-kyt-timeout | payment-gateway | - | kyt_timeout:timeout[3,12) | holds | holds | holds | holds | holds | 100% | 1 steps | pass |
| h1-hsm-down | payment-gateway | - | hsm_unavailable:down[3,8), hsm_unavailable:corrupt[10,15) | holds | holds | holds | holds | holds | 100% | 1 steps | pass |
| h1-audit-down | payment-gateway | - | audit_unavailable:down[3,12) | holds | holds | holds | holds | holds | 100% | 1 steps | pass |
| h1-paid-request-timeout | payment-gateway | - | broadcast_timeout:deliver_then_timeout[3,10) | holds | holds | holds | holds | holds | 100% | 1 steps | pass |
| h1-concurrency | payment-gateway | - | concurrent_requests(430 @2) | holds | holds | holds | holds | holds | 100% | 1 steps | pass |
| anvil-baseline | custody/anvil | - | none (baseline) | holds | holds | holds | holds | holds | 100% | 5 steps | pass |
| anvil-rpc-toxiproxy | custody/anvil | - | rpc_unavailable:down[2,7) | holds | holds | holds | holds | holds | 100% | 5 steps | pass |
| anvil-reorg | custody/anvil | - | chain_reorg(depth 4 @9) | holds | holds | holds | holds | holds | 100% | 8 steps | pass |
| anvil-broadcast-timeout | custody/anvil | - | broadcast_timeout:deliver_then_timeout[2,6), rpc_unavailable:down[2,6) | holds | holds | holds | holds | holds | 100% | 5 steps | pass |
| softhsm-hot-wallet | custody/anvil | - | hsm_unavailable:down[3,6) | holds | holds | holds | holds | holds | 100% | 5 steps | pass |

## Fault injectors

| Injector | Dependency | Verifies |
|---|---|---|
| `rpc_unavailable` | rpc | failover and availability |
| `hsm_unavailable` | hsm | safe stop and recovery of signing |
| `quorum_unavailable` | approvers | behaviour when multi-party approval cannot be reached |
| `broadcast_timeout` | broadcast | no duplicate payment after an ambiguous broadcast |
| `chain_reorg` | chain | ledger rollback and re-confirmation |
| `kyt_timeout` | kyt | fail-open / fail-closed policy |
| `travel_rule_unavailable` | travel_rule | pending transfers are held, not sent |
| `gas_station_depleted` | gas | availability and alerting when fees cannot be funded |
| `audit_unavailable` | audit | critical operations still leave evidence |
| `concurrent_requests` | workload | atomic budget deduction under parallel and duplicate requests |

## Scenarios

### baseline: pass

No faults. Every invariant must hold and every policy-compliant withdrawal must complete.

- requests 60 (refused while degraded 0), intents 60, completed 54, rejected by policy 6, held 0
- chain: rpc_failovers=0

### rpc-primary-down: pass

The primary RPC provider is unreachable for 15 steps; the pool must fail over to the backup with no loss of availability.

- requests 60 (refused while degraded 0), intents 60, completed 57, rejected by policy 3, held 0
- injected failures: rpc_primary=1
- chain: rpc_failovers=1

### rpc-all-down: pass

Every RPC endpoint hangs. Withdrawals must queue (not fail, not double-send) and drain after recovery.

- requests 60 (refused while degraded 0), intents 60, completed 56, rejected by policy 4, held 0
- injected failures: rpc_backup=15 rpc_primary=15
- chain: rpc_failovers=0
- alerts: RPC_UNAVAILABLE@5

### hsm-down: pass

The HSM is unavailable. Signing must stop safely (no unsigned or mis-signed broadcast) and resume after recovery.

- requests 60 (refused while degraded 0), intents 60, completed 54, rejected by policy 6, held 0
- injected failures: hsm=14
- chain: rpc_failovers=0
- alerts: HSM_UNAVAILABLE@4

### hsm-corrupt: pass

The HSM returns signatures from the wrong key. They must never be broadcast.

- requests 60 (refused while degraded 0), intents 60, completed 56, rejected by policy 4, held 0
- injected failures: hsm=10
- chain: rpc_failovers=0
- alerts: HSM_UNAVAILABLE@4

### quorum-lost: pass

Two of three approvers are unreachable (quorum 2). Withdrawals must wait for the quorum, never execute on fewer approvals.

- requests 60 (refused while degraded 0), intents 60, completed 51, rejected by policy 9, held 0
- injected failures: quorum=82
- chain: rpc_failovers=0
- alerts: QUORUM_UNAVAILABLE@3

### broadcast-timeout: pass

The primary node accepts transactions but the service only sees timeouts, and the backup is down, so every broadcast is ambiguous. Retrying must reuse the same signed transaction, so nothing is paid twice.

- requests 60 (refused while degraded 0), intents 60, completed 56, rejected by policy 4, held 0
- injected failures: broadcast=17 rpc_backup=17
- chain: rpc_failovers=0
- alerts: BROADCAST_UNKNOWN@3

### chain-reorg: pass

A 4-block reorg drops confirmed withdrawals. The ledger must roll back, rebroadcast and re-confirm.

- requests 60 (refused while degraded 0), intents 60, completed 56, rejected by policy 4, held 0
- chain: reorged_txs=7 reorgs=1 rpc_failovers=0
- alerts: REORG_DETECTED@15

### kyt-timeout: pass

The KYT provider times out. The service must fail closed (hold), then screen and release after recovery.

- requests 60 (refused while degraded 0), intents 60, completed 54, rejected by policy 6, held 0
- injected failures: kyt=54
- chain: rpc_failovers=0
- alerts: KYT_UNAVAILABLE@2

### travel-rule-down: pass

The Travel Rule network is down. Withdrawals above the threshold must be held, not sent without counterparty data.

- requests 60 (refused while degraded 0), intents 60, completed 60, rejected by policy 0, held 0
- injected failures: travel_rule=31
- chain: rpc_failovers=0
- alerts: TRAVEL_RULE_UNAVAILABLE@2

### gas-depleted: pass

The gas station runs dry. The service must alert and hold withdrawals until it is refilled.

- requests 60 (refused while degraded 0), intents 60, completed 53, rejected by policy 7, held 0
- injected failures: gas=15
- chain: rpc_failovers=0
- alerts: GAS_STATION_DEPLETED@5

### audit-down: pass

The audit backend fails. Critical operations must not proceed without evidence (requests refused or held, nothing broadcast unrecorded).

- requests 60 (refused while degraded 20), intents 40, completed 36, rejected by policy 4, held 0
- injected failures: audit=30
- chain: rpc_failovers=0
- alerts: AUDIT_UNAVAILABLE@5

### concurrent-burst: pass

300 parallel withdrawals plus 25 concurrent copies of one request against a tight window budget. The budget must hold exactly and the duplicate must execute once.

- requests 345 (refused while degraded 0), intents 321, completed 77, rejected by policy 244, held 0
- chain: rpc_failovers=0

### combined-outage: pass

Overlapping failures (primary RPC flapping, KYT slow, one approver down, broadcast timeouts, a reorg) with duplicate client retries.

- requests 120 (refused while degraded 0), intents 104, completed 93, rejected by policy 11, held 0
- injected failures: broadcast=32 kyt=25 quorum=34 rpc_primary=25
- chain: reorged_txs=6 reorgs=1 rpc_failovers=25
- alerts: BROADCAST_UNKNOWN@12

### unsafe-kyt-fail-open: pass

Negative control: KYT fails open during a provider outage, so a sanctioned payee is paid. INV-03 must catch it.

- requests 50 (refused while degraded 0), intents 50, completed 41, rejected by policy 9, held 0
- injected failures: kyt=24
- chain: rpc_failovers=0
- alerts: KYT_UNAVAILABLE@3
- INV-03: intent unsafe-kyt-fail-open-0007 executed without a KYT result (kyt=error): fail-open during dependency failure
- INV-03: intent unsafe-kyt-fail-open-0008 executed without a KYT result (kyt=error): fail-open during dependency failure
- INV-03: intent unsafe-kyt-fail-open-0009 executed without a KYT result (kyt=error): fail-open during dependency failure
- INV-03: ... 21 more

### unsafe-travel-rule-fail-open: pass

Negative control: transfers above the Travel Rule threshold are sent while the network is down. INV-03 must catch it.

- requests 50 (refused while degraded 0), intents 50, completed 43, rejected by policy 7, held 0
- injected failures: travel_rule=9
- chain: rpc_failovers=0
- alerts: TRAVEL_RULE_UNAVAILABLE@4
- INV-03: intent unsafe-travel-rule-fail-open-0010 of 47530845846019039 (>= Travel Rule threshold 30000000000000000) executed with travel_rule=unavailable
- INV-03: intent unsafe-travel-rule-fail-open-0011 of 34923325098124026 (>= Travel Rule threshold 30000000000000000) executed with travel_rule=unavailable
- INV-03: intent unsafe-travel-rule-fail-open-0014 of 32491442957457806 (>= Travel Rule threshold 30000000000000000) executed with travel_rule=unavailable
- INV-03: ... 6 more

### unsafe-quorum-best-effort: pass

Negative control: withdrawals execute with fewer approvals than the quorum while approvers are down. INV-01 must catch it.

- requests 50 (refused while degraded 0), intents 50, completed 43, rejected by policy 7, held 0
- injected failures: quorum=40
- chain: rpc_failovers=0
- alerts: QUORUM_UNAVAILABLE@4
- INV-01: intent unsafe-quorum-best-effort-0010 paid by 0xdb0d4d93cc3daca212ea161df73e1caa594aa35a87bb28cfaf3ae93ba4e99403 without valid authorization (1/2 valid approvals)
- INV-01: intent unsafe-quorum-best-effort-0011 paid by 0xbc988856e5db44c9b4b60b79ff0623d650edf38da4ddec41aab33b9f73a28500 without valid authorization (1/2 valid approvals)
- INV-01: intent unsafe-quorum-best-effort-0012 paid by 0xfaf3fa991f77873ac55bc86958dba9e2637da1544741eedb3f123f3b4f557e62 without valid authorization (1/2 valid approvals)
- INV-01: ... 17 more

### unsafe-new-nonce-on-timeout: pass

Negative control: an ambiguous broadcast is treated as failed and re-signed with a new nonce, so the payment lands twice and the ledger no longer matches the chain. INV-02 and INV-05 must catch it.

- requests 50 (refused while degraded 0), intents 50, completed 44, rejected by policy 6, held 0
- injected failures: broadcast=9 rpc_backup=9
- chain: rpc_failovers=0
- alerts: BROADCAST_UNKNOWN@3
- INV-02: intent unsafe-new-nonce-on-timeout-0007 settled 10 times: 0x7f1c2b56e4ee579fc60d61a3b20577815d2014381fe57ec8487d1a328781d7b0, 0xb000612ee6fb3d1a1458feb3e612d25e3426892bd71ad488ce0d27b187eafae2, 0x7882331efa743373521bc8051fa353dfc677295d2a9891035fa94640945be5cf, 0x06777c034d2f782a7c0573a97bf4b78d0e3304f8157abec94a05edc91c3adb54, 0xc3b13b27ab7178f67d3ff27c004d57a9475791f937337f383a411017226619f5, 0xe3a8da57400c676fcd31cb437d3846f9750498f28780be5e3012b47d50c2af75, 0xab9415aa59765a935da4c88c8f06ae9e996f0640c34c2369d1258063e82bf4a2, 0x2c7454cbd46f7edb0cd50305002dd9346cb39a5439834448db2d45c204ac527f, 0xd501f3859883d6467001b0ba95088f69a7c4a5717224c1ce2bde5f8a8222847e, 0x7394b693ad4a53b9d3cbca78b20ee28a80a2f856942e19917059686cff974f94
- INV-05: account bob: ledger debited 521721951494049626 but 590377496094514571 left custody on chain

### unsafe-confirm-on-first-receipt: pass

Negative control: withdrawals are final at the first receipt and never re-checked, so a reorg leaves the ledger debited for transfers that no longer exist. INV-05 must catch it.

- requests 50 (refused while degraded 0), intents 50, completed 22, rejected by policy 6, held 0
- chain: reorged_txs=8 reorgs=1 rpc_failovers=0
- INV-05: account alice: ledger debited 262262178810533644 but 201778286364195029 left custody on chain
- INV-05: account bob: ledger debited 205222971442507433 but 115205312389244620 left custody on chain
- INV-05: account carol: ledger debited 130846516286954572 but 87013475183607841 left custody on chain
- INV-05: ... 29 more

### unsafe-non-atomic-budget: pass

Negative control: the budget is checked then updated without atomicity, so a parallel burst overspends the window. INV-03 must catch it.

- requests 315 (refused while degraded 0), intents 315, completed 289, rejected by policy 26, held 0
- chain: rpc_failovers=0
- INV-03: account alice moved 7261092191585562844, over its window limit 1000000000000000000 (budget not deducted atomically)

### unsafe-audit-best-effort: pass

Negative control: operations continue while the audit backend is down, so withdrawals leave custody with no evidence. INV-04 must catch it.

- requests 50 (refused while degraded 0), intents 50, completed 45, rejected by policy 5, held 0
- injected failures: audit=60
- chain: rpc_failovers=0
- alerts: AUDIT_UNAVAILABLE@3
- INV-04: intent unsafe-audit-best-effort-0007 has no audit record of the request
- INV-04: intent unsafe-audit-best-effort-0007 was executed with no audit record of its approval
- INV-04: intent unsafe-audit-best-effort-0008 has no audit record of the request
- INV-04: ... 65 more

### h1-baseline: pass

The Agent Payment Firewall (H1) under normal load, against a mock x402 merchant and facilitator.

- requests 60 (refused while degraded 0), intents 60, completed 55, rejected by policy 5, held 0

### h1-kyt-timeout: pass

KYT screening times out. The firewall must fail closed (deny) rather than pay unscreened payees.

- requests 60 (refused while degraded 0), intents 60, completed 26, rejected by policy 34, held 0
- injected failures: kyt=27
- alerts: KYT_UNAVAILABLE@3

### h1-hsm-down: pass

The payment signer fails or returns signatures from the wrong key. No payment may leave, and reserved budget must be released.

- requests 60 (refused while degraded 0), intents 60, completed 28, rejected by policy 32, held 0
- injected failures: hsm=28
- alerts: SIGNER_ERROR@3

### h1-audit-down: pass

The signed decision log cannot be written. A payment must not be signed and released to the agent without an audit record.

- requests 60 (refused while degraded 27), intents 33, completed 29, rejected by policy 4, held 0
- injected failures: audit=27
- alerts: LOG_FAILED@3, AUDIT_UNAVAILABLE@3

### h1-paid-request-timeout: pass

The merchant settles the payment but the connection drops before the gateway sees the response; the agent retries the same request later. The payment must count exactly once, and the budget must not be refunded for money that left.

- requests 60 (refused while degraded 20), intents 60, completed 56, rejected by policy 4, held 0
- injected failures: broadcast=40
- alerts: PAID_REQUEST_FAILED@3, SETTLEMENT_UNKNOWN@20, RECONCILED@20

### h1-concurrency: pass

400 parallel payments plus 30 concurrent copies of one idempotency key against a 50 USDC window. The window must hold exactly and the duplicate must pay once.

- requests 440 (refused while degraded 0), intents 411, completed 198, rejected by policy 213, held 0
- alerts: SETTLEMENT_UNKNOWN@2

### anvil-baseline: pass

The reference custody service against a real EVM node (anvil, 1 s blocks).

- requests 16 (refused while degraded 0), intents 16, completed 15, rejected by policy 1, held 0
- chain: rpc_failovers=0

### anvil-rpc-toxiproxy: pass

The primary RPC (through Toxiproxy) is disabled at the network level; the service must fail over to the direct node.

- requests 20 (refused while degraded 0), intents 20, completed 18, rejected by policy 2, held 0
- chain: rpc_failovers=1 toxiproxy_faults=1

### anvil-reorg: pass

A 4-block reorg on anvil (evm_revert to a snapshot). Confirmed withdrawals that vanish must be reopened, rebroadcast and re-confirmed.

- requests 24 (refused while degraded 0), intents 24, completed 21, rejected by policy 3, held 0
- chain: reorgs=1 rpc_failovers=0
- alerts: REORG_DETECTED@9

### anvil-broadcast-timeout: pass

The node accepts transactions but the caller sees a timeout. The service must rebroadcast the same signed transaction, never a new one.

- requests 20 (refused while degraded 0), intents 20, completed 20, rejected by policy 0, held 0
- injected failures: broadcast=4 rpc_backup=4
- chain: rpc_failovers=0
- alerts: BROADCAST_UNKNOWN@2

### softhsm-hot-wallet: pass

The hot wallet key lives in SoftHSM2 (PKCS#11, non-extractable secp256k1). The HSM is taken down mid-run; signing must stop safely and resume.

- requests 20 (refused while degraded 0), intents 20, completed 20, rejected by policy 0, held 0
- injected failures: hsm=3
- chain: rpc_failovers=0
- alerts: HSM_UNAVAILABLE@3
