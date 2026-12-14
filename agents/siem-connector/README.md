**English** | [繁體中文](README.zh-TW.md)

# On-chain SIEM Connector (H3)

Turns blockchain security events into findings a traditional SOC can **correlate, triage and act on**.
It is a Go agent built on [crypto-intel-collector](../../go/intel-collector) (E4), part of
[ChainEvidence Guard](../../README.md). It also runs as `ceg siem`.

```sh
go install github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/cmd/siem-connector@latest
siem-connector -demo -format cef      # scripted incident: all ten rules fire, no chain or API key needed
```

## Detection rules

| Rule | Fires when |
|---|---|
| `WalletBalanceAnomaly` | A watched wallet's balance drops by `drop_pct` or more (critical at 90% or more), or rises by `rise_pct`; or its outflow of an asset crosses `max_outflow` within `window`. |
| `SuspiciousCounterparty` | Funds go to or come from an address at `min_level` or above, or a sanctioned address. Risk comes from collected intel events or, with `lookup`, from crypto-intel-sdk (Credit-Guarded). |
| `UnexpectedTokenApproval` | An unlimited allowance or `ApprovalForAll` goes to a spender that is not allowlisted (high). Any approval to a spender off the allowlist (medium). An unlimited allowance to an allowlisted spender (low). |
| `MultisigConfigChanged` | A Safe owner is added or removed, a module is enabled or disabled, or the guard changes. A **lowered** threshold is high; a threshold of 1 is critical. |
| `ContractUpgradeDetected` | An EIP-1967 implementation, admin or beacon changes. It is critical when the new target is not in `expected` for that proxy. |
| `CustodyPolicyViolation` | A custody transaction breaks one of these controls: destination allowlist, per-transaction limit, daily limit per wallet and asset, minimum approvals, **initiator approving their own transaction**, or allowed UTC hours. |
| `StablecoinFreezeEvent` | The issuer of USDT or USDC freezes or destroys funds, or pauses the contract. It is critical when the affected address is one of yours. |
| `AgentSpendAnomaly` | An AI agent exceeds its budget or payment rate, pays a destination it has never paid before, sends an amount above `zscore` standard deviations from its history, or has `max_denied` payments denied within a window (a prompt-injection signal). |
| `IntelligenceLabelChanged` | Risk labels are added or removed (high for categories such as sanctions, phishing and mixing), the risk level rises, or the sanctions status changes (critical). |
| `ChainReorgDetected` | Blocks are replaced. Every previously reported transaction in an orphaned block is listed so it can be re-checked. |

`siem-connector -rules` lists the rules. All thresholds are in one rule pack; see
[`examples/rules.json`](examples/rules.json). Unknown keys and rule names are rejected. Rolling windows,
learned risk and Safe thresholds persist in `rules_state`.

## Outputs

| `type` | What it sends |
|---|---|
| `jsonl` | JSON Lines to stdout or a file. `format` is `json` (native alert), `ocsf` or `cef`. Set `include_events` to also write the raw events. |
| `syslog` | RFC 5424 messages over UDP, TCP or TLS. TCP uses RFC 6587 octet-counting framing. Structured data `[ceg@PEN id rule severity chain address tx block]` carries the key fields, and the message is the CEF line. |
| `webhook` | JSON or OCSF batches with an `X-CEG-Signature: t=…,v1=HMAC-SHA256` header (`siem.VerifyWebhook` checks it on the receiver side) and an `X-CEG-Delivery` ID. Failures on 5xx or 429 are retried with backoff. |
| `otlp` | OpenTelemetry logs sent as OTLP/HTTP JSON to `/v1/logs`. Severity maps to `severityNumber`, and the fields become `blockchain.*` and `ceg.*` attributes. |
| `opensearch` | The OpenSearch or Elasticsearch `_bulk` API, using the alert ID as `_id` so re-sends are idempotent. `template` installs index templates (`flat_object` for variable facts). |

Every alert is also an **OCSF Detection Finding** (class 2004). The `ceg_web3` extension defines its `web3` object;
the definition is in [`integrations/ocsf`](../../integrations/ocsf).

Secrets are never kept in the config file. `secret_env`, `password_env` and `headers_env` name the environment
variables that hold them. `min_severity` can be set per output.

**Delivery is at least once.** If any output fails, the rule memory rolls back and the collector replays the batch.
Receivers can de-duplicate on the alert ID.

## Running
```sh
siem-connector -config examples/connector.json          # collect, detect and deliver until interrupted
siem-connector -config examples/connector.json -once
intel-collector -config c.json -once > events.jsonl
siem-connector -replay events.jsonl -format ocsf        # rules over collected events
```

## SOC dashboard demo
```sh
docker compose -f deploy/compose/soc-demo.yml up -d --build      # from the repo root
open http://127.0.0.1:3000   # Grafana dashboard "Web3 SOC: ChainEvidence Guard" (CEG_GRAFANA_PORT to move it)
```
The demo agent replays the scripted incident every minute and sends it to three places:
- OpenSearch, as OCSF documents plus the raw events;
- an OpenTelemetry collector, as OTLP logs;
- stdout, as CEF.

Grafana shows the findings over time by severity, the findings per rule, the latest findings and the collected events by kind.
The stack is for demos only: OpenSearch security is off and every port is bound to localhost. For a deployment, use
`--profile soc` in [`infro/`](../../infro/README.md).

## Tests
`go test ./...` covers:
- each rule's thresholds and severities;
- CEF, syslog and OCSF escaping, plus the OTLP format;
- real UDP and TCP syslog receivers;
- webhook signing and retries;
- OTLP, and OpenSearch bulk requests with item errors and templates;
- rollback when a pipeline output fails;
- the CLI.

The demo test checks that all ten rules fire and that the output is reproducible.

License: Apache-2.0.
