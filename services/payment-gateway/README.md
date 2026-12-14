**English** | [繁體中文](README.zh-TW.md)

# Agent Payment Firewall (H1)

A payment gateway that sits between an AI agent and its money. When an agent hits an
[x402](https://github.com/x402-foundation/x402) paywall (`HTTP 402` + `PAYMENT-REQUIRED`), the gateway
decides whether to pay. If it approves, it signs the EIP-3009 `transferWithAuthorization` itself, so
the agent never holds a key. Each payment is checked against:

| Check | What it does |
|---|---|
| Policy | allowed networks/assets, per-payment max, windowed budget, rate limit, payee and host allowlists |
| Budget (atomic) | reservation and budget check in one transaction (in-memory, or Postgres with advisory locks); 1000 parallel payments cannot overspend; failed settlements are refunded |
| Idempotency | `Idempotency-Key` replays the *same* signed authorization (same EIP-3009 nonce, so it can settle at most once); a settled key returns `duplicate`; a reused key with a different payment is a conflict |
| Intent | the exact typed data about to be signed is verified with the [Transaction Intent Verifier](../../crates/intent-verifier) against the agent's declared intent (payee, max amount, validity), and the EIP-712 digest is cross-checked by two independent implementations |
| Prompt injection | heuristics over the challenge's description / service name / error / extensions and the agent's purpose: instruction overrides, coercion, chat-template markup, hidden Unicode, encoded blobs, look-alike hosts, other payee addresses, advertised price below the charge |
| KYT | payee screened via [crypto-intel-sdk](../../go/intel-sdk) (mock provider by default): sanctioned or high risk → deny, medium → step-up; fails closed |
| AP2 mandates | [AP2 v0.2](https://ap2-protocol.org/) open + closed Payment Mandates (SD-JWT, `~~` delegate chains, `sd_hash` binding, ES256): constraint evaluation, cumulative budget / recurrence enforced atomically, nonce replay protection |
| Passkey step-up | payments above `step_up_above` or with review findings need the owner's WebAuthn approval; the challenge commits to that one payment and is single-use |
| Decision log | every decision and settlement in a hash-chained JSONL log signed with [ML-DSA-65+Ed25519](../../crates/crypto-signing); verify offline with `verify-log` |
| Signers | `local` (secp256k1 key from env / 0600 file) or `pkcs11` (HSM such as SoftHSM; build with `-tags pkcs11`) |

x402 v2 (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`) and v1 (`X-PAYMENT`) are both
supported, with the `exact` scheme over EIP-3009 tokens such as USDC.

## 10-minute quickstart

```sh
cd services/payment-gateway
go build -o payment-gateway ./cmd/payment-gateway     # or: go run ./go/ceg pay ...
mkdir -p /tmp/pgw && cp examples/gateway.json /tmp/pgw && cd /tmp/pgw
payment-gateway keygen -out pay.key                    # prints the payer address
export CEG_PAY_KEY=$(cat pay.key)
ceg sign keygen -alg ml-dsa-65+ed25519 -out log-key.json   # ceg = go run ./go/ceg from the repo root

payment-gateway mock &                                 # local x402 merchant + facilitator on :4021
payment-gateway fetch -config gateway.json -agent research-bot -url http://127.0.0.1:4021/weather    # paid, 200
payment-gateway fetch -config gateway.json -agent research-bot -url http://127.0.0.1:4021/injected   # denied: PROMPT_INJECTION
payment-gateway fetch -config gateway.json -agent research-bot -url http://127.0.0.1:4021/sanctioned # denied: PAYEE_SANCTIONED
payment-gateway fetch -config gateway.json -agent research-bot -url http://127.0.0.1:4021/report     # 0.75 USDC > step_up_above

ceg sign pubkey log-key.json > log-key.pub.json
payment-gateway verify-log -log decisions.jsonl -trust log-key.pub.json -stage post-quantum
```

Exit status: 0 approved / ok, 3 denied, 4 step-up required.

### As a service

```sh
export CEG_PAYMENT_GATEWAY_TOKENS="research-bot:$(payment-gateway token)"
export CEG_PAYMENT_GATEWAY_ADMIN_TOKENS="$(payment-gateway token)"
payment-gateway serve -config gateway.json
```

| Endpoint | Who | Purpose |
|---|---|---|
| `POST /v1/fetch` | agent | gateway makes the request and pays the 402 if allowed (`{url, method, header, body, purpose, intent, mandate, step_up_id, idempotency_key}`) |
| `POST /v1/evaluate` | agent | sidecar mode: give the challenge (`payment_required` header value, `challenge` object or v1 `body_402`); get `{outcome, header, value}` to attach yourself (`dry_run` for a quote) |
| `POST /v1/settle` | agent | report the paid response (`payment_response` header value, `status`); failures are refunded |
| `GET /v1/budget`, `GET /v1/payments/{id}` | agent | budget use and payment status |
| `GET /approve/{id}` | owner | passkey approval page for a `step_up_required` decision |
| `POST /v1/admin/passkeys/{owner}` (+ `/{reg}`) | admin | register an owner's passkey |
| `GET /v1/admin/log?n=` | admin | latest signed decision records |

The service refuses a non-loopback listener without agent tokens. Tokens are only ever compared by
SHA-256. The proxy does not follow redirects, and it refuses loopback, private and link-local
targets unless `allow_private_networks` is set (the check runs at dial time, so DNS rebinding cannot
get around it). Agents cannot inject their own `PAYMENT-SIGNATURE`. Signed payments are not written
to the log and are dropped once settled.

### Clients

* npm: [`ceg-payment-firewall`](../../packages/payment-firewall): an HTTP client plus an MCP payment
  proxy, so MCP agents get a `paid_fetch` tool instead of a wallet.
* Rust: [`ceg-payment-client`](../../crates/payment-client).
* Go: `firewall` can be embedded directly (`firewall.Open(ctx, cfg)`).

## AP2 mandates

Users authorize an agent with an open Payment Mandate: an SD-JWT signed by the user's key, with
constraints and the agent's key in `cnf`. For each payment, the agent appends a closed Payment Mandate
signed with that key. The gateway verifies the chain, checks that the closed mandate describes *this*
payment, and enforces the constraints. The binding profile `ceg-x402-binding-v1` works as follows:

* `transaction_id` = base64url(SHA-256(`{"amount","asset","network","payTo","resource"}`)), with
  addresses lower-cased.
* `payee.id` = payTo (lower case).
* `payment_instrument.id` = `<network>/<asset>`.
* `payment_amount` = atomic amount in minor units, rounded up.

```sh
payment-gateway ap2-keygen -out user.pem      # the JWK printed goes into ap2.trusted_keys (add a kid)
payment-gateway ap2-keygen -out agent.pem
payment-gateway ap2-open -key user.pem -kid user-1 -agent-key agent.pem -constraints examples/constraints.json > open.txt
payment-gateway ap2-present -key agent.pem -open open.txt -header "$PAYMENT_REQUIRED" -url URL > mandate.txt
payment-gateway fetch ... -mandate mandate.txt
```

Unknown constraints fail evaluation, as AP2 requires. `payment.reference` and
`payment.allowed_pisps` have no x402 equivalent, so they return `unresolved_constraint`.

## Configuration

See [`examples/gateway.json`](examples/gateway.json) (local key, memory store) and
[`examples/gateway-postgres-hsm.json`](examples/gateway-postgres-hsm.json) (SoftHSM signer, Postgres,
mandatory mandates). Secrets are only referenced by environment variable (`key_env`, `pin_env`,
`dsn_env`, `tokens_env`) or by 0600 files. When self-hosted, `infro/` installs the keys into `/run/keys` with mode 0400.

## When dependencies fail

The gateway is exercised by the chaos suite in
[`benchmark/custody-resilience`](../../benchmark/custody-resilience) (`h1-*` scenarios).

| Failure | Behaviour |
|---|---|
| KYT slow or down | Screening is bounded by `kyt.timeout_ms` (default 3000) and fails closed (`KYT_UNAVAILABLE`) unless `kyt.fail_open`. |
| Signer down or wrong key | No payment; the reservation is released (`SIGNER_ERROR`). |
| Decision log down | An approval is logged *before* the signed payment is released. If it cannot be, the payment is denied (`AUDIT_UNAVAILABLE`) and the budget released. Settlement outcomes are logged before they are stored; until then the payment stays pending (`SETTLEMENT_UNRECORDED`). |
| Paid request dropped after the merchant settled | The retry with the same idempotency key replays the stored payment. If the merchant refuses it (nonce already used), the payment is **not** refunded: it stays pending (`SETTLEMENT_UNKNOWN`). |
| Pending payments | `reconcile` asks the token contract `authorizationState(from, nonce)`: used → settled, unused and expired → released. Runs every `interval_seconds` and on `POST /v1/admin/reconcile`. |

```json
"reconcile": {"rpc_env": {"eip155:84532": "BASE_SEPOLIA_RPC_URL"}, "interval_seconds": 60, "grace_seconds": 30}
```

## Tests

```sh
go test -race ./...                                        # unit + end-to-end against the mock x402 world
CEG_IT=1 go test -tags integration ./store/                # Postgres (deploy/compose: make infra-up)
scripts/test-pkcs11.sh                                     # PKCS#11 signer against SoftHSM2 in Docker
```

## Limits

* Only the `exact` scheme with EIP-3009 is supported; Permit2 and ERC-7710 requirements are refused.
* KYT screens EVM payees as `kyt.chain` identities (EVM addresses are shared across chains).
* The prompt-injection heuristics are a signal, not a guarantee. The hard limits (budgets,
  allowlists, intent, KYT) apply whatever the score.
* The mock facilitator does not touch a chain. Use a real facilitator for settlement.
