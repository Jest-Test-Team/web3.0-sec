# Defects and observations: H8 Travel Rule service

Found by exploratory testing of the HTTP service on 2026-12-15, against `go/travelrule` at
commit `e1ce9ed` with the built-in `ceg-baseline 2026.12.0` policy. Each defect has a
regression test in `tests/travelrule/07_known_defects.robot`.

## DEF-001: Negative fiat value bypasses the unhosted-wallet check

| | |
|---|---|
| Severity | High (compliance control fails open) |
| Endpoint | `POST /v1/decide` |
| Test | `DEF-001 Negative Fiat Value Must Be Rejected` |

**Steps**
1. Take `go/travelrule/examples/transfer-unhosted-unverified.json` (expected: `hold`).
2. Set `value.amount` to `"-100000"`.
3. POST it to `/v1/decide`.

**Expected:** `422 invalid_input`. A transfer value cannot be negative.
**Actual:** `200`, decision `allow`, no reasons. The `verify_wallet_ownership` obligation is dropped.

**Impact:** A caller that sends a sign-flipped value (for example a bug in the upstream FX
conversion, or a refund/withdrawal encoding mix-up) gets an `allow` for a transfer that should
be held for wallet-ownership verification. The engine already refuses negative amounts in
*policy bundles* (`crates/policy-engine/src/bundle.rs:260`), but not in *transfers*.

**Suggested fix:** reject `value.amount < 0` (and `amount < 0`, DEF-002) when the transfer is
parsed, and add a unit test in `crates/policy-engine`.

## DEF-002: Negative asset amount is accepted

| | |
|---|---|
| Severity | Medium |
| Test | `DEF-002 Negative Asset Amount Must Be Rejected` |

Setting `amount` to `"-500"` on `transfer-eu-hosted.json` returns `200 allow`. Same root cause
as DEF-001.

## DEF-003: A transfer with no risk assessment is allowed

| | |
|---|---|
| Severity | High, pending a product decision |
| Test | `DEF-003 Missing Risk Assessment Must Not Be Allowed` |

**Steps:** take `transfer-sanctioned.json` (expected `reject`), delete the `risk` object, and POST it.
**Actual:** `200 allow`.

If the KYT/screening step upstream fails or times out and the caller omits `risk`, the transfer is
allowed. The project describes its rules as fail-closed. Options: make `risk` required, or decide
`review` when it is missing. This needs a decision from compliance, so it is tagged
`needs-clarification`.

## Observations (not defects)

| ID | Observation | Note |
|---|---|---|
| OBS-001 | An oversized body (> 1 MiB) returns `400 bad_request`, not `413 Payload Too Large`. | Clients cannot tell "too big" from "malformed" by status code alone. |
| OBS-002 | Decimal parsing is lenient: `" 100"`, `"+5"`, `".5"` and `"5."` are accepted. | `decimal.rs:28` trims on purpose. Worth documenting in the API contract. |
| OBS-003 | `1000` and `1000.00` produce the same `decision_id`. | Correct: the input is canonicalised before hashing. |
