# Test plan: H8 Travel Rule decision service

| | |
|---|---|
| Item under test | `go/travelrule` HTTP service (`travelrule serve`), rules in `crates/policy-engine` (via WASM) |
| Policy | built-in `ceg-baseline 2026.12.0` (illustrative, EU-regulated CASP) |
| Test level | System / acceptance, black-box over HTTP |
| Author | Angela Shih |
| Date | 2026-12-15 |
| Status | Executed; results in [`test-report.md`](test-report.md) |

## 1. Purpose

The service decides, *before* a crypto withdrawal is broadcast, whether it may go out
(`allow`), needs a person to look at it (`review`), must wait for more information (`hold`),
or must be stopped (`reject`). Every decision is written to a hash-chained audit log.

A wrong `allow` sends funds that cannot be recalled to a sanctioned party or an unverified
wallet. A missing or editable audit record breaks the evidence a regulator relies on.
This plan therefore puts **fail-open decisions** and **audit integrity** first.

## 2. Scope

**In scope:** the 9 HTTP endpoints as a client sees them.

| Endpoint | Covered by |
|---|---|
| `GET /healthz` | 01 |
| `GET /v1/policies`, `GET /v1/policy?at=` | 01, 02 |
| `POST /v1/decide` | 01–04, 06, 07 |
| `POST /v1/ivms101/validate`, `POST /v1/ivms101/redact` | 01, 05 |
| `GET /v1/audit`, `GET /v1/audit/verify` | 01, 06 |
| `POST /v1/policies/reload` | 01 (auth only) |

**Out of scope for this cycle** (see residual risks in the report):

- Signed policy bundles and `policy_trust` enforcement; policy reload behaviour.
- Refusal to listen on a non-loopback address without tokens (startup config).
- Concurrency and load (covered in part by `service/nonfunctional_test.go`).
- Legal correctness of the baseline thresholds. The policy is illustrative, not legal advice.
- The Rust rule engine's internals. They are covered by unit tests in `crates/policy-engine`;
  this suite only checks what reaches the API.

## 3. Risk analysis

Likelihood × impact, each rated 1–3. Tests are ordered by this score.

| ID | Risk | L | I | Score | Approach |
|---|---|---|---|---|---|
| R1 | A transfer that should be stopped or held is **allowed** (fail-open) | 2 | 3 | 6 | Decision tests, boundary values, invalid/missing data |
| R2 | The **audit log can be edited** without detection, or the service keeps running on a forged log | 1 | 3 | 3 | Hash-chain checks, tamper-and-restart test |
| R3 | **Unauthenticated access** to the audit trail, policies or reload | 1 | 3 | 3 | Every protected endpoint × missing / malformed token |
| R4 | **Off-by-one at the EUR 1,000 threshold**, or rounding in FX conversion | 2 | 2 | 4 | Boundary-value analysis, equivalence classes |
| R5 | **PII leaks** into the audit log, redacted output or error messages | 2 | 3 | 6 | Search responses for known personal values |
| R6 | **Malformed input** is decided on instead of refused | 2 | 2 | 4 | Negative tests, strict decoding |
| R7 | A decision **cannot be reproduced** later (different ID or hash for the same input) | 1 | 2 | 2 | Same input twice, compare IDs and hashes |
| R8 | **Look-ahead**: a transfer is decided with a policy that was not yet in effect | 1 | 2 | 2 | Transfer dated before any policy |

## 4. Approach

| Technique | Where | Why |
|---|---|---|
| Equivalence partitioning + boundary-value analysis | `03_threshold_boundaries` | The threshold is defined as "*above* EUR 1,000", so 1000 and 1000.01 sit on opposite sides. Also checks decimal precision (`1000.000001`) and very large values (exact decimal, no float). |
| Data-driven tests (Robot `[Template]`) | 01, 03, 04 | One keyword, many rows: easy to review and to extend. |
| Negative testing | 01, 04 | Inputs the service must refuse. |
| Fault injection / tamper | `06_audit_trail` | Edit a past record on disk, restart, expect refusal. |
| Exploratory testing | before scripting | Probing with curl found DEF-001…003 and OBS-001…002. Each finding became a scripted test. |
| Known-defect regression | `07_known_defects` | Tests assert *correct* behaviour; `--skiponfailure known-defect` keeps CI green and the defect visible. |

**Test oracle.** Expected results come from the service README, the IVMS101 and ISO 17442
standards, EU TFR 2023/1113 (the EUR 1,000 unhosted-wallet threshold), and the project's
stated design rules (fail-closed, PII-free audit). Where the source does not say what should
happen (DEF-003), the test is tagged `needs-clarification`.

**Test data.** The three example transfers and two IVMS101 payloads in `go/travelrule/examples`.
Each test gets a deep copy and changes one field, so tests do not depend on one another. The
exception is `06_audit_trail`, which runs its own service instance and documents its sequence.

## 5. Environment

- The suite builds the service from source (`go build`) and starts it on `127.0.0.1` with a
  per-run bearer token and a fresh work directory. No external services or network are needed.
- Two instances run at once: a shared one (port 18188) and one for the audit suite (18189).
- Robot Framework 7.5.1, RequestsLibrary 0.9.7 (`requirements.txt`).
- Runs locally with `make robot` and in CI as the `robot` job in `.github/workflows/ci.yml`.

## 6. Entry and exit criteria

**Entry:** the service builds; `GET /healthz` returns `ok` within 10 s of start.

**Exit:**
- Every test outside `known-defect` passes.
- Every R1–R8 risk has at least one passing test, or is listed as a residual risk.
- Every defect found has a written report and a regression test.

## 7. Deliverables

| Deliverable | Location |
|---|---|
| Test suites | `tests/robot-framework/tests/travelrule/` |
| Keywords and test-data library | `resources/travelrule.resource`, `libraries/TravelRuleData.py` |
| Defect reports | [`defects.md`](defects.md) |
| Test report | [`test-report.md`](test-report.md) |
| Run artefacts | `results/report.html`, `log.html`, `junit.xml` (CI artefact `robot-results`) |
