# Test report: H8 Travel Rule decision service

| | |
|---|---|
| Plan | [`test-plan.md`](test-plan.md) |
| Build tested | commit `e1ce9ed` (service), suite at `ff772ee` |
| Run | 2026-12-15, `make robot` |
| Environment | macOS 27.2.1 arm64, Go 1.27.1, Python 3.14.4, Robot Framework 7.5.1 |
| Author | Angela Shih |

## 1. Summary

**48 tests: 45 passed, 0 failed, 3 known defects (reported as skipped). Run time 4.2 s.**

The service does what it is designed to do in most areas. The audit log cannot be edited
without detection, every protected endpoint needs a token, redaction removes personal data,
and the EUR 1,000 threshold is applied exactly. Sanctions hits are rejected even when the
risk score is low.

There is **one gap with high impact: two inputs make the service fail open.** A negative
transfer value (DEF-001) and a missing risk assessment (DEF-003) both lead to `allow` for
transfers that should be held or rejected.

**Recommendation:** fix DEF-001 and DEF-002 before the service is used to gate real
withdrawals; they share one small root cause. DEF-003 needs a decision from compliance on what
a missing risk assessment should mean.

## 2. Results by suite

| Suite | Tests | Pass | Fail | Known defect | Time |
|---|---|---|---|---|---|
| 01 Authentication | 5 | 5 | 0 | – | 0.05 s |
| 02 Decisions | 9 | 9 | 0 | – | 0.09 s |
| 03 Threshold boundaries | 12 | 12 | 0 | – | 0.14 s |
| 04 Input validation | 7 | 7 | 0 | – | 0.08 s |
| 05 IVMS101 | 6 | 6 | 0 | – | 0.03 s |
| 06 Audit trail | 6 | 6 | 0 | – | 1.07 s |
| 07 Known defects | 3 | 0 | 0 | 3 | 0.04 s |
| **Total** | **48** | **45** | **0** | **3** | **4.2 s** (incl. build and start) |

## 3. Risk coverage

| Risk (plan §3) | Result | Evidence |
|---|---|---|
| R1 Fail-open decision | ❌ **Not met** | Sanctioned, unhosted and unknown-currency cases behave correctly. But negative values (DEF-001/002) and a missing `risk` (DEF-003) lead to `allow`. |
| R2 Audit tampering | ✅ Met | The chain links every record. After a past `reject` was edited to `allow` on disk, the service refused to start: `record 1: content does not match its hash (edited)`. |
| R3 Unauthenticated access | ✅ Met | 8 endpoints × no token, 6 malformed headers (wrong case, `Basic`, empty, suffix): all `401`. The token is never echoed back. |
| R4 Threshold off-by-one | ✅ Met | 999.99 / 1000 / 1000.00 → `allow`; 1000.01 / 1000.000001 → `hold`. A 40-digit value is exact. USD is converted. An unknown currency is an error, not an `allow`. |
| R5 PII leakage | ✅ Met | Audit log: no names, street or originator wallet address. Redacted IVMS101: no names, street, city or birth date. Error responses: no name or street. Checks search for known values from the test data. |
| R6 Malformed input | ⚠️ Mostly met | Bad JSON, unknown fields, bad decimals and enum values are refused. Negative amounts are not (DEF-001/002). Parsing is lenient on format (OBS-002). |
| R7 Reproducibility | ✅ Met | The same input gives the same `decision_id` and `input_hash`. |
| R8 Look-ahead | ✅ Met | A transfer dated before any policy gets `409 no_policy`. No later policy is used. |

## 4. Defects

Full reports, with steps to reproduce: [`defects.md`](defects.md).

| ID | Summary | Severity | Status |
|---|---|---|---|
| DEF-001 | Negative fiat value skips the unhosted-wallet check (`hold` becomes `allow`) | High | Open |
| DEF-002 | Negative asset amount is accepted | Medium | Open |
| DEF-003 | A transfer with no risk assessment is allowed, even one that would be a sanctions reject | High | Open, needs clarification |
| OBS-001 | Oversized body returns `400`, not `413` | Low | Observation |
| OBS-002 | Lenient decimal parsing (`" 100"`, `"+5"`, `".5"`) | Low | Observation |

All three defects were found by exploratory testing before the suite was scripted. The probing
used curl against the running service.

## 5. Residual risks (not tested this cycle)

| Area | Why it matters | Suggested next step |
|---|---|---|
| Signed policies (`policy_trust`) and `POST /v1/policies/reload` | A tampered or unsigned policy could change every decision | Start a service with a trust key; reload with a valid, an unsigned and a tampered bundle; confirm the old policy stays on failure |
| Startup refuses a non-loopback listen address without tokens | Misconfiguration could expose the API | Start with `0.0.0.0` and no tokens; expect a non-zero exit |
| Concurrent decisions | The audit chain must stay linear under parallel requests | Send N parallel `/v1/decide` calls, then `/v1/audit/verify` |
| Real-world policy values | The baseline is illustrative | Review with compliance before production |

## 6. How to reproduce

```bash
pip install -r tests/robot-framework/requirements.txt
make robot
open tests/robot-framework/results/report.html
```
