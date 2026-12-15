# Robot Framework acceptance tests: H8 Travel Rule Policy Engine

Black-box HTTP tests for the Travel Rule decision service (`go/travelrule`). The suite builds
the real service binary, starts it on loopback with a throwaway bearer token, and tests it
through its public API. There are no mocks.

## Run

```bash
pip install -r tests/robot-framework/requirements.txt   # Robot Framework 7.5, RequestsLibrary
make robot                                              # needs Go on PATH
```

Results land in `tests/robot-framework/results/` (`report.html`, `log.html`, `junit.xml`).
Set `TR_BIN` to test an already-built binary: `robot -v TR_BIN:/path/to/travelrule …`.

## What is covered

| Suite | Tests | Technique | Risk it addresses |
|---|---|---|---|
| `01_authentication` | 5 (8 endpoints × no token, 6 malformed headers) | negative / template-driven | Unauthenticated access to policies, audit trail, policy reload |
| `02_decisions` | 9 | functional, state | Wrong allow/hold/reject; sanctions hit softened by a low score; look-ahead to a future policy |
| `03_threshold_boundaries` | 12 | boundary-value analysis, equivalence classes | Off-by-one at the EUR 1,000 unhosted-wallet threshold; FX conversion; unknown currency failing open |
| `04_input_validation` | 7 (9 bad decimals, 3 bad enums) | negative, robustness | Malformed input decided on; typos silently ignored; PII echoed in errors |
| `05_ivms101` | 6 | functional, privacy | Invalid IVMS101 accepted; LEI check digits; PII left after redaction |
| `06_audit_trail` | 6 | integrity, tamper | Missing records, broken hash chain, PII in the audit log, service running on a forged history |
| `07_known_defects` | 3 | regression for found defects | See [`docs/defects.md`](docs/defects.md) |

Tests in `07_known_defects` assert the *expected* behaviour and are tagged `known-defect`.
`--skiponfailure known-defect` reports them as skipped (with the original failure) so CI stays
green until a fix lands. When one starts passing, remove its tag.

## Layout

```
tests/robot-framework/
├── requirements.txt
├── libraries/TravelRuleData.py      # test data: loads go/travelrule/examples, dotted-path overrides
├── resources/travelrule.resource    # keywords: build/start/stop service, Decide, assertions
├── tests/travelrule/                # one suite per risk area; __init__ starts the shared service
└── docs/
    ├── test-plan.md                 # scope, risk analysis, approach, exit criteria
    ├── test-report.md               # results of the 2026-12-15 run, risk coverage, residual risks
    └── defects.md                   # defects and observations found while testing
```

## Conventions

- Keywords live in `resources/*.resource`; test cases read as specifications.
- Every test gets fresh data (`Load Transfer` returns a deep copy), so tests are order-independent
  except within `06_audit_trail`, which documents its own sequence.
- Tags: product ID (`H8`), test type (`functional`, `negative`, `boundary`, `security`, `privacy`),
  and `smoke` for the minimal set: `robot -i smoke tests/`.
- Tokens are generated for the run and never committed.
