**English** | [繁體中文](README.zh-TW.md)

# travelrule-fuzzer (N5: Travel Rule Conformance Fuzzer)

Seeded, reproducible mutation testing for IVMS101 validators and travel-rule decision engines.
It targets the embedded H8 engine, any service exposing the H8 HTTP API, or both at once for
differential testing.

| Oracle | Severity | Fails when |
|---|---|---|
| `CRASH` | high | HTTP 5xx, transport error or WASM trap (a clean 4xx or a structured error is fine) |
| `INVALID_ACCEPTED` | high | a payload made non-conformant still validates as conformant |
| `ALLOWED_WITH_INVALID_IVMS101` | high | an above-threshold transfer is allowed with invalid IVMS101 data |
| `NONDETERMINISTIC` | high | the same bytes get two different verdicts |
| `EQUIVALENCE_VIOLATION` | medium | the same JSON value (key order, whitespace, `\u` escapes, trailing decimal zeros) gets a different verdict |
| `DIFFERENTIAL` | medium | two targets disagree on validity or decision |
| `SLOW` | low | one call takes more than 2s |

Mutators (`travelrule-fuzzer mutators`):

- **Invalidating:** bad country codes, broken LEI checksum, impossible, future or wrongly formatted
  dates, invalid name-type codes, zero-width/bidi characters, control characters, oversize names,
  dropped names or persons, empty name lists, and a person that is both natural and legal.
- **Neutral:** wrong JSON types, deep nesting, unknown and prototype-pollution keys, hostile
  strings, and hostile amounts. Only the crash and determinism oracles apply to these.
- **Equivalent:** key reordering, whitespace, `\u` escapes, and trailing zeros on amounts.

Each case applies one to three mutations, each with its own sub-seed. A finding is **shrunk** to
the single mutation that still reproduces it, and findings are deduplicated with a count. The
same `-seed` always produces the same cases.

## Install

```bash
go install github.com/Jest-Test-Team/web3.0-sec/go/travelrule-fuzzer/cmd/travelrule-fuzzer@latest   # or: ceg trfuzz …
```

## CLI

```bash
travelrule-fuzzer run -mode validate -cases 2000 -seed 42 -out findings/     # embedded H8
travelrule-fuzzer run -mode decide -cases 1000                                # transfers (baseline policy)
travelrule serve -listen 127.0.0.1:8088 &                                    # H8 over HTTP, or any vendor endpoint
travelrule-fuzzer run -mode validate -target http://127.0.0.1:8088 -diff embedded -token "$TOKEN"
travelrule-fuzzer replay -mode validate findings/001-invalid_accepted.json    # re-run one input
```

Exit codes: 0 OK, 1 error, 2 usage, 3 a finding at or above `-fail-on` (default `high`). `replay`
exits 3 on a crash.

Validation uses complete-payload checks by default (originator, beneficiary and both VASPs are
required; set `-complete=false` to relax this), and `-today` enables the date-of-birth-in-the-past
check. Seeds are built in; add your own with `-seeds file.json` (repeatable).

## Native Go fuzzing

```bash
go test -run x -fuzz FuzzValidate -fuzztime 5m ./fuzz
```

The harness fails on any engine crash. The first run already found an input-encoding edge case,
which is kept as a regression seed in `fuzz/testdata`. Current state: the embedded H8 engine
passed 730 000 native executions, and 400 validate cases plus 300 decide cases per CI run, with
zero findings. The test suite also proves that each oracle fires against a deliberately broken target.
