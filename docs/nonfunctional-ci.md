**English** | [繁體中文](nonfunctional-ci.zh-TW.md)

# Non-functional CI

The non-functional workflow runs on GitHub-hosted Ubuntu from the default branch every Monday at 03:27 UTC and by manual dispatch on that branch. The job has a 15-minute timeout. It publishes the commit SHA, platform, Rust, Cargo and Go versions, and the median of three samples per configuration in the job summary. Raw samples appear in the step log. Command errors, unexpected decisions, invalid verification or audit results, and missing measurements fail the job. Timing and allocation figures are report-only while collecting the initial baseline.

## Run locally

Run these commands from the repository root. Use the Rust version in `rust-toolchain.toml`, the Go version in `go.work`, and Python 3 for the report.

```sh
go test -race -count=1 -timeout=2m \
  -run '^Test(ConcurrentDecisionsPersistAndResumeAuditChain|FailedPolicyReloadRetainsLastValidPolicy)$' \
  ./go/travelrule/service

cargo bench --locked -p ceg-evidence-verifier --bench verify_signed_bundle

go test -run '^$' -bench '^BenchmarkDecideHTTP$' -benchtime=100x -benchmem \
  -count=1 -timeout=2m ./go/travelrule/service

python3 tools/nonfunctional-benchmarks.py

cargo fmt --all --check
actionlint .github/workflows/ci-nonfunctional.yml
git diff --check
```

The existing Go race job also discovers both regression tests. They check that concurrent accepted decisions each have one persisted record in a valid contiguous hash chain, that a fresh service and engine continue from the persisted head, and that a rejected reload preserves the active policy and its decision.

## Interpret the report

- Rust reports wall-clock nanoseconds per verification across 1,000 calls per sample. It prepares the synthetic Anvil bundle, detached file, signer trust and block anchor outside the timer. Each call verifies the in-memory bundle and checks the result, including the trusted signature and anchor. Collection, JSON input parsing and timestamp verification are outside this benchmark's scope.
- Go runs 100 timed POST requests per configuration to a test-owned loopback server, with one or four independent clients and at most one in-flight request per client. Each request has a five-second client deadline and each benchmark invocation shares a one-minute context. The benchmark validates each response and independently reopens and verifies its temporary audit log after timing.
- Go p50 and p95 are nearest-rank percentiles of round-trip time through response validation. Throughput is completed requests divided by total timed wall-clock time. The Go `ns/op` figure is the reciprocal of throughput, expressed in nanoseconds per request. `B/op` and `allocs/op` come from Go's process-wide allocation counters during timing, so they include both client and server activity. The timed interval includes HTTP connection establishment, embedded WASM evaluation and audit file writes with synchronization.
- Each summary value is the median of the three corresponding sample values. The p95 column is a median of sample p95s. Runner load, CPU, operating system and temporary filesystem can all affect the measurements. These synthetic workloads provide a baseline for the same configurations on similar runners. The standalone local report names `HEAD` even when it measures changes in a dirty working tree.
- The benchmarks use local data and processes. Toolchain and dependency setup may use the network when caches are cold.
