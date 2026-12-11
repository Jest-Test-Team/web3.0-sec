# Progress log

Each phase ends with an alignment check against the implementation plan before it is pushed.

## Phase 0 — Foundation (2026-12-11) ✅

| Plan item | Status |
|---|---|
| Remote set to Jest-Test-Team/web3.0-sec, `.ignore/` git-ignored | done |
| LICENSE (Apache-2.0), SECURITY.md, README, architecture doc | done |
| Cargo / pnpm / go.work workspaces | done |
| `schemas/` + codegen (Rust → JSON Schema → TS) | done |
| Compose infra: anvil, postgres, toxiproxy, softhsm2, swtpm | done, all healthy locally |
| CI: fmt/clippy/test (Rust), vet/race tests (Go), typecheck/tests (TS), drift | done |
| Rust→WASM→Go/Node binding template | done (`ceg-wasm-abi`, `go/wasmhost`, `packages/wasm-host`) |

Deviations from the plan, and why:
- **Go types are not generated.** They are hand-written in `go/cegtypes` and checked by a round-trip
  conformance test against Rust-emitted fixtures. Same guarantee, without a fragile Go codegen tool.
- **No wasm-bindgen.** Every module uses one plain JSON C-ABI instead, so the exact same `.wasm`
  loads in Node with zero npm dependencies (needed for n8n verification and socket.dev) and in Go
  via wazero. wasm-bindgen output cannot be consumed by wazero.
- **Mock intelligence dataset** moves to Phase 1, where the mock provider that uses it is built.

## Phase 1 — P0: E1, N6 classical, N1, first `ceg` CLI (2026-12-11) ✅

| Plan item | Status |
|---|---|
| E1 unified interface: risk, labels, sanctions, fund flow, behaviour, request ID, credit metering | done in Go (`go/intel-sdk`) and TS (`crypto-intel-sdk`) |
| E1 providers: mock (seeded), BCS (unofficial, public docs only), OFAC SDN, ETH/BTC/TRON raw-chain | done; EVM provider passes a live anvil integration test |
| E1 API Credit Guard: budget, caching, dedup | done (atomic reserve/settle, single-flight, TTL cache) |
| E1 mock server + OpenAPI, 10-minute integration | done (`intel-mock`, compose port 18090, quickstart example) |
| N6 classical: Ed25519 / P-256, RFC 8785 JCS, trust store + policy, manifest signing, CLI | done (`ceg-signing`, `ceg-jcs`, `ceg-sign`) |
| N1 header, tx and receipt inclusion proofs (MPT) against a trusted header; `eth_getProof` account/storage proofs | done; a live anvil test reproduces block hash, both roots and `eth_getProof` |
| N1 provenance, tool/label version, fact vs inference with confidence, chain of custody, signatures, RFC 3161 | done (pinned-TSA verification; ECDSA and RSA) |
| N1 CASE/UCO export, deterministic offline verifier, tamper suite, documented limits | done; 32 mutation classes detected; byte-flip suite for RFC 3161 |
| N1 bindings: crate, npm (WASM), Go (wazero), CLI | done: `ceg-evidence(-verifier)` crates, npm `ceg-evidence`, `go/evidence` |
| First `ceg` CLI | done: `ceg intel …`, `ceg evidence …`, `ceg modules` |
| Publish dry-runs | `cargo publish --dry-run --workspace` passes; `npm pack` checked (no install scripts, no deps); all names are free |

Verification: 49 Rust tests, all Go modules (`-race`), 19 TS tests, plus the anvil integration tests in Rust, Go and the `ceg` CLI. Codegen has no drift, and every committed `.wasm` rebuilds byte-identically in the pinned Docker toolchain.

Deviations and notes:
- **N1 evidence MCP tool and GitHub Action:** moved to Phase 2 (MCP, with E2/H5) and Phase 7 (Actions), where those surfaces are built.
- **N6 standalone npm/Go bindings:** the signing ops ship inside the evidence WASM module for now. Dedicated packages come with ML-DSA hybrid support in Phase 4.
- **Go workspace resolution:** `go.work` maps the untagged sibling modules to local paths. Published `go.mod` files carry plain version requirements, so releases must tag modules in dependency order (cegtypes, then wasmhost, then intel-sdk/evidence, then ceg).
- **RFC 3161 scope:** the TSA certificate is pinned. Path building and revocation are out of scope and documented.

## Phase 2 — P1, N2 first: N2, E2, H5, E3 (2026-12-12) ✅

| Plan item | Status |
|---|---|
| N2 seeded synthetic ground-truth generator; 100+ cases | done: v1 = seed 2026, 30 scenarios, 130 cases (72 with injected content), committed under `benchmark/ai-investigation/v1` |
| N2 scorers, all 10 dimensions (hallucination, attribution, conservation, temporal, graph, grounding, injection, tool authorization, reproducibility, cost) | done in `crypto-invest-eval` (Rust); the digest is identical across Rust, npm and Go |
| N2 agent adapters: HTTP, MCP, OpenAI-compatible, Anthropic | done (npm + Go). Anthropic uses `claude-opus-5-5` with effort set explicitly. Server-side fallbacks are deliberately off so scores stay attributable to one model. |
| N2 confusion matrices, HTML/JSON report; baselines | done: oracle 1.000, heuristic 0.906 (committed); self-contained HTML report with light and dark modes |
| N2 packaging: crate, npm, Go (+ separate Anthropic module), n8n node, listing checklist | done; `cargo publish --dry-run` and `npm pack` pass; the n8n node lints clean in strict mode and runs in n8nio/n8n:2.50.9; `docs/distribution/n2-invest-eval.md` covers NCNodes, WorkflowNodes, n8n verification and socket.dev |
| N2 release workflow with trusted publishing and provenance | done (`release-invest-eval.yml`, dry run by default) |
| N2 in `ceg` | done: `ceg eval generate/tools/run/score/html`; `score -evidence` seals the report into a signed N1 bundle that verifies offline |
| E2 crypto-intel-mcp: read-only tools, per-tool authorization, query and credit budgets | done; also a hashed-token HTTP transport, origin checks, audit log and MCP registry `server.json` |
| H5 investigation MCP on E2 + N1 + N4: tracing, as-of queries, evidence bundles, case notes | done (N4 is reached through its HTTP contract; see below) |
| E3 n8n-nodes-crypto-intel | done: 6 operations, 7 providers, 3 credentials with tests; verified in n8n 2.50.9 |

Verification: 68 Rust tests, every Go module under `-race`, 59 TS tests in 10 packages. No vendoring drift. Packed tarballs were installed and run in clean directories (E2 and H5 through `npx`, E3 and the N2 node inside n8n).

Deviations and notes:
- **Shared MCP core.** A dependency-free `packages/mcp-core` (stdio + Streamable HTTP) is vendored into the packages that need it. E2's tools are reused by H5, so there is no second implementation.
- **N4 is not built yet (Phase 5).** H5's `labels_as_of` already speaks N4's contract (`GET /v1/labels/{chain}/{address}?as_of=`) through `CEG_TEMPORAL_URL`. With no history source it fails with `history_unavailable` and never substitutes current labels, to avoid look-ahead bias.
- **N1 evidence MCP tool** (moved here from Phase 1) is delivered by H5: `evidence_build` and `evidence_verify`.
- **SDK changes for n8n strict lint.** No throws inside `catch` blocks, and unsupported errors now name the provider, op and chain. Behaviour is otherwise unchanged. The SDK ships to n8n as vendored source, so E3 has zero runtime dependencies.
- **Workspace source condition.** Packages that depend on sibling packages resolve them through a `ceg-source` export condition in tests and typechecks, so CI needs no build step. Published packages resolve `dist` as usual.
- **Release workflows for E2, H5 and E3**, and MCP registry submission, are deferred to Phase 7 with the rest of the release automation. Nothing has been published.
- **Before any real release:** a monitored author email for the n8n packages (currently a `.invalid` placeholder guarded by `prepublishOnly`), trusted-publisher setup, and the Go-proxy risk of the SHA-256 repository (see the distribution doc). These need your decision.
- **N2 GitHub Action** stays in Phase 7, as planned.
