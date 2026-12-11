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
