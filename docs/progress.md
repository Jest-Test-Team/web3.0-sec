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
