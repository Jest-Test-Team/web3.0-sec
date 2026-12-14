**English** | [繁體中文](architecture.zh-TW.md)

# Architecture

## One core, many bindings

```
crates/ (Rust, security-critical core)
   │  serde + schemars types (ceg-types) ──► schemas/common/*.schema.json ──► TS types (generated)
   │                                         schemas/fixtures/*.json     ──► Go conformance tests
   └─ ceg-wasm (feature per product) ──► <product>.wasm  (JSON ABI: ceg_alloc / ceg_free / ceg_call)
                                              │
                    ┌─────────────────────────┴──────────────────────────┐
          Node: packages/wasm-host (vendored,              Go: go/wasmhost (wazero,
          wasm embedded as base64, 0 runtime deps)            pure Go, no cgo)
```

- **Rust** holds logic that must be identical everywhere: evidence hashing and verification,
  intent verification, signing (classical + ML-DSA), policy evaluation, eval scoring, parsers.
- **Go** holds long-running services and agents: gateways, collectors, monitors, chaos, attestation.
- **TypeScript** holds SDKs, MCP servers, n8n nodes and the VS Code extension.

### WASM ABI
See [`crates/ceg-wasm-abi/README.md`](../crates/ceg-wasm-abi/README.md). Each product's `.wasm` is
`crates/ceg-wasm` built with that product's feature by `tools/build-wasm.sh`. Go packages commit
their `.wasm` next to the code so `go get` works; CI rebuilds and diffs them.

### Codegen and drift checks
`pnpm codegen` regenerates schemas, fixtures and TS types. `node tools/vendor-wasm-host.ts --check`
verifies vendored hosts and embedded modules. CI fails on any drift.

## Products and the integrated stack
Every product is independently buildable and publishable. ChainEvidence Guard (the `ceg` CLI in `go/ceg`, and the
self-hosted platform in `infro/` with its single Caddy gateway) wires the same packages together; it never forks them.
See [`infro/README.md`](../infro/README.md).
