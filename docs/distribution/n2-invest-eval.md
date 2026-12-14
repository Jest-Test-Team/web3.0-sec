**English** | [繁體中文](n2-invest-eval.zh-TW.md)

# N2 crypto-invest-eval: distribution and listing checklist

This document tracks every channel N2 ships through. Nothing is published until the maintainer approves each first release. The release workflow is `.github/workflows/release-invest-eval.yml`. It defaults to a dry run and uses OIDC trusted publishing with provenance, so no tokens are stored.

## Packages

| Channel | Name | Status |
|---|---|---|
| npm (library, CLI, MCP world server) | `crypto-invest-eval` | Ready. Name free. `npm pack` gives 37 files and ~549 kB. No runtime deps or install scripts. The optional peer is `@anthropic-ai/sdk`. |
| npm (n8n community node) | `n8n-nodes-crypto-invest-eval` | Ready. Name free. Strict `n8n-node lint` passes with zero findings. Ran end to end in n8n 2.50.9. |
| crates.io | `crypto-invest-eval` (needs `ceg-jcs`) | Ready. `cargo publish --dry-run --workspace` passes. |
| Go | `github.com/Jest-Test-Team/web3.0-sec/go/invest-eval` and `/go/invest-eval/anthropic` | Code ready. Release by tag (`go/invest-eval/v0.1.0`). See the Go risk below. |

## NCNodes

- [x] The name starts with `n8n-nodes-`.
- [x] `keywords` includes `n8n-community-node-package`.
- [x] The `n8n` block in `package.json` lists `dist/nodes/CryptoInvestEval/CryptoInvestEval.node.js`.
- [ ] Publish to npm. NCNodes indexes npm by keyword automatically, and there is no form to submit.

## WorkflowNodes

WorkflowNodes also indexes npm by the community-node keyword. It reads the published node code to list each node's resources and operations.

- [x] `resource` and `operation` are static `options` lists with `action` labels. A test checks this, so WorkflowNodes can list all 5 resources and 11 operations.
- [x] The codex file (`CryptoInvestEval.node.json`) has categories `AI`, `Analytics` and `Development`, and the AI subcategories `Root Nodes` and `Evaluation`.
- [x] The repo includes an importable example workflow (`examples/baseline-report.workflow.json`).
- [ ] After publishing, check that the package page shows the operations.

## n8n verified community node (in-app install on n8n Cloud)

- [x] There are zero runtime dependencies: the WASM core is inlined and `n8n-workflow` is only a peer.
- [x] There are no credentials, no network calls, and no `fs`, `process.env` or child-process use. The strict cloud lint config enforces this.
- [x] The license is MIT, as verification requires. The rest of the monorepo is Apache-2.0.
- [x] The package is published from GitHub Actions with `--provenance` (n8n has required this since May 2026).
- [ ] **Set `author.email`** to a monitored address. `scripts/prepublish-check.mjs` blocks publishing while it is `*.invalid`.
- [ ] Run `npx @n8n/scan-community-package n8n-nodes-crypto-invest-eval` against the published version.
- [ ] Submit the package in the n8n Creator Portal.

## socket.dev

- [x] No install scripts. The workflow fails if one is added.
- [x] No runtime dependencies. The Anthropic SDK is an optional peer, loaded only when its adapter is used.
- [x] `repository`, `license`, `homepage` and `bugs` are set, and publishing is done with provenance.
- [x] The n8n node does no network, filesystem or shell access. The library's CLI reads and writes only the files the user names. The chat-completions and HTTP adapters make network calls only to URLs the user configures.
- [ ] **Possible alert: "high-entropy string / obfuscated code".** The WASM core is embedded as base64 (~780 kB) so the package has zero dependencies and also runs in browsers. If Socket flags it, one fix is to ship `module.wasm` as a file and load it with `fs` in Node. That isn't available to the n8n node, because cloud lint forbids `fs`. Check the score after the first publish.

## Risks to resolve before the first release

1. **The repo uses SHA-256 objects.**
   - Go: `proxy.golang.org` and `go get` fetch modules with git. If they cannot clone SHA-256 repos, Go users can't install the module. Test with `GOPROXY=direct go get …@v0.1.0` after tagging.
   - If that fails, the fallback is a SHA-1 mirror repo for Go modules. Creating that repo needs approval.
   - GitHub Actions mirrors for the Marketplace (Phase 7) have the same problem.
2. **Provenance on a SHA-256 repo.** npm provenance (Sigstore/SLSA) records `github.sha`. Confirm that npm accepts a 64-hex commit digest on the first dry run.
3. **Trusted publishers.** Configure the trusted publishers on npmjs.com and crates.io, and the `release` environment in GitHub, before the first real run.
