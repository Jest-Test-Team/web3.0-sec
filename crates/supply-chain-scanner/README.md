**English** | [繁體中文](README.zh-TW.md)

# ceg-supply-chain (H7: Smart Contract Supply Chain Scanner)

This scans a Solidity project's dependency supply chain: Foundry `foundry.toml` and `remappings.txt`, git
submodules (`.gitmodules`), Soldeer (`soldeer.lock`), npm and Hardhat (`package.json`,
`package-lock.json`), and `pragma solidity` lines. It reports:

| Rule | Severity | What it catches |
|---|---|---|
| `INSECURE_TRANSPORT` | high | `http://` / `git://` sources: code that can be swapped in transit |
| `TYPOSQUAT` | high | `@openzepelin/contracts`, `0penZeppelin/…`, and other near-misses of well-known packages and repos |
| `SUSPICIOUS_INSTALL_SCRIPT` | high | `preinstall`/`postinstall` scripts that download or `eval` code |
| `KNOWN_VULNERABILITY` | from OSV | installed npm versions inside an OSV advisory range (`--advisories`) |
| `UNOFFICIAL_SOURCE` | medium | a well-known repo name under a different owner (fork or impostor) |
| `FLOATING_REF` | medium | submodules tracking a branch, and git dependencies without a full commit hash |
| `REMAPPING_CONFLICT` | medium | one import prefix mapped to two locations: the compiled code depends on order |
| `REMAPPING_OUTSIDE_PROJECT` | medium | remappings into `../` or absolute paths |
| `MISSING_INTEGRITY` | medium | lockfile entries without a checksum or integrity hash |
| `LOCKFILE_MISSING` | medium | `package.json` dependencies with no lockfile |
| `INSTALL_SCRIPTS` | medium | installed packages that run code at install time (`hasInstallScript`) |
| `UNPINNED_VERSION` | low–medium | `*`, `latest`, `>=`, `^`, `~` |
| `FLOATING_PRAGMA` | low | `pragma solidity ^0.8.x` (reported once, with a count) |

Vulnerability data comes **only** from OSV records you supply, for example a download from
[osv.dev](https://osv.dev) or the output of `osv-scanner`. The tool ships no hand-maintained CVE list that could go stale.

## CLI

```sh
cargo install ceg-supply-chain
ceg-supply-chain scan examples/risky-project --advisories examples/osv-advisories.json --format text
#   5 files, 9 dependencies, 14 findings {"high": 5, "low": 2, "medium": 7}   → exit 3
ceg-supply-chain scan examples/clean-project --format text                 # 0 findings → exit 0
ceg-supply-chain scan . --format sarif -o supply-chain.sarif --fail-on none  # for GitHub code scanning
```

Options: `--format json|sarif|text`, `-o FILE`, and `--fail-on info|low|medium|high|critical|none` (default
`high`). Exit codes: `0` below the threshold, `1` error, `2` usage, `3` findings at or above it.
The scanner does not descend into `.git`, `node_modules`, `lib`, `out`, `cache`, `dependencies` and similar
directories, because vendored code is covered by its manifest, and it never follows symlinks.

The same scanner runs from Go as [`go/supplychain`](../../go/supplychain) and as `ceg supplychain scan`
(WASM feature `supplychain`). Go reads the files and the Rust core analyses them, so the results are identical.

## Library

```rust
let report = ceg_supply_chain::scan(&ceg_supply_chain::Input { files, advisories: None });
let sarif = ceg_supply_chain::sarif::to_sarif(&report, "0.1.2");
```

The `osv-advisories.json` example contains a clearly marked illustrative record, not real vulnerability data.
