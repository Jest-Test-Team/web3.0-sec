**English** | [繁體中文](package-release.zh-TW.md)

# Release npm packages, Rust crates and Go modules

Use **Release packages** (`.github/workflows/release-packages.yml`) on `main` in `Jest-Test-Team/web3.0-sec`. The workflow handles one channel per dispatch. Pushes and tags do not trigger it. Each publish job needs a successful preflight at the same commit and approval in its GitHub environment.

## Dispatch

1. Commit and merge the intended release source. For npm, set the six source package versions to the release version and update the `workspace:^` requirements in the two MCP manifests. Regenerate `pnpm-lock.yaml` with pnpm 9.10.0 and review it. For Rust, set the workspace version and the version on each reviewed local crate dependency, including the workspace’s `ceg-types` dependency. Regenerate and review `Cargo.lock`. For Go, set the version on each repository-local dependency in the selected `go.mod` files and update the matching versions in `go.work`. Keep published `go.mod` files free of workspace-only replacements and exclusions. None of these steps changes what the existing N2 publisher targets.
2. Dispatch the workflow. It releases the commit GitHub resolved for the dispatched ref (`github.sha`), and every job of the run fetches and verifies that same commit, so there is no commit input. Run each requested channel separately, first with `publish=false`. Replace `npm` with `rust` or `go` and use the version actually recorded in the manifests (currently `0.1.2`). A dry run (`publish=false`) may be dispatched from another branch to test changes. `publish=true` is accepted only on `main`.

   ```sh
   gh workflow run release-packages.yml -R Jest-Test-Team/web3.0-sec --ref main \
     -f channel=npm -f version=0.1.0 -f publish=false
   ```

3. Review the summary, logs and artifacts. The preflight log names the commit it verified. For an initialized channel, repeat with the same version and `publish=true`, then approve the environment deployment. If `main` has moved since the dry run, the new run releases the new head. To retry the commit of an earlier run, rerun that run's failed jobs, which keep its commit. A failed check prints an error annotation that names the wrong input, ref or manifest version. The workflow pins the Actions by commit and uses Node 24.20.0 with npm 11.19.0, pnpm 9.10.0, Rust 1.100.0 and Go 1.27.1. Builds and tests run without registry credentials or GitHub write access.
4. Set up the GitHub environments `package-release` (npm and Rust) and `go-release` (Go). Restrict deployments to the `main` branch and add required reviewers where supported. For Go, allow this repository's Actions token to create the listed tags under applicable repository rules. The workflow uses the job's `GITHUB_TOKEN` with `contents: write` for that job. Go uses Git refs and has no Go registry token.

## npm organization `@jef-ai`

The source workspace names are unscoped. The workflow preserves them and publishes only these reviewed artifacts under the organization's public namespace, in the order shown. Its pack step uses the pnpm workspace lock, validates pnpm's resolution of the workspace ranges, drops source-only export conditions and runs import smoke tests. Packed manifests map the existing dependency import names to exact scoped versions through npm aliases. Consumers import the scoped name, such as `import { IntelClient } from "@jef-ai/crypto-intel-sdk"`. Installed CLI command names are the same as in the source manifest.

| Source directory | Registry name | Workspace runtime dependencies |
| --- | --- | --- |
| `packages/sdk-typescript` | `@jef-ai/crypto-intel-sdk` | None |
| `packages/evidence` | `@jef-ai/ceg-evidence` | None |
| `packages/intent` | `@jef-ai/ceg-intent` | None |
| `packages/signing` | `@jef-ai/ceg-signing` | None |
| `packages/mcp-server` | `@jef-ai/crypto-intel-mcp` | `@jef-ai/crypto-intel-sdk` |
| `packages/investigation-mcp` | `@jef-ai/crypto-investigation-mcp` | `@jef-ai/ceg-evidence`, `@jef-ai/crypto-intel-mcp`, `@jef-ai/crypto-intel-sdk` |

Public registry reads on 2026-12-12 returned HTTP 404 for the scoped and corresponding unscoped names. Confirm package ownership or availability in the [jef-ai organization settings](https://www.npmjs.com/settings/jef-ai) with an authorized account. A 404 cannot establish the status of a private package or prove claim rights.

The private workspaces `@ceg/mcp-core`, `@chain-evidence-guard/types` and `@chain-evidence-guard/wasm-host` stay private. `n8n-nodes-crypto-intel` is held pending a real monitored author email and a separate decision about scoped n8n listing compatibility. The existing [N2 workflow](../../.github/workflows/release-invest-eval.yml) retains its unscoped `crypto-invest-eval` and `n8n-nodes-crypto-invest-eval` packages. The n8n N2 manifest also needs a monitored author email before first publication. The workflow does not package the repository root, `security-test/` or security-test tooling.

### npm bootstrap and publisher coordinates

An authorized member of the npm organization must establish each package before configuring its package-level trusted publisher. Confirm permissions with the organization owner, use a 2FA-enabled account with org publish rights, then download and review the **npm-release** artifact from the approved initial dry run. From its extracted directory, use the exact tarballs. These commands are a manual public release of version `0.1.0` and do not generate GitHub workflow provenance.

```sh
release_npm_config=$(mktemp)
npm login --registry https://registry.npmjs.org --userconfig "$release_npm_config"
for name in crypto-intel-sdk ceg-evidence ceg-intent ceg-signing crypto-intel-mcp crypto-investigation-mcp; do
  npm publish "./jef-ai-$name-0.1.0.tgz" --ignore-scripts --access public \
    --registry https://registry.npmjs.org --userconfig "$release_npm_config" || break
done
npm logout --registry https://registry.npmjs.org --userconfig "$release_npm_config"
rm -f "$release_npm_config"
```

In each package's **Settings → Trusted Publisher**, choose **GitHub Actions**. Set the GitHub organization to `Jest-Test-Team`, repository to `web3.0-sec`, workflow filename to `release-packages.yml`, and environment to `package-release`. In allowed actions enable direct `npm publish`. Set up the publisher shortly before the first OIDC release because npm requires the first successful use within two days of setup. Use the next intended version for the first actual OIDC upload. npm provenance is requested in the workflow and requires a successful GitHub-hosted public-repository publish. The local dry run does not exercise npm OIDC or the resulting Sigstore attestation for a 64-character commit.

If publication stops partway, inspect the original run and registry records and rerun its failed publish job. For each package, the workflow requires an existing package-level response, checks the exact release version and only skips it if registry `dist.integrity` matches the verified tarball. A missing version in a successfully parsed public package record can be published. A package 404, digest mismatch, HTTP authorization or rate-limit error, timeout, or malformed response stops the release. After an ambiguous publish failure, wait for registry metadata to settle and examine the exact version before rerunning. If different bytes already occupy a version, investigate ownership and issue a corrected new version.

See [npm organization-scoped public packages](https://docs.npmjs.com/creating-and-publishing-an-organization-scoped-package/) and [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/).

## crates.io

The selected publishing order is `ceg-jcs`, `ceg-types`, `ceg-wasm-abi`, `ceg-signing`, `ceg-evidence`, `ceg-evidence-verifier`, `ceg-intent`, `ceg-policy`. `ceg-wasm-abi` needs `ceg-types`. `ceg-signing` needs `ceg-jcs`. `ceg-evidence` and its verifier use `ceg-types`, `ceg-jcs` and `ceg-signing`, and the verifier also uses `ceg-evidence`. `ceg-intent` and `ceg-policy` use `ceg-jcs` and `ceg-signing`.

The N2 publisher also releases `ceg-jcs`, together with `crypto-invest-eval`, and `ceg-jcs` has a trusted publisher for both workflows. This workflow packages and verifies `ceg-jcs` with the other crates and publishes it first when the release version is missing from the public sparse index. If the N2 workflow has already published that version, the release continues only if the version is not yanked and its checksum equals the verified local crate. A mismatch stops the run before any upload, so release a shared version from one commit through either path. `ceg-wasm` is explicitly `publish = false`.

### Rust bootstrap and publisher coordinates

The public sparse index returned 404 for all reviewed crates and `ceg-jcs` on 2026-12-12. Confirm names and ownership on crates.io. OIDC cannot establish a new crate. An authorized operator must verify the Rust artifact job on the approved SHA, use a clean checkout of that SHA, and bootstrap through Cargo from that checkout. Have the N2 maintainer establish `ceg-jcs` first. For each missing selected crate, use a short-lived crates.io token with permission to publish a new crate, supplied to Cargo through the operator's secret environment. Run these commands in order. Cargo waits for index visibility before proceeding. Stop on a failure, confirm the exact index state and resume from the first missing crate. Revoke the bootstrap credential when done.

```sh
export RUSTUP_TOOLCHAIN=1.100.0
for crate in ceg-types ceg-wasm-abi ceg-signing ceg-evidence ceg-evidence-verifier ceg-intent ceg-policy; do
  cargo publish --locked --registry crates-io -p "$crate" || break
done
```

In each bootstrapped crate's **Settings → Trusted Publishing**, add a **GitHub** publisher with owner `Jest-Test-Team`, repository `web3.0-sec`, workflow filename `release-packages.yml`, and environment `package-release`. Use the next intended version for the first actual OIDC upload. The workflow mints a short-lived crates.io token only after inspecting all selected crate records. Cargo packages the pinned source with the frozen lock and skips the build verification in the credentialed publish step. Before each upload the workflow compares a single-crate Cargo package against the verified multi-crate artifact. The earlier preflight packages and builds the crates without credentials.

On restart, a version is skipped only if it is present, not yanked and its sparse-index checksum matches the preflight crate. A mismatch stops the run. If a checksum differs, obtain the registry archive and compare its contents against the original run before recovery. Cargo 1.100.0 omitted `.cargo_vcs_info.json` for this SHA-256 checkout. The workflow keeps the source SHA and each checksum in the Rust artifact’s `release.json`. Do not republish the occupied version. Resolve this through a reviewed release from a new version if the checks cannot be reconciled. A 404 on a crate record requests manual bootstrap or ownership verification. Errors such as HTTP 403, 429 or 5xx never authorize a retry as a missing version.

See [crates.io trusted publishing](https://crates.io/docs/trusted-publishing), [Rust Forge trusted publishing](https://forge.rust-lang.org/infra/docs/trusted-publishing.html) and the [crates.io development update](https://blog.rust-lang.org/2025/07/11/crates-io-development-update-2025-07/).

## Go modules and module tags

Each module path is `github.com/Jest-Test-Team/web3.0-sec/<directory>`. The table shows the release tags for `0.1.0`. The unsuffixed module paths currently use v0 or v1 versions. `go/ceg` imports `go/custody-chaos` and `services/payment-gateway`, so both are tagged with the set. Other services stay outside the distribution inventory.

| Directory | Exact tag |
| --- | --- |
| `go/cegtypes` | `go/cegtypes/v0.1.0` |
| `go/wasmhost` | `go/wasmhost/v0.1.0` |
| `go/intel-sdk` | `go/intel-sdk/v0.1.0` |
| `go/evidence` | `go/evidence/v0.1.0` |
| `go/intent` | `go/intent/v0.1.0` |
| `go/signing` | `go/signing/v0.1.0` |
| `go/travelrule` | `go/travelrule/v0.1.0` |
| `go/invest-eval` | `go/invest-eval/v0.1.0` |
| `go/invest-eval/anthropic` | `go/invest-eval/anthropic/v0.1.0` |
| `go/intel-collector` | `go/intel-collector/v0.1.0` |
| `agents/siem-connector` | `agents/siem-connector/v0.1.0` |
| `services/payment-gateway` | `services/payment-gateway/v0.1.0` |
| `go/custody-chaos` | `go/custody-chaos/v0.1.0` |
| `go/ceg` | `go/ceg/v0.1.0` |

Use this workflow for the Go tags in the [N2 distribution checklist](n2-invest-eval.md) as part of the complete set. Preflight creates the exact prefixed tags in a disposable bare Git clone. It tests each module with `GOWORK=off` and tests the module graph using that clone for sibling dependencies. A separate empty consumer builds each module downloaded from its disposable tag. This uses Go's module ZIP rules and checks dependency resolution without a workspace or repository-level files. Preflight also requires each module at the selected SHA to download directly and through `proxy.golang.org` with matching versions and sums, using the public checksum database.

In the approved write job, the workflow checks public SHA discovery again, requires a SHA-256 remote, validates the full remote tag set, and performs an atomic push dry run before the single atomic push. Empty-ref leases protect the new tag names from concurrent creation. A mixed tag set or a tag at another commit stops the job before a write. If all tags already equal the expected commit, the job checks discovery only. Successful Git tag creation and successful proxy discovery are separate events. If the proxy is slow, keep the immutable tags and rerun the failed job to probe the complete set again. The rerun runs `tools/release-go.py` from the release commit itself. After the tags exist it checks only discovery of the tagged version, because Go then resolves the bare commit to the tag while the proxy may still return the earlier pseudo-version. proxy.golang.org and sum.golang.org can take tens of minutes per module to stop serving a cached `unknown revision`.

On 2026-12-12, the local checkout and the GitHub repository reported SHA-256. A protocol-v2 ref read advertised `object-format=sha256`, and Git 2.50.1 accepted an atomic dry run for all twelve exact tags and empty-ref leases. The remote tag listing was empty before and after the dry run. No Go release tags were present. Go 1.27.1 downloaded all twelve public modules at commit `ff1ce768f6941f29bbd53fc4ca1319c7e5386209f3063672013abd4a290a3a83` both directly and from `proxy.golang.org`, with matching checksums. The standalone checks identified one manifest correction included with this workflow. `go/wasmhost` now marks its `wazero` import as a direct dependency. The stable tags have been tested in a disposable SHA-256 repository only. Public stable-tag discovery is verified after real publication. A SHA-1 distribution mirror is unnecessary based on the current direct and proxy results. If either path stops accepting SHA-256, the workflow stops before updating tags. A supported alternative source would then need to be chosen and the exact module paths and consumers reviewed before switching.

See [Go module publishing](https://go.dev/doc/modules/publishing), the [Go Modules Reference](https://go.dev/ref/mod), [Go 1.27 release notes](https://go.dev/doc/go1.27) and [GitHub's SHA-256 preview announcement](https://blog.github.com/changelog/2026-12-03-sha-256-git-repositories-are-now-in-public-preview/).

## Local verification

Use a clean checkout of the source version with the toolchain versions above. These commands produce local artifacts or make read-only public queries.

```sh
actionlint .github/workflows/release-packages.yml
release_scratch=$(mktemp -d)
pnpm install --frozen-lockfile --ignore-scripts
python3 tools/release-packages.py npm-build 0.1.0 "$release_scratch/npm"
RUSTUP_TOOLCHAIN=1.100.0 python3 tools/release-packages.py crate-build 0.1.0 "$release_scratch/rust"
GOTOOLCHAIN=local python3 tools/release-go.py verify v0.1.0 "$(git rev-parse HEAD)"
release_remote_sha=$(git ls-remote origin HEAD | cut -f1)
GOTOOLCHAIN=local python3 tools/release-go.py probe v0.1.0 "$release_remote_sha"
git ls-remote --tags origin
```

Local verification on 2026-12-12 passed `actionlint`, a clean frozen pnpm install with six genuine npm publish dry runs, and Cargo package builds of seven release crates and `ceg-jcs`. Cargo also produced byte-identical single-crate and multi-crate `ceg-jcs` packages and passed `cargo publish --dry-run --locked --no-verify --registry crates-io -p ceg-jcs`. The planned Rust publish stopped at the missing public `ceg-jcs@0.1.0` record. With the `wazero` metadata fix in a disposable commit, all twelve Go module tests and consumer builds passed. Simulated registry errors, mismatched package bytes and mixed Go refs stopped before any write. GitHub environment approvals, registry first publication, OIDC authentication and public stable-tag discovery remain operator verifications.
