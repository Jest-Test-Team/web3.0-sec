**English** | [繁體中文](defensive-ci.zh-TW.md)

# Defensive CI coverage

## Priorities

1. Gate pull requests and main pushes on the schemas and synthetic fixtures. Validate recorded examples against Draft 2020-12 and exercise required fields and local schema references with rejection cases.
2. Check the available scaffolds as source and data. Require a complete set of checked files when part of a scaffold is present in the revision.
3. Add runtime acceptance coverage when the repository has an evidence application, stable selectors, and the needed runners. The current scaffolds provide these starting points.

| Suite | Existing assertions and remaining gaps |
| --- | --- |
| Robot Framework | [Keyword resource at line 11](../tests/robot-framework/resources/chain_evidence_keywords.resource) makes HTTP requests, writes a response to disk, and passes a verification bundle parameter. [Suite at line 15](../tests/robot-framework/tests/evidence_collection.robot) asserts status and file existence, then relies on the first test's output. It has no content, signature, or schema assertion. The key placeholder has no environment lookup and the collection keyword accepts an unused keyfile argument. Runtime requires Robot Framework RequestsLibrary and an evidence API/RPC contract. The CI job skips this suite. |
| Playwright | [Configuration at line 10](../tests/playwright/playwright.config.ts) accepts a configured base URL and [line 28](../tests/playwright/playwright.config.ts) expects a dev server command. [Spec at line 3](../tests/playwright/tests/evidence.spec.ts) asserts collect button visibility. The scaffold has no reproducible browser install, app, form-submission assertion, or evidence integrity assertion. CI parses the config and spec as TypeScript. |
| Cypress | [Configuration at line 3](../tests/cypress/cypress.config.js) accepts a configured base URL. [Spec at line 3](../tests/cypress/e2e/evidence.cy.js) asserts selector visibility. An application and Cypress installation are required to verify the route and effective config loading. CI parses the files as CommonJS. |
| Appium | [Spec at line 14](../tests/appium/tests/wallet_attestation.spec.js) starts a WebDriver session and asserts button visibility. A matching app, runner, Appium/UiAutomator2 driver, and Android device or emulator are needed to run it. There is no assertion about generating or verifying an attestation. CI parses the JavaScript. |
| Squish | [Spec at line 6](../tests/squish/suites/chain_evidence/test.py) checks a dialog and never reads the [case catalogue](../tests/squish/suites/chain_evidence/data/cases.tsv). A Squish license, suite configuration, object map, and application under test are needed. CI checks Python syntax and the catalogue's header, row structure, unique IDs, nonempty titles, and HTTP status range. It does not execute catalogue scenarios. |
| Security scaffold | The nested [pipeline at line 194](../security-test/.github/workflows/security-pipeline.yml) defines remote DAST and receives elevated token permissions at line 22. Its [aggregation at line 240](../security-test/.github/workflows/security-pipeline.yml) uses empty input and discards the evaluator's exit status. The Rust gate at [line 34](../security-test/src/lib.rs) also ignores the finding count. The nested workflow, demo crate, scanner configuration, and configured targets are outside the callable workflow. |

## Workflow scope

The [caller at line 15](../.github/workflows/ci.yml) adds a job to the existing push and pull request events. The [reusable workflow](../.github/workflows/ci-sec-check.yml) requests no token scopes. It uses GitHub-hosted Ubuntu 24.04, pinned setup actions, Node.js 24, Python 3.12, and pinned Python wheels. Its fetch assumes anonymous read access to the existing public SHA-256 repository. It reads selected blobs from a bare repository, so it has no checkout, project dependency installation, repository program execution, or configured target calls. Schema references resolve from the in-memory registry. The job publishes fixed group labels, counts, and outcomes. Parser excerpts, fixture values, and scanner artifacts are omitted.

The [transfer event](../schemas/fixtures/chain-event-transfer.json) is synthetic data validated against the repository's event schema. Rejection cases cover an unknown decision verdict, a missing transfer amount, and missing fields in the referenced address and provenance schemas. The check exercises the collection of fixture contracts. It does not assert that a real collector emitted an event, that an evidence bundle was signed, or that a service accepted a request. Advisory scanning and the legacy scanner integrations were not run.

## Local verification

- `actionlint -no-color .github/workflows/ci.yml .github/workflows/ci-sec-check.yml` and `git diff --check` exited 0.
- `actionlint -no-color security-test/.github/workflows/security-pipeline.yml` exited 1. The nested workflow has a static syntax diagnostic at line 85, column 10.
- `git fetch --quiet --no-tags --depth=1 <public-origin> <remote-HEAD>` succeeded in a scratch SHA-256 bare repository. The fetched object matched the public remote HEAD.
- With local Node.js 24.20.0 and Python 3.12.5, the workflow's validator exited 0 on a scratch tree. It checked 14 schemas, 7 valid fixtures, 4 rejection cases, 5 JavaScript or TypeScript files, and the Squish source and 3 TSV rows.
- Edits to scratch Git trees verified the exit behavior. Removing all Appium inputs reported a skip and exited 0. Removing one Playwright input, deleting the required transfer amount, changing the fixture blob into a symbolic link, and duplicating a TSV case each exited 1. The invalid fixture's marker value was absent from the output.

To reproduce the validator locally, run the following from the repository root with Node.js 24, Python 3.12, Ruby with YAML support, and Git with SHA-256 support. The scratch repository includes local scaffold files that are present in the checkout. CI can see only the files in the fetched revision.

```sh
scratch=$(mktemp -d)
git init --quiet --bare --template= --object-format=sha256 "$scratch/defensive.git"
git -C "$scratch/defensive.git" --work-tree="$PWD" add -- schemas \
  tests/playwright tests/cypress tests/appium tests/squish
tree=$(git -C "$scratch/defensive.git" write-tree)
ruby -ryaml -e '
  steps = YAML.load_file(ARGV[0]).fetch("jobs").fetch("fixtures").fetch("steps")
  puts steps.find { |step| step["name"] == "Install JSON Schema validator" }.fetch("run")
' .github/workflows/ci-sec-check.yml > "$scratch/install.sh"
ruby -ryaml -e '
  steps = YAML.load_file(ARGV[0]).fetch("jobs").fetch("fixtures").fetch("steps")
  puts steps.find { |step| step["id"] == "validate" }.fetch("run").sub("FETCH_HEAD", ARGV[1])
' .github/workflows/ci-sec-check.yml "$tree" > "$scratch/check.sh"
RUNNER_TEMP="$scratch" bash -e "$scratch/install.sh"
(cd "$scratch" && RUNNER_TEMP="$scratch" bash -e check.sh)
```

GitHub Actions execution remains unverified.
