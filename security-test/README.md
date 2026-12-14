**English** | [繁體中文](README.zh-TW.md)

# ChainEvidence Guard — security-test (Rust)

A self-contained security-testing scaffold demonstrating SAST / SCA / Container &
IaC scanning / Artifact signing & provenance / DAST / Security gates & governance,
with **Rust** as the base code.

## Layout

```
security-test/
├── Cargo.toml / src/            # Rust base code under test (lib + binary)
├── .github/workflows/
│   └── security-pipeline.yml    # CI: secret scan, SAST, SCA, container/IaC, DAST, gates
├── .semgrep/auto.yml            # Custom Semgrep rules (Rust + demo flaws)
├── .gitleaks.toml               # Gitleaks secret-scanning config
├── .trufflehog.yaml             # TruffleHog config
├── .trivy.yaml                  # Trivy config (container + fs)
├── checkov.yaml                 # Checkov (IaC) config
├── docker/                      # Dockerfile + .dockerignore (container scan target)
├── infra/                       # Terraform + Kubernetes (IaC scan targets)
├── policies/security-gate.rego  # OPA governance policy (graduated enforcement)
├── signing/provenance.md        # cosign + SLSA artifact signing & provenance
├── README.md
└── SECURITY.md
```

## Pipeline stages (from `.github/workflows/security-pipeline.yml`)

| Stage | Testing type | Primary target | Tools |
|-------|-------------|----------------|-------|
| Pre-commit | Secret scanning & linting | Commits & YAML workflows | Gitleaks, TruffleHog, actionlint, zizmor |
| Build (CI) | SAST | First-party Rust source | Semgrep, CodeQL |
| Build (CI) | SCA | Open-source (Rust) deps | cargo-audit, OWASP Dependency-Check |
| Package | Container & IaC scan | Docker image, Terraform, K8s | Trivy, Checkov, Snyk Container |
| Staging (CD) | DAST | Running web app/API | OWASP ZAP, Nuclei |
| Governance | Security gates | All scan results | OPA (`security-gate.rego`) |

## Repository CI (`.github/workflows/ci-sec-check.yml`)

The repository-wide pipeline reuses these configs against the whole monorepo:

| Job | Tools | Runs on |
|-----|-------|---------|
| `sast-semgrep` | Semgrep (`p/security-audit` + `.semgrep/auto.yml`) | every PR / push |
| `sast-lang` | gosec, Bandit (njsscan: SKIP, no Node.js server code) | every PR / push |
| `sca-osv` | OSV-Scanner over Cargo, pnpm and Go workspace lockfiles | every PR / push |
| `secrets-gitleaks` | Gitleaks (`.gitleaks.toml`) | every PR / push |
| `iac-checkov`, `container-trivy` | Checkov (`checkov.yaml`, over `deploy/`, `infro/` and this folder), Trivy fs + config | every PR / push |
| `gha-zizmor` | zizmor (offline) | every PR / push |
| `sbom-syft-grype` | Syft SBOM, Grype | push to main, manual |
| `dast-zap` | ZAP baseline + Nuclei; ZAP API/full scan nightly and manual | every PR / push |
| `iast` | `security/iast/adapter.sh` (UNSUPPORTED until an agent exists) | nightly, manual |
| `rasp` | `security/rasp/regression.sh`, modes disabled / detect / block | every PR / push |
| `security-gate` | OPA `policies/security-gate.rego` | always |

The dynamic jobs test `intel-mock` from `deploy/compose/security-test.yml`. The gate reads
`SECURITY_GATE_MODE` from a repository variable (default `audit`).

## Graduated enforcement

Start in **audit** mode so findings are reported but builds are not blocked:

```
SECURITY_GATE_MODE=audit   # default — warn only, tune false positives
```

Once false positives are tuned, switch to **block**:

```
SECURITY_GATE_MODE=block   # fail builds on High / Critical findings
```

The decision logic lives in `src/lib.rs` (`evaluate_gate`) and is enforced by
`policies/security-gate.rego` (OPA).

## Run locally

```bash
cd security-test
cargo build --release
cargo test
# local SAST (needs semgrep binary + SEMGREP_APP_TOKEN for upload)
semgrep --config .semgrep/auto.yml .
# local SCA
cargo audit
# local container scan (needs trivy)
trivy image ceg-security-test:latest
trivy fs .
```

## CI secrets / vars to set (GitHub)

| Secret / Var | Purpose |
|--------------|---------|
| `SEMGREP_APP_TOKEN` | Semgrep App Platform upload (optional) |
| `GITLEAKS_LICENSE` | Gitleaks license (OSS: leave empty) |
| `STAGING_URL` | DAST target (only used on main / `workflow_dispatch`) |
| `SECURITY_GATE_MODE` | `audit` (default) or `block` |

## SECURITY.md

See [`SECURITY.md`](SECURITY.md) for the vulnerability disclosure policy.
