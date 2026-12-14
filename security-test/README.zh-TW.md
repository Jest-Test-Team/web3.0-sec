[English](README.md) | **繁體中文**

# ChainEvidence Guard — security-test（Rust）

自成一體的資安測試骨架，以 **Rust** 作為基礎程式碼，示範 SAST／SCA／容器與 IaC 掃描／產出物簽署與來源證明／DAST／安全閘門與治理。

## 目錄結構

```
security-test/
├── Cargo.toml / src/            # 受測的 Rust 基礎程式碼（lib + 執行檔）
├── .github/workflows/
│   └── security-pipeline.yml    # CI：機密掃描、SAST、SCA、容器／IaC、DAST、閘門
├── .semgrep/auto.yml            # 自訂 Semgrep 規則（Rust + 示範缺陷）
├── .gitleaks.toml               # Gitleaks 機密掃描設定
├── .trufflehog.yaml             # TruffleHog 設定
├── .trivy.yaml                  # Trivy 設定（容器 + 檔案系統）
├── checkov.yaml                 # Checkov（IaC）設定
├── docker/                      # Dockerfile + .dockerignore（容器掃描目標）
├── infra/                       # Terraform + Kubernetes（IaC 掃描目標）
├── policies/security-gate.rego  # OPA 治理政策（分級強制）
├── signing/provenance.md        # cosign + SLSA 產出物簽署與來源證明
├── README.md
└── SECURITY.md
```

## 管線階段（來自 `.github/workflows/security-pipeline.yml`）

| 階段 | 測試類型 | 主要目標 | 工具 |
|-------|-------------|----------------|-------|
| 提交前 | 機密掃描與 lint | 提交與 YAML 工作流程 | Gitleaks、TruffleHog、actionlint、zizmor |
| 建置（CI） | SAST | 自有 Rust 原始碼 | Semgrep、CodeQL |
| 建置（CI） | SCA | 開源（Rust）相依套件 | cargo-audit、OWASP Dependency-Check |
| 打包 | 容器與 IaC 掃描 | Docker 映像檔、Terraform、K8s | Trivy、Checkov、Snyk Container |
| Staging（CD） | DAST | 執行中的網頁應用程式／API | OWASP ZAP、Nuclei |
| 治理 | 安全閘門 | 所有掃描結果 | OPA（`security-gate.rego`） |

## 儲存庫 CI（`.github/workflows/ci-sec-check.yml`）

全儲存庫的管線對整個 monorepo 重用這些設定：

| 工作 | 工具 | 執行時機 |
|-----|-------|---------|
| `sast-semgrep` | Semgrep（`p/security-audit` + `.semgrep/auto.yml`） | 每個 PR／push |
| `sast-lang` | gosec、Bandit（njsscan：略過，沒有 Node.js 伺服器程式碼） | 每個 PR／push |
| `sca-osv` | 對 Cargo、pnpm 與 Go 工作區 lockfile 執行 OSV-Scanner | 每個 PR／push |
| `secrets-gitleaks` | Gitleaks（`.gitleaks.toml`） | 每個 PR／push |
| `iac-checkov`、`container-trivy` | Checkov（`checkov.yaml`，掃描 `deploy/`、`infro/` 與本資料夾）、Trivy fs + config | 每個 PR／push |
| `gha-zizmor` | zizmor（離線） | 每個 PR／push |
| `sbom-syft-grype` | Syft SBOM、Grype | push 到 main、手動 |
| `dast-zap` | ZAP baseline + Nuclei；ZAP API／完整掃描於每晚與手動執行 | 每個 PR／push |
| `iast` | `security/iast/adapter.sh`（在有代理程式之前為 UNSUPPORTED） | 每晚、手動 |
| `rasp` | `security/rasp/regression.sh`，模式 disabled／detect／block | 每個 PR／push |
| `security-gate` | OPA `policies/security-gate.rego` | 一律執行 |

動態工作測試 `deploy/compose/security-test.yml` 中的 `intel-mock`。閘門從儲存庫變數讀取 `SECURITY_GATE_MODE`（預設 `audit`）。

## 分級強制

先以 **audit** 模式開始，回報發現但不阻擋建置：

```
SECURITY_GATE_MODE=audit   # 預設 — 只警告，用來調校誤報
```

誤報調校完成後，切換為 **block**：

```
SECURITY_GATE_MODE=block   # High／Critical 發現會讓建置失敗
```

決策邏輯位於 `src/lib.rs`（`evaluate_gate`），由 `policies/security-gate.rego`（OPA）強制執行。

## 在本機執行

```bash
cd security-test
cargo build --release
cargo test
# 本機 SAST（需要 semgrep 執行檔；上傳需要 SEMGREP_APP_TOKEN）
semgrep --config .semgrep/auto.yml .
# 本機 SCA
cargo audit
# 本機容器掃描（需要 trivy）
trivy image ceg-security-test:latest
trivy fs .
```

## 需設定的 CI 機密／變數（GitHub）

| 機密／變數 | 用途 |
|--------------|---------|
| `SEMGREP_APP_TOKEN` | 上傳至 Semgrep App Platform（選用） |
| `GITLEAKS_LICENSE` | Gitleaks 授權（開源專案：留空） |
| `STAGING_URL` | DAST 目標（只用於 main／`workflow_dispatch`） |
| `SECURITY_GATE_MODE` | `audit`（預設）或 `block` |

## SECURITY.md

漏洞揭露政策見 [`SECURITY.zh-TW.md`](SECURITY.zh-TW.md)。
