[English](provenance.md) | **繁體中文**

# 產出物簽署與來源證明 — ChainEvidence Guard security-test

## 目標
簽署建置產出物（Rust 執行檔、容器映像檔、SBOM）並附上來源證明（provenance），讓使用者能驗證建置了什麼、來自哪個原始碼、由誰
建置、依據哪項政策。遵循 [SLSA](https://slsa.dev/) 原則並使用 **cosign**（Sigstore）。

## 簽署的對象
1. Rust 發布執行檔（`target/release/ceg-security-test`）
2. 容器映像檔（`ceg-security-test:<sha>`）
3. 由 `cargo-deny`／Trivy 產生的 SBOM（CycloneDX／SPDX）

## 簽署流程（cosign）
```bash
# 1. 建置並簽署容器映像檔
cosign sign --key k8s://k8s-secrets-system/cosign-key \
  ceg-security-test:${GITHUB_SHA}

# 2. 附加 SBOM 證明
cosign attach sbom --type cyclonedx \
  --sbom sbom.cdx.json \
  ceg-security-test:${GITHUB_SHA}

# 3. 建立 SLSA 來源證明（透過 slsa-github-generator／cosign）
cosign attest --type slsaprovenance \
  --key k8s://.../cosign-key \
  --predicate provenance.json \
  ceg-security-test:${GITHUB_SHA}
```

## 驗證政策（閘門）
CI 閘門工作（`gates`）可要求每個產出物都具備：
- 由授權 OIDC 簽發者（GitHub Actions）產生的有效 cosign 簽章，以及
- Build Level L2 以上的 SLSA 來源證明。

未簽署或無法驗證的產出物會讓 `block` 閘門失敗。

## 金鑰管理
- 絕不在儲存庫中存放 cosign 金鑰。請使用 GitHub OIDC + Sigstore 無金鑰簽署，或以 `k8s://`／`awskms://`／`gcpkms://` 參照的
  KMS 金鑰。
- 定期輪替簽署金鑰；金鑰外洩時立即撤銷。

## 示範狀態
此檔案是骨架。在 staging／CD 目標建立後，再把實際的 `cosign`／`slsa-github-generator` 步驟接到
`.github/workflows/security-pipeline.yml`。
