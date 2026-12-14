[English](SECURITY.md) | **繁體中文**

# 安全政策 — ChainEvidence Guard security-test

## 支援版本

這是資安測試用的骨架，不是正式服務；沒有正式支援的發布管道。

## 回報漏洞

請以負責任的方式揭露安全問題。開立 GitHub issue（或聯絡儲存庫維護者），並提供：

- 受影響的元件／路徑
- 重現步驟
- 嚴重度評估（如有請附 CVSS）
- 建議的修正方式

請勿在 issue 中張貼機密、token 或真實憑證。

## 掃描發現

SAST／SCA／容器／IaC／DAST 的發現會以 GitHub code-scanning 警示（SARIF 上傳）追蹤。啟用 `block` 閘門前，請先在 `audit`
模式下調校，以免正當的發現淹沒在誤報之中。

## 免責聲明

各供應者／工具整合（Semgrep、CodeQL、Snyk、Trivy、Checkov、ZAP、Nuclei、cosign）僅作為範例設定。用於正式環境前，請固定
版本並依你的環境調整門檻。
