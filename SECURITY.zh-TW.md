[English](SECURITY.md) | **繁體中文**

# 安全政策

ChainEvidence Guard 是資安基礎設施。請透過 [GitHub Security Advisories](https://github.com/Jest-Test-Team/web3.0-sec/security/advisories/new)
私下回報漏洞；請勿為尚未揭露的漏洞開立公開 issue。

- 我們的目標是在 3 個工作天內確認收到回報。
- 支援版本：每個套件最新的次要版本。
- 範圍：本儲存庫中的每個 crate、Go 模組、npm 套件、GitHub Action 與 VS Code 擴充套件。

## 設計原則
- 預設唯讀：情資與調查工具絕不移動資金。
- 政策決策失敗即拒絕（fail-closed），除非政策明確選擇失敗即放行（fail-open）。
- 鑑識解析器只擷取中繼資料，絕不解密或暴力破解錢包機密。
- 發布版本附帶 SBOM、建置來源證明（provenance）與簽章（傳統演算法 + ML-DSA 混合）。
