[English](README.md) | **繁體中文**

# ceg：ChainEvidence Guard CLI

`ceg` 是整合式堆疊的單一執行檔，涵蓋全部 22 個產品。每個產品也都以 crate、npm 套件或附自有 CLI 的 Go 模組形式獨立發布。`ceg`
把它們串在一起，讓一次調查能從情資查詢一路走到已簽署、可驗證的證據。

```bash
# 從原始碼（所有模組；新模組會在下一個版本打標籤）
go build -o bin/ceg ./go/ceg
# 已發布的 v0.1.1：intel、collect、evidence、eval、chaos、sign、pay、intent、siem、travelrule
go install github.com/Jest-Test-Team/web3.0-sec/go/ceg@v0.1.1
ceg modules
```

| 模組 | 產品 | 指令 |
|---|---|---|
| `ceg intel` | E1 crypto-intel-sdk | `risk`、`labels`、`sanctions`、`fund-flow`、`behavior` `<chain> <address>`；`serve` |
| `ceg mcp intel` | E2 crypto-intel-mcp | 以你的參數執行 `npx -y @jef-ai/crypto-intel-mcp` |
| `ceg n8n` | E3 n8n-nodes-crypto-intel | `install`、`workflow` |
| `ceg collect` | E4 crypto-intel-collector | `-config c.json [-once] [-kinds]` |
| `ceg evidence` | N1 可驗證證據引擎 | `collect`、`verify`、`sign`、`custody`、`digest`、`export-case`、`keygen` |
| `ceg eval` | N2 加密貨幣調查 AI 評測 | `generate`、`tools`、`run`、`score`、`html` |
| `ceg chaos` | N3 託管混沌工程 | `run`、`check`… |
| `ceg temporal` | N4 時態情資引擎 | `ingest`、`query`、`history`、`snapshot`、`serve` |
| `ceg trfuzz` | N5 旅行規則一致性模糊測試 | `run`、`mutators`、`replay` |
| `ceg sign` | N6 後量子證據簽章 | `keygen`、`pubkey`、`sign`、`verify`、`manifest-sign`、`manifest-verify`、`algorithms` |
| `ceg parse` | N7 鑑識解析器安全 | `rlp`、`evm-tx`、`btc-tx`、`abi` |
| `ceg attest` | N8 錢包執行環境證明 | `keygen`、`measure`、`quote`、`policy`、`verify`、`serve`、`attest` |
| `ceg timeline` | N9 鑑識時間軸關聯器 | `build` |
| `ceg riskdiff` | N10 鏈上風險差異測試 | `run` |
| `ceg pay` | H1 代理支付防火牆 | `serve`、`fetch`、`evaluate`、`keygen`、`token`、`mock`、`verify-log`、`decode`、`ap2-*` |
| `ceg intent` | H2 交易意圖驗證器 | `verify`、`approve`、`check`、`decode`、`simulate`、`proxy`、`render`、`lint`、`scaffold`、`hash-typed` |
| `ceg siem` | H3 鏈上 SIEM 連接器 | `-config`、`-demo`、`-replay`、`-rules` |
| `ceg stablecoin` | H4 穩定幣風險引擎 | `assess`、`serve` |
| `ceg mcp investigation` | H5 區塊鏈調查 MCP | 以你的參數執行 `npx -y @jef-ai/crypto-investigation-mcp` |
| `ceg crosschain` | H6 跨鏈風險監控 | `check`、`watch`、`sources` |
| `ceg supplychain` | H7 智慧合約供應鏈掃描器 | `scan` |
| `ceg travelrule` | H8 旅行規則政策引擎 | `decide`、`validate`、`lint`、`diff`、`sign`、`verify`、`baseline`、`redact`、`audit-verify`、`serve` |

[根目錄 README](../../README.zh-TW.md#cli-參考) 為每個模組提供實際範例，其中每個範例都由 `tools/check-readme-cli.sh` 檢查。

**結束代碼：** `0` 正常、`1` 錯誤或驗證失敗、`2` 用法錯誤、`3` 有發現／被拒絕／不可信、`4` H8 拒絕或 H1 需要加強驗證。

## 調查快速開始（不需 API 金鑰）

```bash
make infra-up                                     # anvil + 模擬情資 API
ceg intel risk ethereum 0x…                       # 預設使用模擬供應者（CEG_INTEL_PROVIDERS）
ceg evidence keygen -o analyst.json               # analyst.json（0600）+ analyst.pub.json
ceg evidence collect -rpc http://127.0.0.1:8545 -tx 0x… -account 0x… -with-intel \
    -case-id CASE-1 -title "Drain" -key analyst.json -o bundle.json
ceg evidence verify bundle.json -anchor-rpc http://127.0.0.1:8545 -trust-key analyst.pub.json -require-anchor
ceg evidence export-case bundle.json > bundle.case.jsonld
```

`-with-intel` 會為每個帳戶加入 crypto-intel-sdk 的風險結果。每個結果都以附供應者來源出處的**觀測主張**加入，絕不會被呈現為可證明的事實。

情資供應者以 `CEG_INTEL_*` 環境變數設定（見 `go/intel-sdk`）。BCS 供應者為**非官方實作，且與 BCS 無隸屬關係**。

## 評測 AI 調查代理（N2）

```bash
ceg eval run -agent baseline -o base.jsonl                     # 或：anthropic | chat | http | oracle
ceg eval run -agent anthropic -model claude-opus-5-5 -limit 10 -o claude.jsonl   # ant auth login，或 ANTHROPIC_API_KEY
ceg eval score -agent baseline -html report.html -min-score 0.8 \
    -evidence report.bundle.json -key analyst.json base.jsonl base.jsonl
ceg evidence verify report.bundle.json -trust-key analyst.pub.json -require-signature -file report.json=report.json
```

`-evidence` 會把報告封存為已簽署的 N1 證據包，讓任何人都能離線驗證已發布的基準測試結果。提供兩個以上的答案檔會啟用可重現性維度。
方法論：[`benchmark/ai-investigation`](../../benchmark/ai-investigation)。
