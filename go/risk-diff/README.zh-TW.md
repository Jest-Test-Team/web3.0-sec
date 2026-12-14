[English](README.md) | **繁體中文**

# risk-diff（N10：鏈上風險差異測試）

將相同的地址送到兩個以上的 crypto-intel-sdk（E1）供應者，正規化它們的答案，並回報彼此不一致之處。也可以選擇測試各供應者的
蛻變（metamorphic）性質——無論標準答案為何，這些性質都必須成立。

| 代碼 | 嚴重度 | 意義 |
|---|---|---|
| `SANCTIONS_MISMATCH` | critical | 某供應者判定為受制裁，另一個則否 |
| `RISK_LEVEL_MISMATCH` | medium（差 1 級）／high（差 2 級以上） | 風險等級不同 |
| `SCORE_DIVERGENCE` | low | 分數相差至少 `-score-delta`（預設 25） |
| `LABEL_DISAGREEMENT` | info | 標籤集合的 Jaccard 相似度低於 `-jaccard`（預設 0.5） |
| `PROVIDER_ERROR` | low | 某供應者對此地址查詢失敗 |
| `CASE_SENSITIVE`（`-metamorphic`） | medium；若制裁判定翻轉則為 critical | 改成大寫十六進位會改變答案（篩查可被規避） |
| `NONDETERMINISTIC`（`-metamorphic`） | medium | 以相反順序重複查詢會改變答案 |

## 安裝

```bash
go install github.com/Jest-Test-Team/web3.0-sec/go/risk-diff/cmd/risk-diff@latest   # 或：ceg riskdiff …
```

## CLI

```bash
# 內建模擬供應者 vs. 過時的「廠商 B」快照（examples/vendor-b.json）
risk-diff run -provider mock -provider dataset:examples/vendor-b.json \
  -addresses examples/addresses.txt -metamorphic -o report.json -html report.html
# stderr：8 addresses, 2 providers, 6 findings map[critical:1 high:2 info:1 low:2], agreement 75.0%
# exit 3（有 critical 發現）

# 實際供應者（以一般環境變數設定），臨時指定地址
OFAC_SDN_PATH=sdn.csv risk-diff run -provider ofac -provider bcs ethereum 0x8e30…33ca
```

| 旗標 | 意義 |
|---|---|
| `-provider P`（可重複） | `mock`、`ofac`、`bcs`、`evm`、`esplora`、`trongrid`、`ceghttp`（環境變數同 E1：`CEG_INTEL_*`、`BCS_API_KEY`、`OFAC_SDN_PATH`…）或 `dataset:FILE[=NAME]`（模擬供應者的 JSON 格式） |
| `-addresses FILE` | 每行 `<chain> <address>` |
| `-metamorphic` | 逐供應者的性質檢查（此時一個供應者就夠了） |
| `-o`、`-html` | JSON 與自含式 HTML 報告 |
| `-fail-on SEV` | 有發現達到 `SEV` 時 exit 3（預設 `critical`；`none` 永不失敗） |

結束代碼：0 正常、1 錯誤、2 用法錯誤、3 有達到 `-fail-on` 的發現。因此可作為 CI 或 CronJob 閘門：`infro/` 的自行架設堆疊每晚執行它。

## 函式庫

```go
rep, err := riskdiff.Run(ctx, []intel.Provider{a, b}, addrs, riskdiff.Options{Metamorphic: true})
```
