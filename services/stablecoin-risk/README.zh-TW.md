[English](README.md) | **繁體中文**

# stablecoin-risk（H4：穩定幣風險引擎）

對穩定幣的某一時間點快照評分並解釋分數。每項發現都會標示其貢獻的分數。總分上限 100，對應等級為：none（0）、low（1–19）、
medium（20–39）、high（40–69）或 severe（70 以上）。只要有一項嚴重發現（例如準備金不足），等級至少為 high。

| 代碼 | 分數 | 觸發條件（預設） |
|---|---|---|
| `DEPEG` | 15 / 30 / 50 | 有效價格的中位數偏離掛鉤值 ≥ 50 / 100 / 300 bps |
| `ORACLE_DIVERGENCE` | 10 | 有效來源之間的價差 ≥ 50 bps |
| `STALE_PRICE`、`SINGLE_PRICE_SOURCE`、`NO_PRICE` | 3、3、20 | 超過 1 小時的來源不採用；只有一個來源；沒有有效價格 |
| `UNDERCOLLATERALIZED` | 40 | 準備金 < 供給量 × 掛鉤值（缺口記錄於 `facts`） |
| `THIN_RESERVE_BUFFER` | 5 | 覆蓋率 < 100.5% |
| `LOW_RESERVE_QUALITY` | 10 / 20 | 現金、國庫券、附買回與貨幣市場基金 < 準備金的 80% / 50% |
| `ATTESTATION_STALE` | 10 / 20 | 證明報告超過 35 / 95 天 |
| `NO_ATTESTATION`、`ATTESTATION_UNDATED`、`ATTESTATION_FUTURE_DATED`、`ATTESTATION_INCONSISTENT` | 25、10、10、10 | 缺少、無日期、日期晚於快照，或組成 ≠ 總額（±0.5%） |
| `SUPPLY_SURGE` | 10 / 20 | 時間窗內淨鑄造 ≥ 供給量的 5% / 10% |
| `MINT_CONCENTRATION` | 8 | ≥ 80% 的新供給流向單一帳戶（鑄造量 ≥ 供給量的 1%） |
| `FREEZE_ACTIVITY` | 2 / 5 | 發行者凍結或銷毀（≥ 10 次 → 5） |
| `CONTRACT_PAUSED`、`REDEMPTIONS_PAUSED` | 各 30 | 轉帳或贖回暫停 |

所有金額都是精確的十進位字串（`math/big`）。供給端資料可直接來自 crypto-intel-collector（E4）：`-events` 會合併該代幣的
`stablecoin.supply`、`stablecoin.freeze` 與 `stablecoin.pause` 事件（基本單位依 `decimals` 換算）。

## 安裝

```bash
go install github.com/Jest-Test-Team/web3.0-sec/services/stablecoin-risk/cmd/stablecoin-risk@latest   # 或：ceg stablecoin …
```

## CLI

```bash
stablecoin-risk assess examples/healthy.json                  # 等級 none，exit 0
stablecoin-risk assess -format text examples/stressed.json    # 分數 100/100，severe，exit 3
stablecoin-risk assess -events examples/collector-events.jsonl -fail-on medium examples/healthy.json
#   + 來自 E4 事件的 CONTRACT_PAUSED 與 FREEZE_ACTIVITY -> medium，exit 3
stablecoin-risk serve -addr 0.0.0.0:8096 -api-key "$KEY"      # POST /v1/assess、GET /healthz
```

結束代碼：0 低於 `-fail-on`（預設 `high`）、1 錯誤、2 用法錯誤、3 等級達到 `-fail-on`。

## 快照格式

見 [`examples/stressed.json`](examples/stressed.json)：`asset`、`peg {currency, target}`、`at`、`decimals`、
`prices[] {source, price, at}`、`reserves {total_usd, attested_at, attester, composition[] {type, usd}}`、
`supply[] {chain, circulating}`、`mints[]`、`burns[]` `{account, amount, at}`、`freezes[] {account, action, at}`、`paused` 與
`redemptions_paused`。未知欄位會被拒絕。

## HTTP API

`POST /v1/assess` 接收快照並回傳評估結果。設定 `-api-key` 或 `CEG_STABLECOIN_API_KEYS` 時，需要 `Authorization: Bearer <key>`
或 `X-API-Key`。沒有金鑰時，伺服器拒絕監聽非 loopback 位址。
