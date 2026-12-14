[English](README.md) | **繁體中文**

# temporal-intel（N4：時態情資引擎）

地址標籤的雙時態儲存。每筆紀錄都有**有效時間**（`valid_from` 到 `valid_to`，標籤為真的期間）與**交易時間**（`recorded_at`，
本系統得知的時間）。「截至 T」的查詢只回傳**在 T 時有效且在 T 之前已記錄**的標籤。因此調查與回測永遠看不到當時尚未得知的資訊，
不會有前視偏差。

- 紀錄只能附加。更正就是以相同的鍵（chain、address、source、name、valid_from）加上較晚的 `recorded_at` 新增一筆紀錄；
  `"retracted": true` 的紀錄會撤回標籤。
- HTTP API 一律以伺服器時間蓋上 `recorded_at`，任何人都無法透過它改寫歷史。歷史匯入要經由 `ingest -backfill`，且每筆匯入的紀錄
  都會標記 `backfilled`。
- 預設以 JSONL 檔案儲存，或以 `-postgres DSN` 使用 Postgres。
- 區塊鏈調查 MCP（H5）透過 `CEG_TEMPORAL_URL` 以它提供 `labels_as_of`。

## 安裝

```bash
go install github.com/Jest-Test-Team/web3.0-sec/services/temporal-intel/cmd/temporal-intel@latest
# 或使用整合式 CLI：ceg temporal …
```

## CLI

```bash
temporal-intel ingest -backfill examples/labels.jsonl          # 歷史匯入
temporal-intel query -as-of 2026-04-01T00:00:00Z ethereum 0x000000000000000000000000000000000000aaaa
#   -> 沒有 mixer-deposit 標籤：它自 2026-03-01 起有效，但 2026-05-10 才被記錄
temporal-intel query -as-of 2026-04-01T00:00:00Z -known-at 2026-06-01T00:00:00Z ethereum 0x…aaaa
#   -> 事後回顧查詢：包含 mixer-deposit
temporal-intel history ethereum 0x…aaaa                        # 所有紀錄
temporal-intel snapshot -chain ethereum examples/addresses.txt # 記錄今天的 E1 標籤（CEG_INTEL_PROVIDERS）
temporal-intel serve -addr 0.0.0.0:8095 -read-key "$READ" -write-key "$WRITE"
```

| 旗標／環境變數 | 意義 |
|---|---|
| `-store`／`CEG_TEMPORAL_STORE` | JSONL 儲存檔（預設 `temporal-labels.jsonl`） |
| `-postgres`／`CEG_TEMPORAL_DATABASE_URL` | Postgres DSN；會建立資料表 `ceg_temporal_labels` |
| `-read-key`、`-write-key`／`CEG_TEMPORAL_READ_KEYS`、`CEG_TEMPORAL_WRITE_KEYS` | API 金鑰（環境變數以逗號分隔）。沒有金鑰時，伺服器拒絕監聽 loopback 以外的位址。 |

結束代碼：0 成功、1 錯誤、2 用法錯誤。

## HTTP API

| 方法 | 路徑 | 說明 |
|---|---|---|
| GET | `/healthz` | 存活檢查 |
| GET | `/v1/labels/{chain}/{address}?as_of=T[&known_at=T]` | T 為 RFC 3339 或 Unix 秒數。回傳 `{subject, as_of, known_at, labels[], source}` |
| GET | `/v1/labels/{chain}/{address}/history` | 所有紀錄 |
| POST | `/v1/labels` | 紀錄的 JSON 陣列；需要寫入金鑰 |

驗證使用 `Authorization: Bearer <key>` 或 `X-API-Key`。金鑰以 SHA-256 雜湊進行常數時間比對。

## 紀錄格式

```json
{"chain":"ethereum","address":"0x…","name":"mixer-deposit","category":"mixer","entity":"…",
 "source":"analyst","valid_from":"2026-03-01T00:00:00Z","valid_to":null,"recorded_at":"…","retracted":false}
```
