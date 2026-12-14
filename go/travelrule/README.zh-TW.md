[English](README.md) | **繁體中文**

# travelrule：Go 版旅行規則政策引擎

這是 ChainEvidence Guard 旅行規則政策引擎（H8）的 Go SDK、HTTP 決策服務與 CLI。規則在 Rust 核心（`crates/policy-engine`）中執行，
核心編譯為 WASM、內嵌並透過 wazero 執行。也就是說：只有一套實作、不需要 cgo，而且 Rust、Go 與服務之間的決策逐位元組相同。

提供：
- IVMS101 驗證與遮罩；
- 司法管轄區門檻與資料要求；
- 非託管錢包與 sunrise 處理；
- 交易前的 `allow`／`review`／`hold`／`reject` 決策；
- 版本化、可簽署的政策包，支援 lint、diff 與依日期選擇；
- 不含個資、雜湊鏈結、可簽署的 JSONL 稽核日誌。

> **非法律意見。** 內建的基準政策僅供示意，用於正式環境前請與法律顧問審閱。

## 10 分鐘快速開始

```sh
go install github.com/Jest-Test-Team/web3.0-sec/go/travelrule/cmd/travelrule@latest

travelrule validate -complete -today 2026-12-10 examples/ivms101-complete.json
travelrule decide examples/transfer-eu-hosted.json            # ALLOW，exit 0
travelrule decide examples/transfer-unhosted-unverified.json  # HOLD，exit 3
travelrule decide -audit audit.jsonl examples/transfer-sanctioned.json   # REJECT，exit 4
travelrule audit-verify audit.jsonl
```

以上指令都可改用 `ceg travelrule …`。

## 服務

```sh
export CEG_TRAVELRULE_TOKENS="$(openssl rand -hex 24)"
travelrule serve -config examples/service.json
curl -s -H "Authorization: Bearer $CEG_TRAVELRULE_TOKENS" \
  --data-binary @examples/transfer-eu-hosted.json http://127.0.0.1:8088/v1/decide
```

| 端點 | |
|---|---|
| `POST /v1/decide` | 選出在 `at` 時生效的政策、做出決策並附加到稽核日誌。沒有生效中的政策時回傳 `409`。 |
| `POST /v1/ivms101/validate` | `{"payload": …, "options": {…}}` |
| `POST /v1/ivms101/redact` | 將每個字串雜湊 |
| `GET /v1/policy?at=…`、`GET /v1/policies` | 生效中的政策，以及所有已載入的政策 |
| `POST /v1/policies/reload` | 原子性重新載入；發生任何錯誤時保留舊的政策集合。 |
| `GET /v1/audit?from=N`、`GET /v1/audit/verify` | 稽核軌跡 |
| `GET /healthz` | |

安全預設：
- Bearer token 只來自 `tokens_env` 指定的環境變數。
- 沒有 token 時，服務拒絕任何非 loopback 的監聽位址。
- 設定 `policy_trust` 後，每個政策都必須帶有這些金鑰的有效簽章；未簽署或遭竄改的政策包在載入時就會被拒絕。
- 絕不記錄請求內容。
- 啟動時，服務會拒絕鏈結已損壞的稽核日誌。

## SDK

```go
e, _ := travelrule.New(ctx)
defer e.Close(ctx)
policy, _ := e.Baseline(ctx)
d, err := e.Decide(ctx, policy, travelrule.Transfer{ /* … */ }, nil)
if d.Decision != travelrule.Allow { /* 停止提領 */ }
```

## 測試

`go test -race ./...` 執行單元測試；`go test -tags integration ./service/` 另外加入透過真實 TCP socket 提供服務的測試。

授權：Apache-2.0
