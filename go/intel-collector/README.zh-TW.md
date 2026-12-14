[English](README.md) | **繁體中文**

# crypto-intel-collector（E4）

給 SIEM、SOAR 與 SOC 管線使用的 Go 函式庫與代理程式。它輪詢加密情資供應者與 EVM 鏈，並把觀察到的內容轉為**單一正規化事件串流**
（`ceg.event/1`，JSON Lines）。

它是 [ChainEvidence Guard](../../README.zh-TW.md) 的一部分，也可以單獨使用：

```sh
go install github.com/Jest-Test-Team/web3.0-sec/go/intel-collector/cmd/intel-collector@latest
```

在 monorepo 中，同一個代理程式以 `ceg collect` 執行。偵測規則與 SIEM 輸出格式（OCSF、CEF、syslog、OpenTelemetry、webhook）位於建構在
本套件上的[鏈上 SIEM 連接器](../../agents/siem-connector)。

## 來源

**情資**（`IntelSource`）
- 透過 [crypto-intel-sdk](../intel-sdk) 執行風險分數、標籤、制裁與資金流向查詢。供應者可以是 mock、OFAC SDN 名單、BCS（非官方）、
  EVM、Esplora、TronGrid 或任何 CEG API。
- 只在答案**改變**時發出事件：風險等級或分數、新增或移除標籤，或制裁命中。第一次觀測會標記 `initial`。
- 資金流向的邊成為 `transfer` 事件，並依交易去重。
- 每次呼叫都經過 SDK 的 API Credit Guard。預算用完時，該輪會停止而不是超支。

**EVM JSON-RPC**（`EVMSource`）
- 檢查每個新區塊的父雜湊，並保留近期區塊雜湊的時間窗。區塊被替換時，會發出 **`chain.reorg`**，列出深度、分叉區塊，以及先前從孤塊
  發出的事件，再重新讀取新分支。
- 進出受監看錢包的 ERC-20 與 ERC-721 `Transfer` 事件，並從合約讀取 symbol 與 decimals。
- `Approval` 與 `ApprovalForAll`，標記無上限授權（≥ 2^128）與撤銷。
- EIP-1967 代理合約事件：`Upgraded`、`AdminChanged` 與 `BeaconUpgraded`。
- Safe 的擁有者、門檻、模組與 guard 變更，涵蓋 Safe 1.3（非 indexed）與 Safe 1.4（indexed）參數。
- 穩定幣發行者動作：
  - 凍結：USDT `AddedBlackList`、`RemovedBlackList` 與 `DestroyedBlackFunds`；USDC `Blacklisted` 與 `UnBlacklisted`；
  - 暫停：`Pause` 與 `Unpause`；
  - 供給變化：`Issue`、`Redeem`、`Mint` 與 `Burn`。
- 受監看錢包的原生餘額：新餘額、前一次餘額與變化量。
- 選用的 `confirmations` 設定，以及每次輪詢的 `max_blocks`。

**JSONL 匯入**（`IngestSource`）持續讀取其他系統寫入的檔案，例如託管平台（`custody.tx`）或代理支付防火牆（`agent.spend`）。
- 每行可以是完整事件，或只是其 payload。
- 來源會記錄位元組 offset 的檢查點，並偵測日誌輪替。
- 不完整的最後一行會在下次輪詢時重新讀取；無效的行會被計數並略過。

## 傳遞保證
- **穩定 ID：** 事件 ID 為 `sha256(source, kind, key)`，因此同一筆日誌被看到兩次時 ID 相同。
- **去重：** 收集器會記住近期發出的 ID 並丟棄重複項目。
- **原子性狀態：** 每輪的游標與已見 ID 只在 sink 接受該批次後才存入狀態檔（權限 0600）。若 sink 失敗，游標會回滾，下一輪會再產生
  相同的事件。重新啟動後會無缺漏、無重複地繼續。

## 事件格式
每個事件都有信封欄位：`spec_version`、`id`、`kind`、`time`、`observed_at`、`source`、`chain`、`subject`、`tags`、`block`、`tx_hash`、
`log_index` 與 `provenance`。各種類專屬的 payload 放在 `data`。

- JSON Schema 為 [`schemas/events/chain-event.schema.json`](../../schemas/events/chain-event.schema.json)。
- `intel-collector -kinds` 列出所有種類。
- `intel-collector -validate events.jsonl` 檢查檔案，拒絕未知欄位與缺少的必要欄位。

## 快速開始（不需 API 金鑰、不需節點）
```sh
cd go/intel-collector/examples
go run ../cmd/intel-collector -config mock-only.json -once          # 模擬情資
go run ../cmd/intel-collector -config mock-only.json -once | go run ../cmd/intel-collector -validate -
```
要連接區塊鏈，請在儲存庫根目錄執行 `make infra-up` 啟動本機 anvil，然後：
```sh
CEG_EVM_RPC_URL=http://127.0.0.1:8545 go run ../cmd/intel-collector -config collector.json
```
RPC URL 從 `rpc_url_env` 指定的環境變數讀取，讓 API 金鑰不出現在設定檔中。供應者憑證使用 SDK 的變數（`BCS_API_KEY`、`OFAC_SDN_PATH`…）。

## 函式庫
```go
src := &collector.EVMSource{RPC: &evm.RPC{URL: url}, Watch: []collector.Watch{{Address: "0x…", Tags: []string{"treasury"}}},
	Stablecoins: []collector.Stablecoin{collector.USDTEthereum, collector.USDCEthereum}}
c := &collector.Collector{Sources: []collector.Source{src}, Sink: mySink, State: collector.NewState(0)}
events, err := c.Once(ctx) // 或 c.Run(ctx)
```
`collector/evmtest` 是記憶體中的 EVM JSON-RPC 鏈，可以挖出帶日誌的區塊並重組鏈頭，適用於測試與展示。

## 測試
- `go test ./...` 執行單元測試：解碼、鏈重組、確認數、sink 重播、狀態持久化、額度預算、匯入輪替與 CLI。
- `make infra-up && CEG_IT=1 go test -tags integration ./...` 以 `evm_snapshot` 與 `evm_revert` 重現真實的 anvil 鏈重組。

授權：Apache-2.0。
