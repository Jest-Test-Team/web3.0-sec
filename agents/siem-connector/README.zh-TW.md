[English](README.md) | **繁體中文**

# 鏈上 SIEM 連接器（H3）

把區塊鏈資安事件轉為傳統 SOC 可以**關聯、分級與處置**的發現。它是建構於 [crypto-intel-collector](../../go/intel-collector)（E4）的
Go 代理程式，屬於 [ChainEvidence Guard](../../README.zh-TW.md)，也可以用 `ceg siem` 執行。

```sh
go install github.com/Jest-Test-Team/web3.0-sec/agents/siem-connector/cmd/siem-connector@latest
siem-connector -demo -format cef      # 腳本模擬的事件：十條規則全部觸發，不需要鏈或 API 金鑰
```

## 偵測規則

| 規則 | 觸發條件 |
|---|---|
| `WalletBalanceAnomaly` | 受監看錢包的餘額下降達 `drop_pct` 以上（90% 以上為 critical）或上升達 `rise_pct`；或某資產在 `window` 內的流出超過 `max_outflow`。 |
| `SuspiciousCounterparty` | 資金流向或來自風險達 `min_level` 以上或受制裁的地址。風險來自收集到的情資事件，或（設定 `lookup` 時）來自 crypto-intel-sdk（受 Credit Guard 保護）。 |
| `UnexpectedTokenApproval` | 無上限授權或 `ApprovalForAll` 給了不在允許清單中的 spender（high）；任何授權給允許清單以外的 spender（medium）；無上限授權給允許清單中的 spender（low）。 |
| `MultisigConfigChanged` | Safe 擁有者被新增或移除、模組被啟用或停用，或 guard 變更。門檻**被調低**為 high；門檻為 1 為 critical。 |
| `ContractUpgradeDetected` | EIP-1967 的 implementation、admin 或 beacon 變更。新目標不在該代理合約的 `expected` 中時為 critical。 |
| `CustodyPolicyViolation` | 託管交易違反以下任一控制：目的地允許清單、單筆上限、每錢包每資產每日上限、最少核准數、**發起人核准自己的交易**，或允許的 UTC 時段。 |
| `StablecoinFreezeEvent` | USDT 或 USDC 的發行者凍結或銷毀資金，或暫停合約。受影響地址是你的地址時為 critical。 |
| `AgentSpendAnomaly` | AI 代理超出預算或付款頻率、付款給從未付過的目的地、金額偏離歷史超過 `zscore` 個標準差，或在時間窗內有 `max_denied` 筆付款被拒（提示注入的訊號）。 |
| `IntelligenceLabelChanged` | 風險標籤被新增或移除（制裁、釣魚、混幣等類別為 high）、風險等級上升，或制裁狀態改變（critical）。 |
| `ChainReorgDetected` | 區塊被替換。孤塊中每筆先前回報過的交易都會被列出，以便重新檢查。 |

`siem-connector -rules` 列出所有規則。所有門檻都在同一個規則包中，見 [`examples/rules.json`](examples/rules.json)。未知的鍵與規則名稱
會被拒絕。滾動時間窗、學到的風險與 Safe 門檻會持久化在 `rules_state` 中。

## 輸出

| `type` | 傳送內容 |
|---|---|
| `jsonl` | 輸出 JSON Lines 到 stdout 或檔案。`format` 為 `json`（原生警示）、`ocsf` 或 `cef`。設定 `include_events` 可一併寫出原始事件。 |
| `syslog` | 透過 UDP、TCP 或 TLS 傳送 RFC 5424 訊息。TCP 使用 RFC 6587 octet-counting 分框。結構化資料 `[ceg@PEN id rule severity chain address tx block]` 帶有關鍵欄位，訊息內容為 CEF 行。 |
| `webhook` | JSON 或 OCSF 批次，附 `X-CEG-Signature: t=…,v1=HMAC-SHA256` 標頭（接收端以 `siem.VerifyWebhook` 檢查）與 `X-CEG-Delivery` ID。5xx 或 429 失敗會以退避重試。 |
| `otlp` | 以 OTLP/HTTP JSON 傳送到 `/v1/logs` 的 OpenTelemetry 日誌。嚴重度對應 `severityNumber`，欄位成為 `blockchain.*` 與 `ceg.*` 屬性。 |
| `opensearch` | OpenSearch 或 Elasticsearch 的 `_bulk` API，以警示 ID 作為 `_id`，讓重送具冪等性。`template` 會安裝索引範本（變動的事實使用 `flat_object`）。 |

每個警示同時也是 **OCSF Detection Finding**（class 2004）。`ceg_web3` 擴充定義了其 `web3` 物件；定義位於 [`integrations/ocsf`](../../integrations/ocsf)。

機密絕不存放在設定檔中。`secret_env`、`password_env` 與 `headers_env` 指定保存機密的環境變數名稱。每個輸出都可設定 `min_severity`。

**傳遞至少一次。** 任何輸出失敗時，規則記憶會回滾，收集器會重播該批次。接收端可依警示 ID 去重。

## 執行
```sh
siem-connector -config examples/connector.json          # 持續收集、偵測與傳遞，直到中斷
siem-connector -config examples/connector.json -once
intel-collector -config c.json -once > events.jsonl
siem-connector -replay events.jsonl -format ocsf        # 對收集到的事件套用規則
```

## SOC 儀表板展示
```sh
docker compose -f deploy/compose/soc-demo.yml up -d --build      # 在儲存庫根目錄執行
open http://127.0.0.1:3000   # Grafana 儀表板「Web3 SOC: ChainEvidence Guard」（以 CEG_GRAFANA_PORT 更改埠）
```
展示代理每分鐘重播一次腳本事件，並送到三個地方：
- OpenSearch，作為 OCSF 文件加上原始事件；
- OpenTelemetry collector，作為 OTLP 日誌；
- stdout，作為 CEF。

Grafana 顯示依嚴重度的發現時間序列、各規則的發現數、最新發現，以及依種類分組的收集事件。此堆疊僅供展示：OpenSearch 的安全功能
已關閉，所有埠都綁定 localhost。正式部署請使用 `infro/` 的 `--profile soc`。

## 測試
`go test ./...` 涵蓋：
- 每條規則的門檻與嚴重度；
- CEF、syslog 與 OCSF 的跳脫，以及 OTLP 格式；
- 真實的 UDP 與 TCP syslog 接收端；
- webhook 簽署與重試；
- OTLP，以及含項目錯誤與範本的 OpenSearch bulk 請求；
- 管線輸出失敗時的回滾；
- CLI。

展示測試會檢查十條規則全部觸發，且輸出可重現。

授權：Apache-2.0。
