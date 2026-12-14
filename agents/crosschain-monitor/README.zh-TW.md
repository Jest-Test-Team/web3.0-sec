[English](README.md) | **繁體中文**

# crosschain-monitor（H6：跨鏈風險監控）

對帳每筆跨鏈橋轉移的兩段：**鎖定 → 鑄造**與**銷毀 → 釋放**。兩段以 `transfer_id`（訊息 ID 或 nonce）跨鏈配對。監控器會針對
造成多數跨鏈橋損失的失效模式發出警示。

| 規則 | 嚴重度 | 意義 |
|---|---|---|
| `UNBACKED_MINT`／`UNBACKED_RELEASE` | critical | 超過 SLA 仍沒有來源段的目的段（在 `check` 中：到輸入結束時） |
| `REPLAYED_MESSAGE` | critical | 同一筆轉移在目的鏈執行兩次 |
| `AMOUNT_INFLATED` | critical | 目的金額高於來源金額 |
| `SUPPLY_INVARIANT` | critical | 某跨鏈橋與代幣的 已鑄造 − 已銷毀 > 已鎖定 − 已釋放（每次違反回報一次） |
| `ACTIVITY_WHILE_PAUSED` | critical | 跨鏈橋暫停期間仍有鑄造或釋放 |
| `LEG_KIND_MISMATCH`、`TOKEN_MISMATCH` | critical | 以釋放完成了鎖定，或代幣不同 |
| `VALIDATOR_SET_CHANGED` | high；若門檻下降或未達多數則為 critical | 守護者／驗證者集合或門檻變更 |
| `RECIPIENT_MISMATCH`、`CHAIN_MISMATCH` | high | 付給了別人，或在其他鏈上 |
| `BRIDGE_PAUSED`、`DUPLICATE_SOURCE_EVENT` | high | 暫停；來源端重複使用轉移 ID |
| `AMOUNT_SHORTFALL` | medium | 目的端收到的金額少於來源超過 `fee_tolerance`（預設 1%） |
| `STUCK_TRANSFER` | medium | 超過 SLA（預設 30 分鐘）仍沒有目的段的來源段 |
| `LARGE_TRANSFER` | medium | 達到或超過各代幣的 `large_transfer` 上限 |

金額為精確的十進位數。亂序抵達的兩段會在第二段抵達時對帳，`check` 會依事件時間排序輸入。

## 安裝

```bash
go install github.com/Jest-Test-Team/web3.0-sec/agents/crosschain-monitor/cmd/crosschain-monitor@latest   # 或：ceg crosschain …
```

## CLI

```bash
# 批次對帳完整的事件檔（警示以 JSON lines 輸出到 stdout）
crosschain-monitor check -config examples/config.json examples/bridge-events.jsonl
# stderr：14 events, 8 alerts map[critical:5 high:1 medium:2]   -> exit 3

# 即時：對每個設定的合約輪詢 eth_getLogs（等待 `confirmations` 個區塊後）
crosschain-monitor sources -config examples/config.json     # 印出每個來源的 topic0
crosschain-monitor watch -config examples/config.json -webhook https://soc.example/hooks/bridge
# 或從其他管線輸入正規化事件：
some-indexer | crosschain-monitor watch -config examples/config.json -stdin
```

結束代碼：0 正常、1 錯誤、2 用法錯誤、3（`check`）有達到 `-fail-on`（預設 `high`）的警示。

## 事件格式（`check`、`watch -stdin`）

```json
{"bridge":"examplebridge","kind":"lock","transfer_id":"t1","src_chain":"ethereum","dst_chain":"arbitrum",
 "chain":"ethereum","token":"USDC","amount":"100","from":"0x…","to":"0x…","tx_hash":"0x…","time":"2026-12-01T10:00:00Z"}
```

`kind` 為 `lock`、`mint`、`burn`、`release`、`validator_change`（附 `threshold`、`old_threshold` 與 `validators`）、`pause` 或 `unpause`。

## 來源（`watch`）

每個來源把一個合約事件對應到跨鏈橋事件。事件簽章會被解析並計算其 topic0（keccak-256）。靜態 ABI 型別（address、bool、uintN、
intN、bytesN）的 indexed 與 data 參數會被解碼，`amount` 依 `decimals` 換算。見 [`examples/config.json`](examples/config.json)：

```json
{"name":"eth-lock","chain":"ethereum","rpc":"http://127.0.0.1:8545","bridge":"examplebridge",
 "contract":"0x…","kind":"lock","token":"USDC","decimals":6,"dst_chain":"arbitrum",
 "event":"Locked(bytes32 indexed id, address indexed from, address to, uint256 amount)",
 "fields":{"transfer_id":"id","from":"from","to":"to","amount":"amount"}}
```
