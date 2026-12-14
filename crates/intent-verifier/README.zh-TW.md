[English](README.md) | **繁體中文**

# ceg-intent：交易意圖驗證器

`ceg-intent` 檢查錢包即將簽署的內容是否就是使用者的本意。這是 ChainEvidence Guard 的產品 H2。

你提供使用者的**意圖**（例如「送 100 USDC 給 Bob」）與確切的 **payload**（交易或 EIP-712 typed data），它會回傳 `approved`、`review`
或 `rejected`，並附機器可讀的原因代碼。核准接著可以被簽署並**綁定到 payload 雜湊**，因此審查後被替換的 payload 在簽署時會被拒絕。

| 功能 | 模組 |
|---|---|
| EIP-712 驗證、`encodeType`、`hashStruct`、簽署摘要（已以規格測試向量測試） | `eip712` |
| ERC-7730 清晰簽署渲染（`tokenAmount`、`addressName`、`date`、`enum`…）、隱藏參數偵測、描述檔 lint、骨架產生 | `erc7730` |
| 有界限的 ABI calldata 解碼，支援巢狀的 Safe `execTransaction` 與 `multicall` | `abi` |
| 代理合約解析：EIP-1967（impl/admin/beacon）、EIP-1822、OZ 舊版、EIP-1167 clone、EIP-7702 委派、Safe | `proxy` |
| 透過 `eth_simulateV1`（traceTransfers）模擬，以 `debug_traceCall` callTracer 為備援；資產變化、授權、特權效果 | `simulate` |
| 意圖與 payload 比對 | `intent` |
| 綁定 payload 與意圖雜湊的已簽署核准紀錄（`ceg-signing`） | `binding` |

函式庫本身不做任何 I/O。代理合約解析是一個狀態機：它回傳所需的 JSON-RPC 呼叫，由宿主執行。這讓同一個核心能原生執行，也能在 Go
（`go/intent`，透過 wazero）與 Node（npm 上的 `ceg-intent`）中執行。`rpc` feature（預設開啟，CLI 使用）加入一個小型阻塞式 JSON-RPC 用戶端。

## 快速開始（10 分鐘）

```bash
cargo install ceg-intent        # 或：cargo run -p ceg-intent --
ceg-intent verify go/intent/examples/transfer-request.json --descriptor crates/intent-verifier/testdata/erc20-descriptor.json
ceg-intent verify go/intent/examples/permit-phishing-request.json   # exit 3：PERMIT_SIGNATURE、UNLIMITED_APPROVAL
ceg-intent verify request.json --rpc http://127.0.0.1:8545          # 也會解析代理合約並模擬
ceg-intent lint my-descriptor.json --strict
ceg-intent approve request.json --key approver.json --ttl 300 -o approval.json
ceg-intent check --approval approval.json --payload payload.json --trust approver.pub.json
```

`verify` 的結束代碼：`0` 核准、`2` 需審查、`3` 拒絕、`4` 錯誤。

```rust
use ceg_intent::{verify, Request, Decision};
let req: Request = serde_json::from_value(serde_json::json!({
    "intent": {"action": "transfer", "chain_id": 1, "token": usdc, "decimals": 6, "amount": "100", "recipient": bob},
    "payload": {"tx": {"chainId": 1, "to": usdc, "data": calldata}}
}))?;
let verdict = verify(&req)?;
assert_eq!(verdict.decision, Decision::Approved);
```

## 意圖動作與原因代碼

意圖的 `action` 為以下之一：
- `transfer`（代幣，或 `"native"`）
- `approve`
- `revoke`
- `swap`（`max_spend`／`min_receive`）
- `contract_call`（`contract`、`function`、`expected_implementation`）
- `sign_typed`（`primary_type`）

| 嚴重度 | 代碼 |
|---|---|
| reject | `CHAIN_MISMATCH`、`SIGNER_MISMATCH`、`ACTION_MISMATCH`、`TOKEN_MISMATCH`、`RECIPIENT_MISMATCH`、`AMOUNT_MISMATCH`、`AMOUNT_EXCEEDS_INTENT`、`SPENDER_MISMATCH`、`UNLIMITED_APPROVAL`、`SET_APPROVAL_FOR_ALL`、`TARGET_MISMATCH`、`FUNCTION_MISMATCH`、`UNEXPECTED_NATIVE_VALUE`、`DELEGATECALL`、`PRIVILEGED_CALL`、`EIP7702_DELEGATION`、`IMPLEMENTATION_MISMATCH`、`PERMIT_SIGNATURE`、`TRANSFER_AUTHORIZATION`、`PRIMARY_TYPE_MISMATCH`、`DOMAIN_MISMATCH`、`VALIDITY_TOO_LONG`、`SIMULATION_REVERTED`、`PRIVILEGED_EFFECT`、`UNEXPECTED_OUTFLOW`、`OUTFLOW_EXCEEDS_INTENT`、`RECIPIENT_UNDERPAID`、`RECEIVE_BELOW_MINIMUM`、`UNEXPECTED_APPROVAL` |
| review | `UNDECODED_CALLDATA`、`NO_CLEAR_SIGNING`、`HIDDEN_PARAMETERS`、`UPGRADEABLE_TARGET`、`EMBEDDED_APPROVAL`、`NOT_SIMULATED`、`CHAIN_UNSPECIFIED`、`DOMAIN_NO_CHAIN`、`DOMAIN_NO_CONTRACT`、`RECIPIENT_UNSPECIFIED` |

EIP-3009 的 `TransferWithAuthorization`／`ReceiveWithAuthorization`（x402「exact」EVM 付款所用的簽章）會像轉帳一樣檢查：收款人必須等於
`recipient`，金額必須等於 `amount` 或不超過 `max_spend`，`validBefore` 必須符合 `max_validity_secs`。在其他任何意圖下，這類簽章都會以
`TRANSFER_AUTHORIZATION` 拒絕。

`require_clear_signing: true` 會把清晰簽署相關的審查代碼變成拒絕。

只有在核准者確認了每個審查代碼（`--ack CODE`）時，才能為 `review` 判定建立核准紀錄；`rejected` 判定永遠無法綁定。

## 限制

- 模擬顯示的是**在模擬區塊上**發生的事。被打包前狀態可能改變，請搭配滑價界限（`min_receive`）與短效期的核准。
- ERC-7730 渲染的可信度取決於描述檔。請從你信任的來源（例如經過審核的登錄處）載入描述檔，而不是從要求簽章的 dapp 載入。
- 地址名稱來自你的 `registry.address_book`，絕不來自鏈上中繼資料。

## 測試

- `cargo test -p ceg-intent` 涵蓋 EIP-712 規格測試向量、解碼邊界案例，以及攻擊情境：收款人替換、無上限授權、permit 釣魚、Safe
  delegatecall、被模擬抓到的隱藏盜領，以及綁定竄改。
- `CEG_IT=1 cargo test -p ceg-intent --test anvil` 執行 anvil 測試：透過 `anvil_setCode`／`anvil_setStorageAt` 建立的代理合約解析，
  以及原生轉帳與 revert 的模擬。
