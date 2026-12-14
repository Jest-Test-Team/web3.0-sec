[English](README.md) | **繁體中文**

# ceg-evidence

建立**可驗證的區塊鏈證據包**（`ceg-evidence/1`）。這是 ChainEvidence Guard 的產品 N1。

證據包把三種內容分開保存。

| 種類 | 範例 | 強度 |
|---|---|---|
| **可驗證的事實** | 區塊頭；附 Merkle-Patricia 包含證明的交易與收據；來自 `eth_getProof` 的帳戶與儲存狀態；檔案雜湊 | 可離線以密碼學方式對照可信的區塊雜湊檢查 |
| **觀測主張** | 來自情資供應者的風險分數、標籤、制裁命中、資金流向 | 只有來源出處：供應者、方法、請求 ID、回應雜湊、時間 |
| **主張（assertion）** | 「交易 X 轉移了 1 ETH」（事實）、「發送者可能是盜領者」（推論，0.7） | 每項都引用支持它的項目。*事實*只能引用可驗證的項目。 |

證據包摘要是其封存核心之 RFC 8785 正規形式的 SHA-256。簽章（透過 `ceg-signing`）、RFC 3161 時間戳記與雜湊鏈結的監管鏈事件都綁定到這個摘要。

## 功能

- 嚴格解碼的正規 RLP：不接受非最小編碼，巢狀深度有限制。
- 以太坊 Merkle-Patricia trie：
  - 計算根；
  - 產生證明；
  - 驗證包含證明與**排除**證明；
  - 已對照 `ethereum/tests` 的 trie 測試向量測試。
- 支援至 Prague 的所有分叉之區塊頭 RLP。區塊頭雜湊必須等於節點回報的區塊雜湊。
- 依 EIP-2718 編碼收據。交易根與收據根會重建並與區塊頭比對。
- `BundleBuilder` 拒絕不一致的輸入，包括：
  - 區塊頭雜湊不符；
  - 無法重現區塊頭根的清單；
  - 宣稱的餘額或 nonce 與帳戶證明不同；
  - 建立在觀測主張上的事實。
- 匯出 CASE/UCO JSON-LD（`case_uco::export`）。

## 快速開始（10 分鐘）

```rust
use ceg_evidence::build::{BundleBuilder, sign_bundle};
use ceg_evidence::bundle::*;

let mut b = BundleBuilder::new("bundle-1", CaseInfo { case_id: "CASE-1".into(), title: "Drain".into(), examiner: None, organization: None },
    "2026-12-01T00:00:00Z", ToolInfo::this_crate(), "Analyst A");
let blk = b.add_block("ethereum", 1, &block_json, Finality::classify(n, head, safe, fin, now), prov, now)?;
let tx  = b.add_transaction("ethereum", 1, block_hash, &raw_txs, &receipts, tx_hash, prov, now)?;
b.assert("tx included in block", Basis::Fact, 1.0, &[&tx, &blk], None)?;
let mut bundle = b.seal(now)?;
sign_bundle(&mut bundle, &key, "Analyst A", now)?;
```

[`ceg-evidence-verifier`](../evidence-verifier) 中的 `ceg-evidence` CLI 將此包裝成 `collect`、`sign`、`timestamp` 與 `verify` 指令。

## 限制（刻意設計）

- **狀態證明不是包含證明。** 帳戶證明顯示某區塊時的餘額，但完全不說明是哪些交易造成該餘額。
- **鏈下標籤無法在鏈上證明。** 它們以附來源出處的觀測主張保存。
- **證明需要錨定。** 沒有獨立信任的區塊雜湊（多個 RPC 端點、區塊瀏覽器、輕節點）時，證明只能顯示證據包內部一致。
- **最終性以收集節點回報的狀態記錄。**

## 測試

- `cargo test -p ceg-evidence` 以擷取的 anvil fixture 離線執行。
- `CEG_IT=1 cargo test -p ceg-evidence --test anvil`（需要 `make infra-up`）從即時節點重現區塊頭雜湊、交易根與收據根，以及 `eth_getProof`。
