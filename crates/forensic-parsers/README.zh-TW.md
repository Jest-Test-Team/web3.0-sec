[English](README.md) | **繁體中文**

# ceg-forensic（N7：鑑識解析器安全）

這是一組強化的解析器，處理鑑識與合規工具從不受信任來源讀取的二進位格式：**RLP**、**EVM 交易**（legacy、EIP-2930、EIP-1559、
包含網路格式的 EIP-4844、EIP-7702）、**Solidity ABI calldata** 與**比特幣交易**（legacy 與 SegWit）。

遇到精心構造的輸入就當機或默默「修正」的證據管線會遺失證據。這些解析器的設計讓上述情況不可能發生：

- **不會 panic。** crate 設定 `#![forbid(unsafe_code)]`，並在測試以外禁止 `indexing_slicing`、`unwrap`、`expect` 與 `panic`；
  每次讀取都有邊界檢查。
- **工作量有界。** 限制涵蓋輸入大小（預設 1 MiB，硬上限 64 MiB）、巢狀深度（32）與項目數（100 000）。長度會在*任何配置之前*
  先與剩餘位元組比對，ABI 解碼也有全域預算，因此別名化的 offset 無法讓輸出爆量。
- **嚴格的正規解碼。** 解析器會拒絕：非最小的 RLP 長度、被包成字串的單一位元組、整數前導零、非最小的比特幣 CompactSize、
  多餘的尾端位元組、重複的比特幣輸入（CVE-2018-17144）、超過 2100 萬 BTC 的輸出總和、沒有 witness 資料的 SegWit 標記，以及
  address、bool、小整數與 `bytesN` 中不乾淨的 ABI 填充。
- **提供發現，而不只是錯誤。** 有效但可疑的輸入會帶有警告：high-S 簽章（可延展）、沒有重放保護（EIP-155 之前）、合約建立、
  在任何鏈上都有效的 EIP-7702 授權、多餘的尾端 calldata、ABI 字串中的不可見或雙向文字控制字元、多個 OP_RETURN 輸出等。
- **穩定的錯誤代碼**（`NON_CANONICAL_LENGTH`、`TRUNCATED`、`SELECTOR_MISMATCH`…）並附位元組 offset，讓拒絕結果可以在報告中引用。

## CLI

```sh
cargo install ceg-forensic          # 執行檔：ceg-parse
ceg-parse rlp 0xc88363617483646f67
ceg-parse evm-tx 0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83
ceg-parse abi --sig 'transfer(address,uint256)' 0xa9059cbb000000000000000000000000111111111111111111111111111111111111111100000000000000000000000000000000000000000000000000000000000003e8
ceg-parse btc-tx --network mainnet @tx.hex
ceg-parse rlp b80100                 # 拒絕：NON_CANONICAL_LENGTH，exit 1
```

輸入可以是十六進位（`0x` 可省略）、`@file`（十六進位文字，或搭配 `--raw` 的原始位元組），或以 `-` 表示 stdin。可用
`--max-input`、`--max-depth`、`--max-items` 設定限制。輸出為 JSON。結束代碼：`0` 已解析、`1` 已拒絕（錯誤 JSON 輸出到 stdout）、`2` 用法錯誤。

同一組解析器也可從 Go 以 [`go/forensic`](../../go/forensic) 使用，或以 `ceg parse rlp|evm-tx|abi|btc-tx` 使用（`ceg-wasm` 的
WASM feature `forensic`）。

## 函式庫

```rust
use ceg_forensic::{Limits, evm_tx, abi, btc, rlp};
let tx = evm_tx::parse(&raw, &Limits::default())?;          // serde_json::Value
let call = abi::decode("transfer(address,uint256)", &data, &Limits::default())?;
let btc = btc::parse(&raw, &Limits::default(), &btc::MAINNET)?;
```

## 測試與模糊測試

```sh
cargo test -p ceg-forensic                     # 已知測試向量 + 每個解析器 20 000 個隨機輸入案例
cd crates/forensic-parsers/fuzz && cargo +nightly fuzz run evm_tx -- -max_total_time=300
```

模糊測試目標為 `rlp`、`evm_tx`、`abi` 與 `btc_tx`；`cargo-fuzz` 需要 nightly 工具鏈。已知測試向量包括 EIP-155 範例交易、比特幣
區塊 170（`f4184fc5…9e16`），以及 BIP 173 與 BIP 350 的地址。
