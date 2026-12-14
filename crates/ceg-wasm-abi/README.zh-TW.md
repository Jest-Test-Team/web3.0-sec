[English](README.md) | **繁體中文**

# ceg-wasm-abi

所有 ChainEvidence Guard WebAssembly 模組共同提供的單一 ABI，讓同一個 `.wasm` 能在 Node（純 `WebAssembly.instantiate`，零 npm
相依）與 Go（wazero，不需 cgo）中執行。

| 匯出 | 簽章 | 意義 |
|---|---|---|
| `ceg_alloc` | `(len: u32) -> u32` | 在 guest 記憶體中配置 `len` 位元組 |
| `ceg_free` | `(ptr: u32, len: u32)` | 釋放 `ceg_alloc` 或 `ceg_call` 回傳的緩衝區 |
| `ceg_call` | `(op_ptr, op_len, in_ptr, in_len: u32) -> u64` | 以 UTF-8 JSON 輸入執行操作 `op`；回傳 JSON 回應的 `(ptr << 32) \| len` |

回應一律為 `{"ok": <值>}` 或 `{"err": {"code": "...", "message": "..."}}`。
內建操作：`abi.version`、`abi.ops`。
