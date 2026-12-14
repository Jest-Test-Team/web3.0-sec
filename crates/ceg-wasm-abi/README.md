**English** | [繁體中文](README.zh-TW.md)

# ceg-wasm-abi

The one ABI every ChainEvidence Guard WebAssembly module exposes, so the same `.wasm` runs in Node
(plain `WebAssembly.instantiate`, zero npm dependencies) and in Go (wazero, no cgo).

| Export | Signature | Meaning |
|---|---|---|
| `ceg_alloc` | `(len: u32) -> u32` | Allocate `len` bytes in guest memory |
| `ceg_free` | `(ptr: u32, len: u32)` | Free a buffer returned by `ceg_alloc` or `ceg_call` |
| `ceg_call` | `(op_ptr, op_len, in_ptr, in_len: u32) -> u64` | Run operation `op` on UTF-8 JSON input; returns `(ptr << 32) \| len` of the JSON response |

The response is always `{"ok": <value>}` or `{"err": {"code": "...", "message": "..."}}`.
Built-in ops: `abi.version`, `abi.ops`.
