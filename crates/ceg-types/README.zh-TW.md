[English](README.md) | **繁體中文**

# ceg-types

ChainEvidence Guard 的共用資料型別。這些 Rust 型別是 `schemas/` 中 JSON Schema 的唯一來源，TypeScript 與 Go 型別再由這些
Schema 產生。

```sh
cargo run -p ceg-types --bin ceg-gen-schemas -- schemas/
```
