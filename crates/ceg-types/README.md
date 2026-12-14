**English** | [繁體中文](README.zh-TW.md)

# ceg-types

Shared data types for ChainEvidence Guard. These Rust types are the source of truth for the JSON
Schemas in `schemas/`, from which TypeScript and Go types are generated.

```sh
cargo run -p ceg-types --bin ceg-gen-schemas -- schemas/
```
