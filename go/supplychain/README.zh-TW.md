[English](README.md) | **繁體中文**

# supplychain：Go 版智慧合約供應鏈掃描器（H7）

這是 [`ceg-supply-chain`](../../crates/supply-chain-scanner) 的 Go SDK 與 CLI。由 Go 走訪專案（不跟隨符號連結、不進入 vendor
目錄，並有大小限制），再由以 WASM 內嵌的 Rust 核心進行分析。

```sh
go install github.com/Jest-Test-Team/web3.0-sec/go/supplychain/cmd/supplychain@latest
supplychain scan -format text ./my-foundry-project            # 或：ceg supplychain scan …
supplychain scan -advisories osv.json -format sarif -o out.sarif -fail-on medium .
```

```go
s, _ := supplychain.New(ctx)
files, _ := supplychain.ReadProject("./contracts")
rep, _ := s.ScanFiles(ctx, files, nil)
fmt.Println(rep.MaxSeverity(), len(rep.Findings))
```

結束代碼：`0` 乾淨（低於 `-fail-on`，預設 `high`）、`1` 錯誤、`2` 用法錯誤、`3` 有發現。
