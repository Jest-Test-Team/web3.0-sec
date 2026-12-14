**English** | [繁體中文](README.zh-TW.md)

# supplychain: smart contract supply chain scanner for Go (H7)

This is the Go SDK and CLI for [`ceg-supply-chain`](../../crates/supply-chain-scanner). Go walks the project
(without following symlinks or descending into vendored directories, and with size limits), and the Rust core,
embedded as WASM, does the analysis.

```sh
go install github.com/Jest-Test-Team/web3.0-sec/go/supplychain/cmd/supplychain@latest
supplychain scan -format text ./my-foundry-project            # or: ceg supplychain scan …
supplychain scan -advisories osv.json -format sarif -o out.sarif -fail-on medium .
```

```go
s, _ := supplychain.New(ctx)
files, _ := supplychain.ReadProject("./contracts")
rep, _ := s.ScanFiles(ctx, files, nil)
fmt.Println(rep.MaxSeverity(), len(rep.Findings))
```

Exit codes: `0` clean (below `-fail-on`, default `high`), `1` error, `2` usage, `3` findings.
