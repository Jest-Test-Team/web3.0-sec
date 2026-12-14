[English](README.md) | **繁體中文**

# signing（Go）：可因應後量子時代的簽章

這是 ChainEvidence Guard 密碼敏捷簽章（N6）的 Go SDK，支援：
- **ML-DSA-65**（FIPS 204）；
- **ML-DSA-65 + Ed25519 複合簽章**；
- Ed25519 與 ECDSA P-256。

它也提供領域區隔的簽章、信任政策、從傳統演算法到後量子的分階段遷移，以及簽署的檔案清單。Rust 核心以內嵌 WASM 透過 wazero
執行，因此不需要 cgo，簽章與 Rust crate 及 npm 套件逐位元組相同。

已測試的互通性：
- ML-DSA-65 金鑰與確定性簽章與 Go 自身的 `crypto/mldsa`（Go 1.27+）相同。
- Ed25519 簽章可用 `crypto/ed25519` 驗證。
- 以 Rust `ceg-sign` 簽署的清單可在此驗證。

## 10 分鐘快速開始

```sh
go run github.com/Jest-Test-Team/web3.0-sec/go/ceg@latest sign keygen -out pq.key.json
ceg sign pubkey pq.key.json > pq.pub.json
ceg sign manifest-sign -subject "agent v1.2.0" -key pq.key.json -out release.manifest.json ./release
ceg sign manifest-verify -manifest release.manifest.json -trust pq.pub.json -stage post-quantum ./release
```

```go
s, _ := signing.New(ctx)
defer s.Close(ctx)
key, _ := s.Keygen(ctx, signing.MlDsa65Ed25519)
sig, _ := s.SignJSON(ctx, key, "evidence-bundle", bundle)
trust, _ := signing.NewTrustStore(key.PublicOnly())
hybrid, _ := s.StagePolicy(ctx, signing.StageHybrid)
data, _ := os.ReadFile("app.tar.gz")
rel, _ := s.Sign(ctx, key, "release", data)
report, _ := s.Verify(ctx, trust, "release", data, []signing.Signature{rel}, hybrid)
```

授權：Apache-2.0
