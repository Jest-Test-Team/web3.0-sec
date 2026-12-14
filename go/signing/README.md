**English** | [繁體中文](README.zh-TW.md)

# signing (Go): post-quantum-ready signing

This is the Go SDK for ChainEvidence Guard's crypto-agile signing (N6). It supports:
- **ML-DSA-65** (FIPS 204);
- an **ML-DSA-65 + Ed25519 composite**;
- Ed25519 and ECDSA P-256.

It also provides domain-separated signatures, trust policies, staged classical-to-post-quantum migration, and signed file manifests. The Rust core runs as embedded WASM through wazero, so there is no cgo, and signatures are byte-identical to the Rust crate and the npm package.

Interoperability is tested:
- ML-DSA-65 keys and deterministic signatures equal Go's own `crypto/mldsa` (Go 1.27+).
- Ed25519 signatures verify with `crypto/ed25519`.
- Manifests signed by the Rust `ceg-sign` verify here.

## 10-minute quickstart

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

License: Apache-2.0
