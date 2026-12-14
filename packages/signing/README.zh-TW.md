[English](README.md) | **繁體中文**

# ceg-signing（npm）：可因應後量子時代的簽章

此套件為證據、稽核日誌、軟體發布與代理執行檔提供密碼敏捷的簽章：
- **ML-DSA-65**（FIPS 204）；
- **ML-DSA-65 + Ed25519 複合簽章**，只要任一演算法未被攻破就依然安全；
- Ed25519 與 ECDSA P-256。

也涵蓋信任政策、從傳統演算法到後量子的分階段遷移，以及簽署的檔案清單。

Rust 核心（`ceg-signing`）以 WASM 內嵌。此套件**零相依**、沒有安裝腳本，可在 Node ≥ 20 與瀏覽器中執行（請在 Web Worker 中建立
`Signer`）。簽章與 Rust crate 及 Go 模組（`go/signing`）逐位元組相同；ML-DSA 輸出已對照 NIST ACVP 測試向量與 Go 的 `crypto/mldsa` 檢查。

## 10 分鐘快速開始

```sh
npm i ceg-signing
npx ceg-sign-js keygen --out pq.key.json                 # 預設為 ML-DSA-65 + Ed25519
npx ceg-sign-js pubkey pq.key.json > pq.pub.json
npx ceg-sign-js manifest-sign ./dist --subject "app v1.2.0" --key pq.key.json --out dist.manifest.json
npx ceg-sign-js manifest-verify ./dist --manifest dist.manifest.json --trust pq.pub.json --stage post-quantum
```

```ts
import { Signer, trustStore } from "ceg-signing";

const s = new Signer();
const key = s.keygen("ml-dsa-65+ed25519");                // 種子來自 crypto.getRandomValues
const sig = s.sign(key, "evidence-bundle", { json: bundle });   // RFC 8785 正規化 JSON
const trust = trustStore([{ key: s.publicKey(key), name: "Lab A" }]);
const report = s.verify(trust, "evidence-bundle", { json: bundle }, [sig], s.stagePolicy("hybrid"));
```

## 遷移階段

| 階段 | 驗證者接受 |
|---|---|
| `classical` | 任何有效簽章 |
| `hybrid` | 複合簽章，或同時具備 Ed25519 *與* ML-DSA-65 |
| `post-quantum` | 僅限抗量子演算法 |

`s.stagePolicy({ stages: [["2027-01-01T00:00:00Z", "hybrid"]] }, record.at)` 會選出紀錄簽署當時生效的政策，讓舊證據持續可驗證。

## 大小

| 演算法 | 公鑰 | 簽章 |
|---|---:|---:|
| `ed25519` | 32 B | 64 B |
| `ecdsa-p256-sha256` | 33 B | 64 B |
| `ml-dsa-65` | 1952 B | 3309 B |
| `ml-dsa-65+ed25519` | 1984 B | 3373 B |

每個私密值都是 32 位元組的種子。速度與記憶體用量見 [`docs/benchmarks/n6-signing.md`](../../docs/benchmarks/n6-signing.zh-TW.md)。

授權：Apache-2.0
