[English](README.md) | **繁體中文**

# ceg-signing — 後量子證據簽章 SDK

為鑑識證據、稽核日誌、軟體發布與代理執行檔提供密碼敏捷的簽章。

- **演算法**（登錄表記錄標準、狀態、抗量子性與大小）：
  - Ed25519（RFC 8032）；
  - ECDSA P-256/SHA-256（FIPS 186-5）；
  - **ML-DSA-65（FIPS 204）**，確定性變體，已對照 NIST ACVP 測試向量；
  - **ML-DSA-65 + Ed25519 複合簽章**（`ml-dsa-65+ed25519`）。兩半各自簽署同一個綁定標籤的訊息代表值，且兩者都必須驗證通過，
    因此只要任一演算法未被攻破，簽章就依然安全。結構依循 draft-ietf-lamps-pq-composite-sigs，但在草案定案前使用 CEG 自己的編碼。

  所有演算法使用相同的傳輸格式，每個私密值都是 32 位元組的種子。
- **領域區隔：** 簽章涵蓋 `"CEG-SIG-v1" 0 context 0 SHA-256(payload)`，因此證據簽章絕不能被重放為發布簽章。
- **金鑰 ID** 把演算法綁定到公鑰；金鑰檔是可攜的 JSON。
- **信任政策：**
  - 最少的不同簽署者數量；
  - 必要演算法（混合）；
  - 允許的演算法；
  - 有效期間；
  - 每把金鑰的情境；
  - 撤銷；
  - `require_quantum_safe`／`require_classical`（混合）。
- **分階段遷移**（`migration::Stage`／`Plan`、`ceg-sign verify --stage`）：

  | 階段 | 驗證者接受 |
  |---|---|
  | `classical` | 任何有效簽章 |
  | `hybrid` | 複合簽章，或同時具備 Ed25519 *與* ML-DSA-65 |
  | `post-quantum` | 僅限抗量子演算法 |

  `Plan` 依紀錄的時間戳記選擇階段，因此舊證據持續依其當時的規則驗證。
- **清單：** 簽署目錄下的每個檔案，並偵測被修改、遺失或非預期的檔案。
- **確定性：** Ed25519、RFC 6979 ECDSA（low-S 正規化；拒絕 high-S 變體）與 ML-DSA 確定性變體。簽署不需要亂數產生器，wasm32 中也是如此。
- **效能基準：** `cargo bench -p ceg-signing`（criterion）與 `cargo run --release -p ceg-signing --example alg_report`（大小、速度、
  峰值堆積）。結果見 [`docs/benchmarks/n6-signing.md`](../../docs/benchmarks/n6-signing.zh-TW.md)。
- **綁定：** 同一套程式碼透過 `signing` WASM 模組在 Node 與 Go 中執行（`signing.keygen`、`signing.sign`、`signing.verify_set`、
  `jcs.canonicalize`、`hash.sha256`）。

```sh
cargo install ceg-signing --features cli
ceg-sign keygen --alg ed25519 --out lab.key.json
ceg-sign pubkey lab.key.json > lab.pub.json
ceg-sign manifest-sign ./release --subject "agent v1.2.0" --key lab.key.json --out release.manifest.json
ceg-sign manifest-verify ./release --manifest release.manifest.json --trust lab.pub.json

# 後量子混合
ceg-sign keygen --alg ml-dsa-65+ed25519 --out pq.key.json
ceg-sign pubkey pq.key.json > pq.pub.json
ceg-sign sign --key pq.key.json --context release --out app.sig app.tar.gz
ceg-sign verify --trust pq.pub.json --context release --sig app.sig --stage hybrid app.tar.gz
ceg-sign algorithms
```

```rust
use ceg_signing::{Algorithm, SigningKey, sign_json, TrustStore, VerifyPolicy};
let key = SigningKey::generate(Algorithm::Ed25519)?;
let sig = sign_json(&key, "evidence-bundle", &bundle)?;
```
