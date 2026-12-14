[English](README.md) | **繁體中文**

# ceg-evidence-verifier

`ceg-evidence/1` 證據包的離線、確定性驗證器，以及 `ceg-evidence` CLI。這是 ChainEvidence Guard 的產品 N1。

## 檢查項目

每項檢查的結果為 `PASS`、`WARN` 或 `FAIL`。

| 檢查 | 驗證內容 |
|---|---|
| `digest` | 從 RFC 8785 正規形式重新計算證據包摘要 |
| `header-hash` | keccak(區塊頭 RLP) 等於區塊雜湊，且區塊編號相符 |
| `anchor` | 區塊雜湊可信（`--anchor`，或 `--anchor-rpc` 指定多個結果一致的端點）。信任也會沿著 `parentHash` 連結向前延伸。 |
| `tx-inclusion`／`receipt-inclusion` | 對照區塊頭 `transactionsRoot` 與 `receiptsRoot` 的 Merkle-Patricia 證明。原始交易的雜湊必須等於 `tx_hash`。 |
| `account-proof` | 對照 `stateRoot` 的 `eth_getProof` 帳戶與儲存證明，包括帳戶不存在的證明 |
| `provenance` | 每個觀測主張都標示其來源 |
| `assertion` | 每個被引用的項目都存在，且事實只建立在可驗證項目上 |
| `custody-link`／`custody-signature` | 事件以雜湊鏈結、連續且綁定到摘要；有簽章時會檢查簽章。 |
| `signatures` | `ceg-signing` 信任儲存區與政策：最少數量、不同金鑰、撤銷、有效期間 |
| `rfc3161` | token 的印記與摘要相符，且 CMS 簽章可對照**固定的** TSA 憑證（ECDSA P-256 或 RSA）驗證 |

結束代碼：`0` 有效、`1` 無效、`2` 用法錯誤。

預設情況下，缺少錨定、簽章或時間戳記只是警告。`--strict`（或 `--require-*` 旗標）會把每一項都變成失敗。

## 快速開始（10 分鐘）

```bash
make infra-up                                    # 本機 anvil
cargo install --path crates/crypto-signing --features cli
cargo install --path crates/evidence-verifier --features cli
ceg-sign keygen --alg ed25519 --out analyst.json && ceg-sign pubkey analyst.json > analyst.pub.json

ceg-evidence collect --rpc http://127.0.0.1:8545 --tx 0x<hash> --account 0x<addr> \
  --case-id CASE-1 --title "Drain investigation" --examiner "Analyst A" --key analyst.json -o bundle.json
ceg-evidence custody bundle.json --action transferred --actor "Lab B" --key analyst.json
ceg-evidence anchor --rpc https://rpc-a.example --rpc https://rpc-b.example --block finalized   # -> chain:hash
ceg-evidence verify bundle.json --anchor 1:0x<hash> --trust-key analyst.pub.json --require-anchor
ceg-evidence export-case bundle.json -o bundle.case.jsonld
```

`ceg-evidence timestamp --tsa-url <URL>` **只會把摘要**送給你指定的 TSA。在 `verify` 加上 `--tsa-cert tsa.pem` 可固定該 TSA 的憑證。

## 函式庫

```rust
let report = ceg_evidence_verifier::verify(&bundle, &VerifyOptions { anchors, trust: Some(store), require_anchor: true, ..Default::default() });
assert!(report.valid && report.anchored);
```

## 竄改測試套件

`tests/verify.rs` 對一個已封存、已簽署的證據包做 32 種獨立修改，涵蓋：
- 中繼資料與摘要；
- 項目、來源出處、原始交易與收據位元組、證明節點；
- 區塊頭、最終性、餘額與 nonce；
- 主張；
- 監管鏈順序、內容與簽章；
- 證據包簽章。

驗證器必須拒絕每一種。另一個測試會以有效的摘要與監管鏈重新封存偽造的證據包，並證明信任儲存區仍會拒絕它。

對 RFC 3161 解析器，測試會翻轉 token 的每個位元組。簽署的 TSTInfo、簽署屬性或簽章內的任何翻轉都必須被偵測到；任何位置的翻轉都
不得產生另一個被接受的時間戳記。

測試用的 TSA 素材位於 `testdata/tsa`，為自簽憑證，僅供測試。

## 範圍

- RFC 3161 憑證路徑建構與撤銷檢查不在範圍內；固定 TSA 憑證本身就是信任決策。
- 來自 `--anchor-rpc` 的錨定，其可信度取決於各端點的獨立程度。
