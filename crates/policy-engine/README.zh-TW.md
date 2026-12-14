[English](README.md) | **繁體中文**

# ceg-policy：旅行規則政策引擎

ChainEvidence Guard 旅行規則政策引擎（H8）的 Rust 核心，涵蓋：

- **IVMS101 驗證。** 每項發現都有 JSON pointer、穩定代碼與嚴重度。檢查包括：
  - 姓名、地址、國民身分證號與 LEI（ISO 17442／ISO 7064 mod 97）；
  - ISO 3166 國家代碼與出生日期；
  - 不可見字元、NFC 正規化與轉移路徑順序。
  也可以在記錄日誌前遮罩 payload：每個字串都以其雜湊取代。
- **司法管轄區規則。** 每個司法管轄區設定檔定義：
  - 以當地貨幣表示的門檻，透過政策包的匯率表換算為 USD；
  - 門檻以上與以下所需的發起人與受益人資料；
  - 非託管錢包的所有權驗證；
  - 如何處理位於旅行規則尚未生效之司法管轄區（「sunrise」）的交易對手；
  - 資料不完整時的處理方式。
- **交易前決策。** 每個決策為 `allow`、`review`、`hold` 或 `reject`，並附有原因、義務（傳送資料、驗證錢包所有權、保存紀錄…）、
  缺少資料清單與套用的政策。決策不含個資：輸入只以雜湊保存。
- **版本化合規政策。** 政策包是帶有 `id`、`version` 與生效期間的 JSON，依轉移時間選擇生效中的政策包。你也可以：
  - lint 政策包：未知貨幣、重疊的國家、錯誤的規則運算式與重複的規則 ID 都會失敗；
  - 以易讀格式比較兩個版本的差異；
  - 以 `ceg-signing` 簽署政策包（Ed25519；ML-DSA 混合簽章隨 N6 推出）。
- **自訂規則。** 一種小型、全函數（total）的運算式語言，作用於不含個資的事實：

  ```text
  risk.score >= 75 or risk.level in ['high', 'critical']
  wallet.type == 'unhosted' and transfer.value_usd >= 10000
  ```

  規則無法評估時，決策為 `hold`（失敗即拒絕），絕不會默默變成 `allow`。
- **稽核軌跡。** 紀錄以雜湊鏈結並可簽署。修改、刪除或重新排序任何紀錄都會破壞鏈結。

金額為精確的十進位數，不使用浮點數。crate 不做任何 I/O，並可建置為 `wasm32`，Go SDK 與服務（`go/travelrule`）即以此方式內嵌它。

> **非法律意見。** 內建的 `policies/baseline.json` 摘要了歐盟（TFR）、英國、美國、新加坡、香港、加拿大與韓國的公開規則，加上 FATF
> R.16 預設規則，僅供展示與測試。用於正式環境前，請與法律顧問審閱每個設定檔，並設定你自己的匯率來源。

## 10 分鐘快速開始

```sh
cargo install --path crates/policy-engine          # 或：cargo run -p ceg-policy --
ceg-policy baseline > policy.json
ceg-policy lint policy.json
ceg-policy validate --complete --today 2026-12-10 crates/policy-engine/testdata/ivms-complete.json
ceg-policy decide --policy policy.json --audit audit.jsonl crates/policy-engine/testdata/transfer-eu-hosted.json
echo "exit $?"                                      # 0 allow、2 review、3 hold、4 reject
ceg-policy audit-verify audit.jsonl
```

簽署政策並在決策時要求簽章：

```sh
ceg-sign keygen --out owner.key.json          # 來自 crates/crypto-signing
ceg-sign pubkey owner.key.json > owner.pub.json
ceg-policy sign-policy policy.json --key owner.key.json -o policy.signed.json
ceg-policy decide --policy policy.signed.json --policy-trust owner.pub.json transfer.json
```

## 函式庫

```rust
let bundle: ceg_policy::Bundle = serde_json::from_str(ceg_policy::BASELINE)?;
let transfer: ceg_policy::TransferContext = serde_json::from_str(&input)?;
let decision = ceg_policy::decide(&bundle, &transfer)?;
println!("{:?} {:?}", decision.decision, decision.reasons);
```

## 轉移輸入

| 欄位 | 說明 |
|---|---|
| `id`、`direction`（`outgoing`／`incoming`）、`at`（RFC 3339 UTC） | 必填 |
| `asset`、`amount`、`value: {amount, currency}` | 金額為十進位字串 |
| `counterparty_vasp: {id, name, country, protocols, lei}` | 用於選擇交易對手的司法管轄區、檢查 sunrise 狀態與協定互通性 |
| `wallet`（`hosted`／`unhosted`／`unknown`）、`wallet_ownership_verified` | |
| `ivms101` | IVMS101 IdentityPayload |
| `risk`、`extra` | 供規則使用的自由格式事實（例如 `crypto-intel-sdk` 篩查結果） |

## 原因代碼

| 代碼 | 意義 |
|---|---|
| `POLICY_NOT_EFFECTIVE` | 政策的生效期間不包含 `at` |
| `IVMS101_MISSING` | 需要旅行規則資料，但未提供 |
| `REQUIRED_DATA_MISSING` | 缺少必要資料 |
| `IVMS101_INVALID` | IVMS101 payload 無效 |
| `UNHOSTED_OWNERSHIP_UNVERIFIED` | 非託管錢包超過驗證門檻，且所有權未驗證 |
| `WALLET_TYPE_UNKNOWN` | 交易對手錢包類型未知 |
| `COUNTERPARTY_VASP_UNKNOWN` | 交易對手 VASP 未識別 |
| `COUNTERPARTY_SUNRISE` | 交易對手的司法管轄區尚未實施旅行規則 |
| `NO_INTEROPERABLE_PROTOCOL` | 沒有共同的旅行規則協定（TRISA、TRP…） |
| `RULE` | 符合某條政策規則；見 `rule` |
| `RULE_ERROR` | 規則無法評估；決策以失敗即拒絕的方式變為 `hold` |

授權：Apache-2.0
