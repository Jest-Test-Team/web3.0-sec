[English](README.md) | **繁體中文**

# ceg-attest（N8：錢包執行環境證明驗證器）

驗證錢包或簽署器主機執行的正是你核准的執行檔與設定。主機上的代理程式（[`agents/runtime-attestation`](../../agents/runtime-attestation)）
會量測它們，把量測值延伸（extend）到 TPM PCR，並針對你的 nonce 回傳 **TPM 2.0 quote**。此 crate 負責檢查：

| 檢查 | 失敗條件 |
|---|---|
| `QUOTE_FORMAT` | `TPMS_ATTEST` 格式錯誤、不是由 TPM 產生（magic），或不是 quote |
| `SIGNATURE` | ECDSA P-256/SHA-256 簽章（`TPMT_SIGNATURE`）驗證失敗 |
| `KEY_TRUSTED` | 證明金鑰不在政策的 `trusted_keys` 中 |
| `NONCE` | quote 的 `extraData` 不是你的 nonce（過期或重放的 quote），以常數時間比對 |
| `PCR_DIGEST` | 回報的 PCR 值雜湊後與 quote 中的摘要不符 |
| `EVENT_LOG` | 重播事件日誌無法重現該 PCR（日誌遭竄改或不完整） |
| `POLICY_PCR` | 某個 PCR 與其參考值不同 |
| `POLICY_MEASUREMENTS` | 某個檔案被修改、遺失，或不在政策中（除非設定 `allow_unlisted`） |
| `ROOT_OF_TRUST` | 證據來自軟體模式，而政策設定了 `require_tpm` |
| `CLOCK_SAFE` | 設定了 `require_safe_clock`，但 TPM 時鐘未被標記為安全 |

軟體模式（金鑰存在檔案中的 ECDSA，用於開發與 CI）產生的證據格式相同，對其所做的判定會帶有 `SOFTWARE_ROOT_OF_TRUST` 警告。

## CLI

```sh
cargo install ceg-attest
ceg-attest verify --evidence evidence.json --nonce c0ffee --policy policy.json   # exit 0 可信、3 不可信
```

同一個驗證器也透過 WASM feature `attest` 在 Go 中執行，形式為 `ceg attest verify` 以及代理程式的驗證服務。

## 格式

證據為 `{"mode": "tpm"|"software", "attest": hex, "signature": hex, "public_key": SEC1 hex, "pcrs": {"16": hex}, "event_log": [{"pcr": 16, "name": "signer", "digest": sha256-hex}]}`。
政策為 `{"trusted_keys": [...], "pcrs": {...}, "measurements": {"signer": sha256-hex}, "allow_unlisted": false, "require_tpm": true, "require_safe_clock": false}`。

測試涵蓋正常的 quote、逐一竄改各部分（nonce、事件日誌、PCR、簽章、金鑰、模式、額外量測值），以及絕不能 panic 的逐位元組變異掃描。
Go 整合測試會以此驗證器檢查來自 swtpm 的真實 quote。
