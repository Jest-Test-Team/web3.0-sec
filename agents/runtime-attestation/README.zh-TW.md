[English](README.md) | **繁體中文**

# runtime-attestation（N8：錢包執行環境證明）

被替換、修補或重新設定過的錢包簽署器依然能簽署。執行環境證明讓送出簽署請求的系統（錢包後端、託管協調器或政策引擎）**先確認**
簽署器主機執行的正是核准的執行檔與設定。

1. **measure（量測）**：依固定順序對清單所列的檔案（執行檔、設定、政策檔）計算雜湊。
2. **quote**：重設 PCR 16，把每個量測值延伸進去，再以受限的 ECDSA P-256 證明金鑰，針對驗證者的 nonce 取得 **TPM 2.0 quote**。
   金鑰來自固定範本，因此同一個 TPM 一定產生同一把可固定（pin）的金鑰。開發時可用 `-key` 改以軟體金鑰簽署相同格式的 quote。
3. **verify（驗證）**：Rust 驗證器（[`crates/attestation-verifier`](../../crates/attestation-verifier)，以 WASM 內嵌）檢查簽章、
   金鑰、nonce、PCR 摘要與事件日誌重播，並與參考值比對。

## 快速開始（軟體金鑰）

```sh
go install github.com/Jest-Test-Team/web3.0-sec/agents/runtime-attestation/cmd/runtime-attestation@latest
cd agents/runtime-attestation
runtime-attestation keygen  -key ak.pem
runtime-attestation measure -manifest examples/manifest.json
runtime-attestation quote   -manifest examples/manifest.json -key ak.pem -nonce c0ffee -o evidence.json
runtime-attestation policy  -evidence evidence.json -o policy.json      # 「黃金」參考值
runtime-attestation verify  -evidence evidence.json -nonce c0ffee -policy policy.json   # 可信，exit 0
echo tampered >> examples/wallet/signer.toml
runtime-attestation quote -manifest examples/manifest.json -key ak.pem -nonce c0ffee -o evidence.json
runtime-attestation verify  -evidence evidence.json -nonce c0ffee -policy policy.json   # POLICY_MEASUREMENTS，exit 3
git checkout examples/wallet/signer.toml
```

所有指令都可改用 `ceg attest …`。

## 使用 TPM

```sh
runtime-attestation quote -manifest m.json -tpm /dev/tpmrm0 -nonce "$NONCE"         # Linux TPM 資源管理器
docker compose -f deploy/compose/dev.yml up -d swtpm                               # 軟體 TPM 2.0
runtime-attestation quote -manifest m.json -tpm tcp://127.0.0.1:2321 -nonce "$NONCE"
```

只使用可重設的 PCR 16 與 23，讓代理程式每次 quote 都能從已知的零狀態開始。若要在政策中固定證明金鑰（`trusted_keys`），請設定
`require_tpm: true` 並拒絕軟體證據。

## 驗證服務

```sh
export CEG_ATTEST_API_KEYS="$(openssl rand -hex 24)"
runtime-attestation serve -addr 0.0.0.0:8097 -policy policy.json
# 在錢包主機上：一步完成取得 nonce、quote、提交
CEG_ATTEST_API_KEY=… runtime-attestation attest -server https://verifier:8097 -manifest m.json -tpm /dev/tpmrm0
```

| 端點 | |
|---|---|
| `POST /v1/nonce` | 32 位元組隨機 nonce，有效 5 分鐘（`-nonce-ttl`）且只能使用一次 |
| `POST /v1/verify` | `{"evidence": …, "nonce": hex}` → 判定；未知、過期或重複使用的 nonce 回傳 `409` |
| `GET /healthz` | 存活檢查 |

服務需要 API 金鑰（`Authorization: Bearer`，以 SHA-256 常數時間比對），沒有金鑰時拒絕監聽 loopback 以外的位址。

結束代碼：`0` 可信／正常、`1` 錯誤、`2` 用法錯誤、`3` 不可信。

## 測試

```sh
go test -race ./...                                                  # 軟體模式、服務、CLI
docker compose -f deploy/compose/dev.yml up -d swtpm
CEG_SWTPM=tcp://127.0.0.1:2321 go test -tags integration ./attest    # 真實 TPM 2.0 quote → 驗證器
```
