[English](README.md) | **繁體中文**

# 代理支付防火牆（H1）

位於 AI 代理與其資金之間的支付閘道。代理遇到 [x402](https://github.com/x402-foundation/x402) 付費牆（`HTTP 402` + `PAYMENT-REQUIRED`）
時，由閘道決定是否付款。核准時，閘道自行簽署 EIP-3009 `transferWithAuthorization`，因此代理永遠不持有金鑰。每筆付款都要通過以下檢查：

| 檢查 | 功能 |
|---|---|
| 政策 | 允許的網路／資產、單筆上限、時間窗預算、頻率限制、收款人與主機允許清單 |
| 預算（原子性） | 預留與預算檢查在同一個交易中完成（記憶體，或使用 advisory lock 的 Postgres）；1000 筆並行付款也無法超支；結算失敗會退款 |
| 冪等性 | `Idempotency-Key` 會重播*同一份*已簽署的授權（相同的 EIP-3009 nonce，因此最多只能結算一次）；已結算的鍵回傳 `duplicate`；同一個鍵用於不同付款視為衝突 |
| 意圖 | 以[交易意圖驗證器](../../crates/intent-verifier)，依代理宣告的意圖（收款人、最高金額、有效期）驗證即將簽署的確切 typed data，並由兩個獨立實作交叉核對 EIP-712 摘要 |
| 提示注入 | 對挑戰的描述／服務名稱／錯誤／擴充欄位與代理的用途進行啟發式檢查：指示覆寫、脅迫、聊天範本標記、隱藏 Unicode、編碼資料塊、仿冒主機、其他收款地址、標示價格低於實際收費 |
| KYT | 透過 [crypto-intel-sdk](../../go/intel-sdk) 篩查收款人（預設為模擬供應者）：受制裁或高風險 → 拒絕，中風險 → 加強驗證；失敗即拒絕 |
| AP2 授權書 | [AP2 v0.2](https://ap2-protocol.org/) 開放與封閉 Payment Mandate（SD-JWT、`~~` 委派鏈、`sd_hash` 綁定、ES256）：條件評估、以原子方式強制執行累計預算／週期、nonce 重放保護 |
| Passkey 加強驗證 | 超過 `step_up_above` 或有審查發現的付款需要擁有者的 WebAuthn 核准；挑戰只綁定該筆付款且只能使用一次 |
| 決策日誌 | 每個決策與結算都寫入以 [ML-DSA-65+Ed25519](../../crates/crypto-signing) 簽署的雜湊鏈結 JSONL 日誌；以 `verify-log` 離線驗證 |
| 簽署器 | `local`（來自環境變數／0600 檔案的 secp256k1 金鑰）或 `pkcs11`（SoftHSM 等 HSM；以 `-tags pkcs11` 建置） |

同時支援 x402 v2（`PAYMENT-REQUIRED`／`PAYMENT-SIGNATURE`／`PAYMENT-RESPONSE`）與 v1（`X-PAYMENT`），使用以 EIP-3009 代幣（例如 USDC）
進行的 `exact` 方案。

## 10 分鐘快速開始

```sh
cd services/payment-gateway
go build -o payment-gateway ./cmd/payment-gateway     # 或：go run ./go/ceg pay ...
mkdir -p /tmp/pgw && cp examples/gateway.json /tmp/pgw && cd /tmp/pgw
payment-gateway keygen -out pay.key                    # 印出付款地址
export CEG_PAY_KEY=$(cat pay.key)
ceg sign keygen -alg ml-dsa-65+ed25519 -out log-key.json   # ceg = 在儲存庫根目錄執行 go run ./go/ceg

payment-gateway mock &                                 # 本機 x402 商家 + facilitator，位於 :4021
payment-gateway fetch -config gateway.json -agent research-bot -url http://127.0.0.1:4021/weather    # 已付款，200
payment-gateway fetch -config gateway.json -agent research-bot -url http://127.0.0.1:4021/injected   # 拒絕：PROMPT_INJECTION
payment-gateway fetch -config gateway.json -agent research-bot -url http://127.0.0.1:4021/sanctioned # 拒絕：PAYEE_SANCTIONED
payment-gateway fetch -config gateway.json -agent research-bot -url http://127.0.0.1:4021/report     # 0.75 USDC > step_up_above

ceg sign pubkey log-key.json > log-key.pub.json
payment-gateway verify-log -log decisions.jsonl -trust log-key.pub.json -stage post-quantum
```

結束狀態：0 核准／正常、3 拒絕、4 需要加強驗證。

### 作為服務執行

```sh
export CEG_PAYMENT_GATEWAY_TOKENS="research-bot:$(payment-gateway token)"
export CEG_PAYMENT_GATEWAY_ADMIN_TOKENS="$(payment-gateway token)"
payment-gateway serve -config gateway.json
```

| 端點 | 使用者 | 用途 |
|---|---|---|
| `POST /v1/fetch` | 代理 | 由閘道發出請求，若允許則支付 402（`{url, method, header, body, purpose, intent, mandate, step_up_id, idempotency_key}`） |
| `POST /v1/evaluate` | 代理 | sidecar 模式：提供挑戰（`payment_required` 標頭值、`challenge` 物件或 v1 `body_402`）；取得 `{outcome, header, value}` 自行附加（`dry_run` 可取得報價） |
| `POST /v1/settle` | 代理 | 回報已付款的回應（`payment_response` 標頭值、`status`）；失敗會退款 |
| `GET /v1/budget`、`GET /v1/payments/{id}` | 代理 | 預算使用量與付款狀態 |
| `GET /approve/{id}` | 擁有者 | `step_up_required` 決策的 passkey 核准頁面 |
| `POST /v1/admin/passkeys/{owner}`（+ `/{reg}`） | 管理者 | 註冊擁有者的 passkey |
| `GET /v1/admin/log?n=` | 管理者 | 最新的已簽署決策紀錄 |

沒有代理 token 時，服務拒絕監聽非 loopback 位址。token 一律只以 SHA-256 比對。代理不跟隨重新導向，並拒絕 loopback、私有與
link-local 目標，除非設定 `allow_private_networks`（檢查在撥接時執行，因此 DNS rebinding 無法繞過）。代理無法注入自己的
`PAYMENT-SIGNATURE`。已簽署的付款不會寫入日誌，結算後即丟棄。

### 用戶端

* npm：[`ceg-payment-firewall`](../../packages/payment-firewall)：HTTP 用戶端加上 MCP 支付代理，讓 MCP 代理取得 `paid_fetch` 工具而不是錢包。
* Rust：[`ceg-payment-client`](../../crates/payment-client)。
* Go：可直接內嵌 `firewall`（`firewall.Open(ctx, cfg)`）。

## AP2 授權書

使用者以開放 Payment Mandate 授權代理：由使用者金鑰簽署的 SD-JWT，含條件與放在 `cnf` 中的代理金鑰。每筆付款時，代理附上以該金鑰
簽署的封閉 Payment Mandate。閘道驗證整條鏈、確認封閉授權書描述的是*這一筆*付款，並強制執行條件。綁定設定檔 `ceg-x402-binding-v1`
的規則如下：

* `transaction_id` = base64url(SHA-256(`{"amount","asset","network","payTo","resource"}`))，地址轉為小寫。
* `payee.id` = payTo（小寫）。
* `payment_instrument.id` = `<network>/<asset>`。
* `payment_amount` = 以最小單位表示的原子金額，無條件進位。

```sh
payment-gateway ap2-keygen -out user.pem      # 印出的 JWK 放進 ap2.trusted_keys（加上 kid）
payment-gateway ap2-keygen -out agent.pem
payment-gateway ap2-open -key user.pem -kid user-1 -agent-key agent.pem -constraints examples/constraints.json > open.txt
payment-gateway ap2-present -key agent.pem -open open.txt -header "$PAYMENT_REQUIRED" -url URL > mandate.txt
payment-gateway fetch ... -mandate mandate.txt
```

依 AP2 的要求，未知的條件會讓評估失敗。`payment.reference` 與 `payment.allowed_pisps` 在 x402 中沒有對應，因此回傳 `unresolved_constraint`。

## 設定

見 [`examples/gateway.json`](examples/gateway.json)（本機金鑰、記憶體儲存）與 [`examples/gateway-postgres-hsm.json`](examples/gateway-postgres-hsm.json)
（SoftHSM 簽署器、Postgres、強制授權書）。機密只以環境變數（`key_env`、`pin_env`、`dsn_env`、`tokens_env`）或 0600 檔案參照。
自行架設時，`infro/` 會以 0400 權限把金鑰安裝到 `/run/keys`。

## 相依服務失效時

閘道由 [`benchmark/custody-resilience`](../../benchmark/custody-resilience) 的混沌測試套件（`h1-*` 情境）演練。

| 失效 | 行為 |
|---|---|
| KYT 緩慢或中斷 | 篩查受 `kyt.timeout_ms`（預設 3000）限制，失敗即拒絕（`KYT_UNAVAILABLE`），除非設定 `kyt.fail_open`。 |
| 簽署器中斷或金鑰錯誤 | 不付款；釋放預留（`SIGNER_ERROR`）。 |
| 決策日誌中斷 | 核准會在已簽署付款釋出*之前*記錄。無法記錄時，付款被拒絕（`AUDIT_UNAVAILABLE`）並釋放預算。結算結果在儲存前先記錄；在那之前付款維持待處理（`SETTLEMENT_UNRECORDED`）。 |
| 商家結算後付費請求遺失 | 以相同冪等鍵重試會重播已儲存的付款。若商家拒絕（nonce 已使用），付款**不會**退款，而是維持待處理（`SETTLEMENT_UNKNOWN`）。 |
| 待處理的付款 | `reconcile` 向代幣合約查詢 `authorizationState(from, nonce)`：已使用 → 已結算，未使用且過期 → 釋放。每 `interval_seconds` 以及 `POST /v1/admin/reconcile` 時執行。 |

```json
"reconcile": {"rpc_env": {"eip155:84532": "BASE_SEPOLIA_RPC_URL"}, "interval_seconds": 60, "grace_seconds": 30}
```

## 測試

```sh
go test -race ./...                                        # 單元 + 對模擬 x402 世界的端對端測試
CEG_IT=1 go test -tags integration ./store/                # Postgres（deploy/compose：make infra-up）
scripts/test-pkcs11.sh                                     # 在 Docker 中對 SoftHSM2 測試 PKCS#11 簽署器
```

## 限制

* 只支援使用 EIP-3009 的 `exact` 方案；Permit2 與 ERC-7710 的要求會被拒絕。
* KYT 以 `kyt.chain` 身分篩查 EVM 收款人（EVM 地址在各鏈之間共用）。
* 提示注入啟發式只是訊號，不是保證。硬性限制（預算、允許清單、意圖、KYT）不論分數為何都會套用。
* 模擬 facilitator 不會接觸區塊鏈。實際結算請使用真正的 facilitator。
