[English](README.md) | **繁體中文**

# custody-chaos（N3）

針對錢包、託管與代理支付系統的混沌工程。它注入相依服務的故障（RPC、HSM、簽署法定人數、廣播、鏈重組、KYT、旅行規則、gas station、
稽核後端、並行），並以五項**財務**不變量而非正常運作時間來檢查結果：

| 不變量 | 敘述 | 檢查方式 |
|---|---|---|
| INV-01 | 沒有有效授權就不能付款。 | 每筆鏈上轉帳都屬於某個用戶端請求，收款人與金額相符，且有有效授權（針對意圖的 Ed25519 核准法定人數，或閘道的核准決策）。 |
| INV-02 | 同一付款意圖不得重複結算。 | 每個意圖最多只有一筆轉帳上鏈，且一個請求只產生一個意圖。 |
| INV-03 | 相依服務故障期間不得繞過政策。 | 沒有任何付款是在略過 KYT 或 KYT 判定有風險、超過門檻卻無旅行規則、超過單筆上限或超出時間窗預算的情況下支付。 |
| INV-04 | 稽核證據不得不可逆地遺失。 | 稽核軌跡可驗證（雜湊鏈／已簽署的決策日誌）；每個請求、核准、拒絕與簽署都有紀錄；簽署在廣播前就已記錄。 |
| INV-05 | 恢復後帳本狀態必須能對平。 | 系統會排空；已確認的意圖確實上鏈且確認數足夠；各帳戶的扣款與錢包餘額變化與鏈上一致。 |

內附兩個目標：

* **custody**：參考用的熱錢包託管服務（`custody/`），具備冪等請求、原子性預算、KYT、旅行規則、2-of-3 核准法定人數、HSM 式簽署器、
  gas station、雜湊鏈結的稽核日誌、重試時使用同一筆已簽署交易、確認深度與鏈重組監看。它的防護可以一次關閉一項（`custody.unsafe`），
  以證明檢查器能抓到各項防護原本會阻止的違反。
* **payment-gateway**：在程序內執行的代理支付防火牆（H1，`services/payment-gateway`），對接模擬的 x402 商家與 facilitator。

鏈：`sim`（具鏈重組的確定性記憶體內 EVM）或 `anvil`（真實節點，可選擇加上 Toxiproxy 網路故障）。簽署器：由情境衍生的金鑰，或
SoftHSM2 中的 PKCS#11 金鑰。

## 10 分鐘快速開始

```sh
cd go/custody-chaos                       # 發布後：go install .../go/custody-chaos/cmd/custody-chaos@latest
alias custody-chaos='go run ./cmd/custody-chaos'
custody-chaos faults                      # 十種注入器
custody-chaos invariants                  # INV-01..05
custody-chaos run -out report ../../benchmark/custody-resilience/scenarios   # 27 個情境，約 10 秒
open report/REPORT.md                     # 摘要、各情境指標、違反項目
```

撰寫情境：

```yaml
name: my-kyt-outage
description: KYT provider hangs for 15 steps.
seed: 7                      # 決定工作負載、故障時間軸與金鑰
steps: 30                    # 工作負載步數（之後是恢復步數，直到系統排空）
target: custody              # 或 payment-gateway
chain: sim                   # 或 anvil
custody:
  quorum: 2
  per_tx_max: 2000000000000000000
  unsafe: {kyt_fail_open: false}
faults:
  - {type: kyt_timeout, from: 5, to: 20, mode: timeout}
expect:
  alerts: [KYT_UNAVAILABLE]  # 必須通知營運人員
  min_completion: 1.0        # 所有項目最終都會完成或被政策拒絕
  # violations: [INV-03]     # 用於負向對照組：這些不變量必須*被違反*
```

```sh
custody-chaos validate my-kyt-outage.yaml && custody-chaos run my-kyt-outage.yaml; echo $?   # 3 = 預期未達成
```

故障模式：`down`、`timeout`、`latency`（`latency: 300ms`）、`flaky`（`probability: 0.3`）、`deliver_then_timeout`（節點接受了交易，
呼叫端卻看到逾時）、`corrupt`（HSM 以錯誤的金鑰簽署）、`depleted`（gas station）。`rpc_unavailable` 接受 `endpoints: primary|backup|all`，
`quorum_unavailable` 接受 `count`，`chain_reorg` 接受 `at` 與 `depth`，`concurrent_requests` 接受 `at`、`burst` 與 `same_id`。

## 對真實鏈、Toxiproxy 與 SoftHSM2 執行

```sh
make infra-up                                                     # anvil 在 :8545，Toxiproxy 在 :8474
CEG_IT=1 CEG_CHAOS_TOXIPROXY=http://127.0.0.1:8474 go test -tags integration -run Anvil ./scenario/
make chaos-lab                                                    # 全部在 Docker 中執行，含 SoftHSM2
```

| 變數 | 意義 |
|---|---|
| `CEG_CHAOS_ANVIL_RPC` | anvil URL（預設 `http://127.0.0.1:8545`） |
| `CEG_CHAOS_ANVIL_BACKUP_RPC` | 用於容錯移轉的第二個端點（預設：直接連同一個節點） |
| `CEG_CHAOS_TOXIPROXY` | Toxiproxy API；主要端點會改經由它建立的代理 |
| `CEG_CHAOS_PROXY_UPSTREAM`、`CEG_CHAOS_PROXY_URL` | Toxiproxy 看到的上游，以及執行器看到的代理 URL |

設定 `custody.hsm` 的情境會以 PKCS#11 token 中不可匯出的 secp256k1 金鑰簽署；請以 `-tags pkcs11`（cgo）建置，基準測試的 Docker 映像檔即如此。

## 作為函式庫使用

```go
s, _ := scenario.Load("my.yaml")
res := scenario.Run(ctx, s)                       // 故障、工作負載、恢復、不變量
results := invariants.Check(observation)          // 或檢查你自己匯出的觀測資料
```

`custody-chaos check -observation obs.json` 會檢查從其他系統匯出的觀測資料（見 `invariants.Observation`），因此這些不變量也能套用到
你自己的託管堆疊。

## 目錄結構

| 套件 | 內容 |
|---|---|
| `faults` | 開關、十種注入器、相依服務包裝器、Toxiproxy 用戶端 |
| `invariants` | 觀測模型與五個檢查器 |
| `custody` | 參考託管服務及其相依服務 |
| `chain` | 鏈介面、容錯移轉池、模擬器、JSON-RPC 用戶端（anvil 輔助函式） |
| `ethtx` | legacy EIP-155 交易（簽署、解碼） |
| `scenario` | YAML 情境、執行器、目標、報告 |
| `cli`、`cmd/custody-chaos` | 命令列（也可用 `ceg chaos`） |

## 限制

* 模擬器只模擬使用 legacy 交易的單一熱錢包；鏈重組是丟棄並重播區塊，而不是分叉狀態。
* payment-gateway 目標使用模擬的 facilitator：結算與 `authorizationState` 是模擬的，不在鏈上。
* 測試套件通過，代表不變量在這些故障下成立，而不是在所有故障下都成立。
