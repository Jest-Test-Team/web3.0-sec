[English](README.md) | **繁體中文**

# 託管韌性基準測試（N3）

[`custody-chaos`](../../go/custody-chaos) 的故障情境與已發布的結果。每個情境對託管或支付系統注入相依服務的故障，並檢查五項財務
不變量：沒有未授權的付款、沒有重複結算、沒有繞過政策、沒有遺失稽核證據，以及恢復後帳本能對平。

**最新發布的執行結果：[results/REPORT.md](results/REPORT.md)**（[report.json](results/report.json)）：32 個情境，32 個皆符合預期，
在下方的 Docker 實驗環境中執行。

| 組別 | 情境 | 展示內容 |
|---|---|---|
| `scenarios/00–13` | 十種注入器單獨與組合，對參考託管服務執行 | 每項不變量皆成立，並發出正確的警示 |
| `scenarios/20–26` | 負向對照組：關閉一項防護（`custody.unsafe`） | 檢查器**抓到**該防護原本會阻止的違反 |
| `scenarios/30–35` | 代理支付防火牆（H1） | 閘道失敗即拒絕並完成對帳 |
| `lab/40–44` | anvil（真實節點）、Toxiproxy 網路故障、由 SoftHSM2 保管的熱錢包金鑰 | 在模擬器以外驗證相同性質 |

## 發現了什麼

此套件在代理支付防火牆（H1）中找到兩個缺陷，已在 4a0a730 修正：

* **h1-audit-down**：決策日誌失效時，付款仍被核准並簽署，只留下一則 `LOG_FAILED` 備註（INV-04：付款已執行，卻沒有核准的稽核
  紀錄）。現在核准會在已簽署的付款送出前先記錄，無法記錄時閘道會拒絕（`AUDIT_UNAVAILABLE`）。
* **h1-paid-request-timeout**：商家已結算但回應遺失時，代理的重試被拒絕（nonce 已使用），閘道卻把已經付出的金額退回預算
  （INV-05：某代理的帳本顯示花費 4.03 USDC，實際付出 6.15 USDC）。這類付款現在維持待處理，並依 EIP-3009 `authorizationState` 對帳。

負向對照組顯示每項託管防護所防止的情況：

| 關閉的防護 | 由誰抓到 |
|---|---|
| KYT 失敗即拒絕（`kyt_fail_open`） | INV-03：中斷期間付款給未篩查的收款人 |
| 旅行規則暫扣轉移（`travel_rule_fail_open`） | INV-03 |
| 核准法定人數（`quorum_best_effort`） | INV-01 |
| 重試時使用同一筆已簽署交易（`new_nonce_on_timeout`） | INV-02（付了 10 次）與 INV-05 |
| 確認深度 + 鏈重組監看（`confirm_on_first_receipt`） | INV-05 |
| 原子性預算（`non_atomic_budget`） | INV-03：時間窗超支 |
| 先稽核再動作（`audit_best_effort`） | INV-04 |

## 執行

```sh
make chaos          # 模擬情境，約 10 秒，報告在 results/latest/
make chaos-lab      # Docker：模擬 + anvil + Toxiproxy + SoftHSM2（results/ 即由此產生）
```

在 Kubernetes 上：

```sh
docker build -f benchmark/custody-resilience/Dockerfile -t custody-chaos:0.1.0 .   # 推送映像檔，或 `kind load docker-image`
kubectl apply -k benchmark/custody-resilience/k8s
kubectl -n custody-chaos logs -f job/custody-chaos        # 會印出報告；exit 0 = 所有預期都符合
```

可在 `k8s/scenarios/` 加入自己的情境（以 ConfigMap 提供並掛載於 `/custom`）。情境格式說明見
[custody-chaos README](../../go/custody-chaos/README.zh-TW.md)。自行架設的 `infro/` 堆疊也以每週 CronJob 執行此套件。

在 CI 中，`go/custody-chaos` 的 `go test ./scenario/` 會執行這裡的每個模擬情境；若安全情境違反不變量，或負向對照組未被偵測到，就會失敗。

## 解讀報告

* **holds / violated (n)**：不變量是否成立，以及違反次數。
* **Completion**：以確認或被政策拒絕結束的意圖所占比例。
* **Recovery**：最後一個故障解除後，直到沒有任何進行中項目所經過的步數。
* **Refused while degraded**：因相依服務失效（例如沒有稽核後端）而被系統拒絕的請求——這是正確行為，不是失敗。

情境是確定性的（種子決定工作負載、故障與金鑰）。anvil 情境取決於出塊時間，因此各次執行的計數可能略有差異，但不變量的結果不得改變。
