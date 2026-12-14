[English](nonfunctional-ci.md) | **繁體中文**

# 非功能性 CI

非功能性工作流程在 GitHub 託管的 Ubuntu 上，於每週一 03:27 UTC 從預設分支執行，也可在該分支上手動觸發。工作逾時為 15 分鐘。它會在
工作摘要中公布 commit SHA、平台、Rust、Cargo 與 Go 版本，以及每種設定三次取樣的中位數；原始樣本顯示在步驟日誌中。指令錯誤、
非預期的決策、無效的驗證或稽核結果，以及缺少量測值，都會讓工作失敗。在收集初始基準線期間，時間與配置數據僅供報告。

## 在本機執行

請在儲存庫根目錄執行以下指令。使用 `rust-toolchain.toml` 中的 Rust 版本、`go.work` 中的 Go 版本，以及 Python 3 產生報告。

```sh
go test -race -count=1 -timeout=2m \
  -run '^Test(ConcurrentDecisionsPersistAndResumeAuditChain|FailedPolicyReloadRetainsLastValidPolicy)$' \
  ./go/travelrule/service

cargo bench --locked -p ceg-evidence-verifier --bench verify_signed_bundle

go test -run '^$' -bench '^BenchmarkDecideHTTP$' -benchtime=100x -benchmem \
  -count=1 -timeout=2m ./go/travelrule/service

python3 tools/nonfunctional-benchmarks.py

cargo fmt --all --check
actionlint .github/workflows/ci-nonfunctional.yml
git diff --check
```

既有的 Go race 工作也會找到這兩個迴歸測試。它們檢查：並行接受的決策各有一筆持久化紀錄，且位於有效、連續的雜湊鏈中；全新的服務與
引擎會從持久化的鏈頭繼續；被拒絕的重新載入會保留生效中的政策及其決策。

## 解讀報告

- Rust 回報每次驗證的實際經過時間（奈秒），每個樣本 1,000 次呼叫。合成的 Anvil 證據包、分離的檔案、簽署者信任與區塊錨定都在計時之外
  準備。每次呼叫都會驗證記憶體中的證據包並檢查結果，包括可信簽章與錨定。收集、JSON 輸入解析與時間戳記驗證不在此基準測試範圍內。
- Go 對每種設定向測試自有的 loopback 伺服器送出 100 個計時的 POST 請求，使用一個或四個獨立用戶端，每個用戶端最多一個進行中的請求。
  每個請求有五秒的用戶端期限，每次基準測試呼叫共用一分鐘的 context。基準測試會驗證每個回應，並在計時後獨立重新開啟並驗證其暫存稽核日誌。
- Go 的 p50 與 p95 是經過回應驗證的往返時間之最近排名百分位數。吞吐量為完成的請求數除以總計時時間。Go 的 `ns/op` 是吞吐量的倒數，
  以每個請求的奈秒表示。`B/op` 與 `allocs/op` 來自計時期間 Go 的全程序配置計數器，因此同時包含用戶端與伺服器的活動。計時區間包含
  HTTP 連線建立、內嵌 WASM 評估，以及含同步的稽核檔寫入。
- 每個摘要值都是三個對應樣本值的中位數；p95 欄是各樣本 p95 的中位數。執行器負載、CPU、作業系統與暫存檔案系統都會影響量測值。這些
  合成工作負載為相似執行器上的相同設定提供基準線。即使量測的是有未提交變更的工作目錄，獨立的本機報告仍會標示為 `HEAD`。
- 基準測試使用本機資料與程序。快取為冷時，工具鏈與相依套件的安裝可能會用到網路。
