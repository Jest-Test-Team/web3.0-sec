[English](README.md) | **繁體中文**

# travelrule-fuzzer（N5：旅行規則一致性模糊測試）

針對 IVMS101 驗證器與旅行規則決策引擎、以種子產生且可重現的變異測試。目標可以是內嵌的 H8 引擎、任何提供 H8 HTTP API 的服務，
或兩者同時進行差異比較測試。

| 判定準則（oracle） | 嚴重度 | 失敗條件 |
|---|---|---|
| `CRASH` | high | HTTP 5xx、傳輸錯誤或 WASM trap（乾淨的 4xx 或結構化錯誤沒問題） |
| `INVALID_ACCEPTED` | high | 被改成不合規的 payload 仍驗證為合規 |
| `ALLOWED_WITH_INVALID_IVMS101` | high | 超過門檻的轉移在 IVMS101 資料無效時仍被允許 |
| `NONDETERMINISTIC` | high | 相同的位元組得到兩種不同判定 |
| `EQUIVALENCE_VIOLATION` | medium | 相同的 JSON 值（鍵順序、空白、`\u` 跳脫、小數尾端零）得到不同判定 |
| `DIFFERENTIAL` | medium | 兩個目標對有效性或決策看法不一 |
| `SLOW` | low | 單次呼叫超過 2 秒 |

變異器（`travelrule-fuzzer mutators`）：

- **使其無效：** 錯誤的國家代碼、損壞的 LEI 檢查碼、不可能／未來／格式錯誤的日期、無效的名稱類型代碼、零寬／雙向文字字元、
  控制字元、過長名稱、刪除名稱或人員、空的名稱清單，以及同時是自然人與法人的人員。
- **中性：** 錯誤的 JSON 型別、深層巢狀、未知鍵與原型污染（prototype pollution）鍵、惡意字串與惡意金額。這些只適用當機與確定性準則。
- **等價：** 鍵重新排序、空白、`\u` 跳脫，以及金額尾端的零。

每個案例套用一到三種變異，各有自己的子種子。發現會被**縮減**到仍能重現的單一變異，並以計數去重。相同的 `-seed` 一定產生相同的案例。

## 安裝

```bash
go install github.com/Jest-Test-Team/web3.0-sec/go/travelrule-fuzzer/cmd/travelrule-fuzzer@latest   # 或：ceg trfuzz …
```

## CLI

```bash
travelrule-fuzzer run -mode validate -cases 2000 -seed 42 -out findings/     # 內嵌 H8
travelrule-fuzzer run -mode decide -cases 1000                                # 轉移（基準政策）
travelrule serve -listen 127.0.0.1:8088 &                                    # 以 HTTP 提供的 H8，或任何廠商端點
travelrule-fuzzer run -mode validate -target http://127.0.0.1:8088 -diff embedded -token "$TOKEN"
travelrule-fuzzer replay -mode validate findings/001-invalid_accepted.json    # 重新執行單一輸入
```

結束代碼：0 正常、1 錯誤、2 用法錯誤、3 有達到 `-fail-on`（預設 `high`）的發現。`replay` 遇到當機時 exit 3。

驗證預設使用完整 payload 檢查（發起人、受益人與雙方 VASP 都必須存在；設定 `-complete=false` 可放寬），`-today` 會啟用「出生日期
必須在過去」的檢查。種子已內建；可用 `-seeds file.json`（可重複）加入自己的種子。

## Go 原生模糊測試

```bash
go test -run x -fuzz FuzzValidate -fuzztime 5m ./fuzz
```

任何引擎當機都會讓測試框架失敗。第一次執行就找到一個輸入編碼的邊界案例，已保留在 `fuzz/testdata` 作為迴歸種子。目前狀態：內嵌
H8 引擎通過 730 000 次原生執行，以及每次 CI 的 400 個 validate 案例加 300 個 decide 案例，零發現。測試套件也證明了每個判定準則
都會在刻意損壞的目標上觸發。
