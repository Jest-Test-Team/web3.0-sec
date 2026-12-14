[English](defensive-ci.md) | **繁體中文**

# 防禦性 CI 涵蓋範圍

## 優先順序

1. 以 schema 與合成 fixture 作為 pull request 與 main push 的閘門。依 Draft 2020-12 驗證記錄的範例，並以拒絕案例測試必要欄位與本地 schema 參照。
2. 以原始碼與資料的形式檢查現有的骨架。當修訂版中出現骨架的一部分時，要求所檢查的檔案組完整。
3. 當儲存庫有證據應用程式、穩定的選擇器與所需的執行器時，再加入執行期驗收測試。目前的骨架提供這些起點。

| 測試套件 | 現有斷言與尚待補足之處 |
| --- | --- |
| Robot Framework | [關鍵字資源第 11 行](../tests/robot-framework/resources/chain_evidence_keywords.resource) 發出 HTTP 請求、把回應寫入磁碟，並傳入驗證證據包參數。[測試套件第 15 行](../tests/robot-framework/tests/evidence_collection.robot) 斷言狀態與檔案存在，接著依賴第一個測試的輸出。沒有內容、簽章或 schema 斷言。金鑰佔位值沒有環境變數查詢，收集關鍵字接受一個未使用的金鑰檔參數。執行需要 Robot Framework RequestsLibrary 與證據 API／RPC 合約。CI 工作略過此套件。 |
| Playwright | [設定第 10 行](../tests/playwright/playwright.config.ts) 接受設定的基礎 URL，[第 28 行](../tests/playwright/playwright.config.ts) 預期一個開發伺服器指令。[Spec 第 3 行](../tests/playwright/tests/evidence.spec.ts) 斷言 collect 按鈕可見。骨架沒有可重現的瀏覽器安裝、應用程式、表單送出斷言或證據完整性斷言。CI 以 TypeScript 解析設定與 spec。 |
| Cypress | [設定第 3 行](../tests/cypress/cypress.config.js) 接受設定的基礎 URL。[Spec 第 3 行](../tests/cypress/e2e/evidence.cy.js) 斷言選擇器可見。需要應用程式與 Cypress 安裝才能驗證路由與實際的設定載入。CI 以 CommonJS 解析這些檔案。 |
| Appium | [Spec 第 14 行](../tests/appium/tests/wallet_attestation.spec.js) 啟動 WebDriver 工作階段並斷言按鈕可見。執行需要對應的 App、執行器、Appium／UiAutomator2 驅動程式，以及 Android 裝置或模擬器。沒有關於產生或驗證證明的斷言。CI 解析 JavaScript。 |
| Squish | [Spec 第 6 行](../tests/squish/suites/chain_evidence/test.py) 檢查一個對話框，從未讀取[案例目錄](../tests/squish/suites/chain_evidence/data/cases.tsv)。需要 Squish 授權、測試套件設定、物件對應表與受測應用程式。CI 檢查 Python 語法，以及目錄的標題列、列結構、唯一 ID、非空標題與 HTTP 狀態範圍，但不執行目錄中的情境。 |
| 資安骨架 | 巢狀的[管線第 194 行](../security-test/.github/workflows/security-pipeline.yml) 定義了遠端 DAST，並在第 22 行取得提升的 token 權限。其[彙總第 240 行](../security-test/.github/workflows/security-pipeline.yml) 使用空輸入並捨棄評估器的結束狀態。[第 34 行](../security-test/src/lib.rs) 的 Rust 閘門也忽略發現數量。巢狀工作流程、示範 crate、掃描器設定與設定的目標都在可呼叫的工作流程之外。 |

## 工作流程範圍

[第 15 行的呼叫端](../.github/workflows/ci.yml) 在既有的 push 與 pull request 事件中加入一個工作。[可重用工作流程](../.github/workflows/ci-sec-check.yml)
不要求任何 token 權限範圍。它使用 GitHub 託管的 Ubuntu 24.04、固定版本的 setup action、Node.js 24、Python 3.12 與固定版本的 Python
wheel。其 fetch 假設對既有的公開 SHA-256 儲存庫有匿名讀取權限。它從 bare 儲存庫讀取選定的 blob，因此沒有 checkout、不安裝專案
相依、不執行儲存庫程式，也不呼叫設定的目標。Schema 參照從記憶體中的登錄表解析。工作只公布固定的群組標籤、計數與結果；省略解析器
摘錄、fixture 值與掃描器產出物。

[轉帳事件](../schemas/fixtures/chain-event-transfer.json) 是依儲存庫事件 schema 驗證的合成資料。拒絕案例涵蓋未知的決策判定、缺少
轉帳金額，以及被參照的地址與來源出處 schema 中缺少的欄位。此檢查測試的是 fixture 合約集合，並不斷言真實的收集器發出了事件、證據包
已被簽署，或服務接受了請求。建議性掃描與舊版掃描器整合並未執行。

## 本機驗證

- `actionlint -no-color .github/workflows/ci.yml .github/workflows/ci-sec-check.yml` 與 `git diff --check` 以 0 結束。
- `actionlint -no-color security-test/.github/workflows/security-pipeline.yml` 以 1 結束。巢狀工作流程在第 85 行第 10 欄有一個靜態語法診斷。
- 在暫存的 SHA-256 bare 儲存庫中，`git fetch --quiet --no-tags --depth=1 <public-origin> <remote-HEAD>` 成功，取得的物件與公開遠端的 HEAD 相符。
- 以本機 Node.js 24.20.0 與 Python 3.12.5，工作流程的驗證器在暫存樹上以 0 結束。它檢查了 14 個 schema、7 個有效 fixture、4 個拒絕
  案例、5 個 JavaScript 或 TypeScript 檔案，以及 Squish 原始碼與 3 列 TSV。
- 對暫存 Git 樹的修改驗證了結束行為：移除所有 Appium 輸入會回報略過並以 0 結束；移除一個 Playwright 輸入、刪除必要的轉帳金額、
  把 fixture blob 改為符號連結，以及複製一個 TSV 案例，各自以 1 結束。無效 fixture 的標記值沒有出現在輸出中。

要在本機重現驗證器，請在儲存庫根目錄以 Node.js 24、Python 3.12、支援 YAML 的 Ruby，以及支援 SHA-256 的 Git 執行以下指令。暫存
儲存庫會包含 checkout 中存在的本機骨架檔案；CI 只能看到取得的修訂版中的檔案。

```sh
scratch=$(mktemp -d)
git init --quiet --bare --template= --object-format=sha256 "$scratch/defensive.git"
git -C "$scratch/defensive.git" --work-tree="$PWD" add -- schemas \
  tests/playwright tests/cypress tests/appium tests/squish
tree=$(git -C "$scratch/defensive.git" write-tree)
ruby -ryaml -e '
  steps = YAML.load_file(ARGV[0]).fetch("jobs").fetch("fixtures").fetch("steps")
  puts steps.find { |step| step["name"] == "Install JSON Schema validator" }.fetch("run")
' .github/workflows/ci-sec-check.yml > "$scratch/install.sh"
ruby -ryaml -e '
  steps = YAML.load_file(ARGV[0]).fetch("jobs").fetch("fixtures").fetch("steps")
  puts steps.find { |step| step["id"] == "validate" }.fetch("run").sub("FETCH_HEAD", ARGV[1])
' .github/workflows/ci-sec-check.yml "$tree" > "$scratch/check.sh"
RUNNER_TEMP="$scratch" bash -e "$scratch/install.sh"
(cd "$scratch" && RUNNER_TEMP="$scratch" bash -e check.sh)
```

GitHub Actions 上的執行仍未驗證。
