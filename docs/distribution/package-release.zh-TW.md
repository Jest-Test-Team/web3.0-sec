[English](package-release.md) | **繁體中文**

# 發布 npm 套件、Rust crate 與 Go 模組

在 `Jest-Test-Team/web3.0-sec` 的 `main` 上使用 **Release packages**（`.github/workflows/release-packages.yml`）。每次觸發只處理一個通道，push 與 tag 不會觸發它。每個發布工作都需要同一個 commit 上成功的預檢，以及其 GitHub environment 中的核准。

## 觸發

1. 提交並合併要發布的原始碼。npm：把六個來源套件的版本設為發布版本，並更新兩個 MCP manifest 中的 `workspace:^` 需求；以 pnpm 9.10.0 重新產生 `pnpm-lock.yaml` 並審閱。Rust：設定 workspace 版本以及每個已審閱的本地 crate 相依版本，包括 workspace 的 `ceg-types` 相依；重新產生並審閱 `Cargo.lock`。Go：在選定的 `go.mod` 檔案中設定每個儲存庫內部相依的版本，並更新 `go.work` 中對應的版本。已發布的 `go.mod` 不得包含只供 workspace 使用的 replace 與 exclude。這些步驟都不會改變既有 N2 發布器的目標。
2. 觸發工作流程。它發布 GitHub 為觸發的 ref 解析出的 commit（`github.sha`），該次執行的每個工作都會取得並驗證同一個 commit，因此沒有 commit 輸入。每個要求的通道分別執行，先以 `publish=false` 執行。把 `npm` 換成 `rust` 或 `go`，並使用 manifest 中實際記錄的版本（目前為 `0.1.2`）。試跑（`publish=false`）可以從其他分支觸發以測試變更；`publish=true` 只接受 `main`。

   ```sh
   gh workflow run release-packages.yml -R Jest-Test-Team/web3.0-sec --ref main \
     -f channel=npm -f version=0.1.0 -f publish=false
   ```

3. 審閱摘要、日誌與產出物。預檢日誌會列出它驗證的 commit。對已初始化的通道，以相同版本與 `publish=true` 重跑，然後核准 environment 部署。若試跑之後 `main` 已前進，新的執行會發布新的 HEAD。要重試先前某次執行的 commit，請重跑該次執行中失敗的工作，它們會保留原本的 commit。檢查失敗時會印出錯誤註記，指出錯誤的輸入、ref 或 manifest 版本。工作流程以 commit 固定 Actions 版本，並使用 Node 24.20.0 搭配 npm 11.19.0、pnpm 9.10.0、Rust 1.100.0 與 Go 1.27.1。建置與測試在沒有 registry 憑證、也沒有 GitHub 寫入權限的情況下執行。
4. 設定 GitHub environment `package-release`（npm 與 Rust）與 `go-release`（Go）。限制只能從 `main` 分支部署，並在支援時加入必要審閱者。Go 需要在適用的儲存庫規則下，允許本儲存庫的 Actions token 建立所列的 tag。工作流程以該工作的 `GITHUB_TOKEN`（`contents: write`）執行。Go 使用 Git ref，沒有 Go registry token。

## npm 組織 `@jef-ai`

來源 workspace 名稱沒有 scope。工作流程保留這些名稱，只把下列已審閱的產出物依所示順序發布到組織的公開命名空間。其打包步驟使用 pnpm workspace lock、驗證 pnpm 對 workspace 範圍的解析、移除僅供原始碼使用的 export 條件，並執行 import 冒煙測試。打包後的 manifest 透過 npm alias 把既有的相依 import 名稱對應到精確的 scoped 版本。使用者 import scoped 名稱，例如 `import { IntelClient } from "@jef-ai/crypto-intel-sdk"`。安裝後的 CLI 指令名稱與來源 manifest 相同。

| 來源目錄 | Registry 名稱 | Workspace 執行期相依 |
| --- | --- | --- |
| `packages/sdk-typescript` | `@jef-ai/crypto-intel-sdk` | 無 |
| `packages/evidence` | `@jef-ai/ceg-evidence` | 無 |
| `packages/intent` | `@jef-ai/ceg-intent` | 無 |
| `packages/signing` | `@jef-ai/ceg-signing` | 無 |
| `packages/mcp-server` | `@jef-ai/crypto-intel-mcp` | `@jef-ai/crypto-intel-sdk` |
| `packages/investigation-mcp` | `@jef-ai/crypto-investigation-mcp` | `@jef-ai/ceg-evidence`、`@jef-ai/crypto-intel-mcp`、`@jef-ai/crypto-intel-sdk` |

2026-12-12 的公開 registry 查詢對 scoped 與對應的無 scope 名稱都回傳 HTTP 404。請以有權限的帳號在 [jef-ai 組織設定](https://www.npmjs.com/settings/jef-ai)中確認套件所有權或名稱是否可用。404 無法確認私有套件的狀態，也無法證明擁有命名權。

私有 workspace `@ceg/mcp-core`、`@chain-evidence-guard/types` 與 `@chain-evidence-guard/wasm-host` 維持私有。`n8n-nodes-crypto-intel` 暫緩發布，需等待一個真實且有人監看的作者 email，並另外決定 scoped n8n 上架相容性。既有的 [N2 工作流程](../../.github/workflows/release-invest-eval.yml) 保留其無 scope 的 `crypto-invest-eval` 與 `n8n-nodes-crypto-invest-eval` 套件。n8n N2 manifest 在首次發布前同樣需要有人監看的作者 email。工作流程不會打包儲存庫根目錄、`security-test/` 或 security-test 工具。

### npm 初始發布與發布者座標

npm 組織中有權限的成員必須先建立每個套件，才能設定其套件層級的受信任發布者。請與組織擁有者確認權限，使用啟用 2FA 且具組織發布權限的帳號，然後下載並審閱已核准的初次試跑所產生的 **npm-release** 產出物。在其解壓目錄中使用確切的 tarball。以下指令是 `0.1.0` 版本的手動公開發布，不會產生 GitHub 工作流程來源證明（provenance）。

```sh
release_npm_config=$(mktemp)
npm login --registry https://registry.npmjs.org --userconfig "$release_npm_config"
for name in crypto-intel-sdk ceg-evidence ceg-intent ceg-signing crypto-intel-mcp crypto-investigation-mcp; do
  npm publish "./jef-ai-$name-0.1.0.tgz" --ignore-scripts --access public \
    --registry https://registry.npmjs.org --userconfig "$release_npm_config" || break
done
npm logout --registry https://registry.npmjs.org --userconfig "$release_npm_config"
rm -f "$release_npm_config"
```

在每個套件的 **Settings → Trusted Publisher** 中選擇 **GitHub Actions**。GitHub 組織設為 `Jest-Test-Team`、儲存庫 `web3.0-sec`、工作流程檔名 `release-packages.yml`、environment `package-release`。在允許的動作中啟用直接 `npm publish`。請在第一次 OIDC 發布前不久才設定發布者，因為 npm 要求設定後兩天內必須首次成功使用。第一次實際 OIDC 上傳請使用下一個預定版本。工作流程會要求 npm provenance，這需要在 GitHub 託管的公開儲存庫中成功發布。本機試跑不會測試 npm OIDC，也不會測試針對 64 字元 commit 產生的 Sigstore 證明。

若發布中途停止，請檢查原本的執行與 registry 紀錄，並重跑其失敗的發布工作。對每個套件，工作流程要求已有套件層級的回應、檢查確切的發布版本，且只有在 registry 的 `dist.integrity` 與已驗證的 tarball 相符時才略過。公開套件紀錄能成功解析但缺少該版本時，可以發布。套件 404、摘要不符、HTTP 授權或頻率限制錯誤、逾時或格式錯誤的回應都會停止發布。發布失敗原因不明時，請等 registry 中繼資料穩定後檢查確切版本再重跑。若某版本已被不同內容佔用，請調查所有權並發布修正後的新版本。

參見 [npm 組織 scoped 公開套件](https://docs.npmjs.com/creating-and-publishing-an-organization-scoped-package/)與 [npm 受信任發布](https://docs.npmjs.com/trusted-publishers/)。

## crates.io

選定的發布順序為 `ceg-jcs`、`ceg-types`、`ceg-wasm-abi`、`ceg-signing`、`ceg-evidence`、`ceg-evidence-verifier`、`ceg-intent`、`ceg-policy`。`ceg-wasm-abi` 需要 `ceg-types`。`ceg-signing` 需要 `ceg-jcs`。`ceg-evidence` 及其驗證器使用 `ceg-types`、`ceg-jcs` 與 `ceg-signing`，驗證器還使用 `ceg-evidence`。`ceg-intent` 與 `ceg-policy` 使用 `ceg-jcs` 與 `ceg-signing`。

N2 發布器也會發布 `ceg-jcs`（與 `crypto-invest-eval` 一起），`ceg-jcs` 對兩個工作流程都設有受信任發布者。本工作流程把 `ceg-jcs` 與其他 crate 一起打包與驗證，並在公開 sparse index 中缺少該發布版本時第一個發布它。若 N2 工作流程已發布該版本，只有在該版本未被 yank 且其 checksum 等於已驗證的本地 crate 時，發布才會繼續。不符時會在任何上傳前停止執行，因此共用的版本請從同一個 commit、經由任一路徑發布。`ceg-wasm` 明確設為 `publish = false`。

### Rust 初始發布與發布者座標

2026-12-12 的公開 sparse index 對所有已審閱的 crate 與 `ceg-jcs` 都回傳 404。請在 crates.io 上確認名稱與所有權。OIDC 無法建立新的 crate。有權限的操作者必須在已核准的 SHA 上驗證 Rust 產出物工作、使用該 SHA 的乾淨 checkout，並從該 checkout 透過 Cargo 進行初始發布。請先由 N2 維護者建立 `ceg-jcs`。對每個缺少的選定 crate，使用有權發布新 crate 的短效 crates.io token，透過操作者的機密環境提供給 Cargo。依序執行以下指令。Cargo 會等到 index 可見後才繼續。失敗時停止、確認確切的 index 狀態，再從第一個缺少的 crate 繼續。完成後撤銷初始發布憑證。

```sh
export RUSTUP_TOOLCHAIN=1.100.0
for crate in ceg-types ceg-wasm-abi ceg-signing ceg-evidence ceg-evidence-verifier ceg-intent ceg-policy; do
  cargo publish --locked --registry crates-io -p "$crate" || break
done
```

在每個已初始發布的 crate 的 **Settings → Trusted Publishing** 中，新增一個 **GitHub** 發布者：擁有者 `Jest-Test-Team`、儲存庫 `web3.0-sec`、工作流程檔名 `release-packages.yml`、environment `package-release`。第一次實際 OIDC 上傳請使用下一個預定版本。工作流程只在檢查過所有選定 crate 的紀錄後，才產生短效的 crates.io token。Cargo 以凍結的 lock 打包固定的原始碼，並在需要憑證的發布步驟中略過建置驗證。每次上傳前，工作流程會把單一 crate 的 Cargo 套件與已驗證的多 crate 產出物比對。先前的預檢在沒有憑證的情況下打包並建置這些 crate。

重新開始時，只有在版本存在、未被 yank，且其 sparse index checksum 與預檢的 crate 相符時才會略過。不符會停止執行。若 checksum 不同，請取得 registry 封存檔並與原本的執行比對內容後再復原。Cargo 1.100.0 在這個 SHA-256 checkout 中省略了 `.cargo_vcs_info.json`。工作流程把來源 SHA 與每個 checksum 保存在 Rust 產出物的 `release.json` 中。不要重新發布已被佔用的版本。若檢查無法調和，請經由審閱後以新版本發布來解決。crate 紀錄回傳 404 表示需要手動初始發布或所有權驗證。HTTP 403、429 或 5xx 等錯誤絕不會被當作缺少版本而允許重試。

參見 [crates.io 受信任發布](https://crates.io/docs/trusted-publishing)、[Rust Forge 受信任發布](https://forge.rust-lang.org/infra/docs/trusted-publishing.html)與 [crates.io 開發進度更新](https://blog.rust-lang.org/2025/07/11/crates-io-development-update-2025-07/)。

## Go 模組與模組 tag

每個模組路徑為 `github.com/Jest-Test-Team/web3.0-sec/<directory>`。下表為 `0.1.0` 的發布 tag。沒有後綴的模組路徑目前使用 v0 或 v1 版本。`go/ceg` 會 import `go/custody-chaos` 與 `services/payment-gateway`，因此兩者都隨這組 tag 一起標記。其他服務不在發布清單內。

| 目錄 | 確切 tag |
| --- | --- |
| `go/cegtypes` | `go/cegtypes/v0.1.0` |
| `go/wasmhost` | `go/wasmhost/v0.1.0` |
| `go/intel-sdk` | `go/intel-sdk/v0.1.0` |
| `go/evidence` | `go/evidence/v0.1.0` |
| `go/intent` | `go/intent/v0.1.0` |
| `go/signing` | `go/signing/v0.1.0` |
| `go/travelrule` | `go/travelrule/v0.1.0` |
| `go/invest-eval` | `go/invest-eval/v0.1.0` |
| `go/invest-eval/anthropic` | `go/invest-eval/anthropic/v0.1.0` |
| `go/intel-collector` | `go/intel-collector/v0.1.0` |
| `agents/siem-connector` | `agents/siem-connector/v0.1.0` |
| `services/payment-gateway` | `services/payment-gateway/v0.1.0` |
| `go/custody-chaos` | `go/custody-chaos/v0.1.0` |
| `go/ceg` | `go/ceg/v0.1.0` |

[N2 發布檢查清單](n2-invest-eval.zh-TW.md)中的 Go tag 請以本工作流程作為完整一組的一部分發布。預檢會在一個拋棄式 bare Git clone 中建立確切的前綴 tag。它以 `GOWORK=off` 測試每個模組，並使用該 clone 作為兄弟相依來測試模組圖。另一個空的使用端專案會建置從拋棄式 tag 下載的每個模組。這使用 Go 的模組 ZIP 規則，在沒有 workspace 或儲存庫層級檔案的情況下檢查相依解析。預檢也要求選定 SHA 上的每個模組都能直接下載，以及透過 `proxy.golang.org` 下載，且版本與 sum 相符，並使用公開的 checksum 資料庫。

在已核准的寫入工作中，工作流程會再次檢查公開的 SHA 探索、要求 SHA-256 遠端、驗證完整的遠端 tag 集合，並在單次原子 push 之前先執行原子 push 試跑。空 ref lease 保護新的 tag 名稱不被並行建立。tag 集合混雜或某個 tag 指向其他 commit 時，工作會在寫入前停止。若所有 tag 都已等於預期的 commit，工作只檢查探索。Git tag 建立成功與 proxy 探索成功是兩件獨立的事。若 proxy 很慢，請保留不可變的 tag，並重跑失敗的工作以再次探測完整集合。重跑時會從發布 commit 本身執行 `tools/release-go.py`。tag 存在後，它只檢查已標記版本的探索，因為此時 Go 會把裸 commit 解析為該 tag，而 proxy 可能仍回傳較早的偽版本。proxy.golang.org 與 sum.golang.org 每個模組可能需要數十分鐘才會停止提供快取的 `unknown revision`。

2026-12-12，本機 checkout 與 GitHub 儲存庫都回報 SHA-256。protocol-v2 的 ref 讀取宣告了 `object-format=sha256`，Git 2.50.1 接受了全部十二個確切 tag 與空 ref lease 的原子試跑。試跑前後的遠端 tag 列表都是空的，當時沒有任何 Go 發布 tag。Go 1.27.1 在 commit `ff1ce768f6941f29bbd53fc4ca1319c7e5386209f3063672013abd4a290a3a83` 上直接以及從 `proxy.golang.org` 下載了全部十二個公開模組，checksum 相符。獨立檢查找出一項 manifest 修正，已隨本工作流程一併納入：`go/wasmhost` 現在把其 `wazero` import 標為直接相依。穩定 tag 只在拋棄式 SHA-256 儲存庫中測試過；公開的穩定 tag 探索需在實際發布後驗證。依目前直接與 proxy 的結果，不需要 SHA-1 的發布鏡像。若任一路徑不再接受 SHA-256，工作流程會在更新 tag 前停止；屆時需要選擇受支援的替代來源，並在切換前審閱確切的模組路徑與使用端。

參見 [Go 模組發布](https://go.dev/doc/modules/publishing)、[Go Modules 參考](https://go.dev/ref/mod)、[Go 1.27 版本說明](https://go.dev/doc/go1.27)與 [GitHub SHA-256 預覽公告](https://blog.github.com/changelog/2026-12-03-sha-256-git-repositories-are-now-in-public-preview/)。

## 本機驗證

使用來源版本的乾淨 checkout 以及上述工具鏈版本。這些指令只產生本機產出物或進行唯讀的公開查詢。

```sh
actionlint .github/workflows/release-packages.yml
release_scratch=$(mktemp -d)
pnpm install --frozen-lockfile --ignore-scripts
python3 tools/release-packages.py npm-build 0.1.0 "$release_scratch/npm"
RUSTUP_TOOLCHAIN=1.100.0 python3 tools/release-packages.py crate-build 0.1.0 "$release_scratch/rust"
GOTOOLCHAIN=local python3 tools/release-go.py verify v0.1.0 "$(git rev-parse HEAD)"
release_remote_sha=$(git ls-remote origin HEAD | cut -f1)
GOTOOLCHAIN=local python3 tools/release-go.py probe v0.1.0 "$release_remote_sha"
git ls-remote --tags origin
```

2026-12-12 的本機驗證通過了 `actionlint`、一次乾淨的凍結 pnpm 安裝與六次真正的 npm 發布試跑，以及七個發布 crate 與 `ceg-jcs` 的 Cargo 套件建置。Cargo 也產生了位元組完全相同的單一 crate 與多 crate `ceg-jcs` 套件，並通過 `cargo publish --dry-run --locked --no-verify --registry crates-io -p ceg-jcs`。計畫中的 Rust 發布在缺少公開的 `ceg-jcs@0.1.0` 紀錄時停止。在拋棄式 commit 中加入 `wazero` 中繼資料修正後，全部十二個 Go 模組測試與使用端建置都通過。模擬的 registry 錯誤、不符的套件內容與混雜的 Go ref 都在任何寫入前停止。GitHub environment 核准、registry 首次發布、OIDC 驗證與公開穩定 tag 探索仍需由操作者驗證。
