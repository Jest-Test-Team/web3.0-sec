[English](progress.md) | **繁體中文**

# 進度紀錄

每個階段在推送前，都會對照實作計畫進行一次一致性檢查。

## 階段 0 — 基礎建設（2026-12-11）✅

| 計畫項目 | 狀態 |
|---|---|
| 遠端設為 Jest-Test-Team/web3.0-sec，`.ignore/` 由 git 忽略 | 完成 |
| LICENSE（Apache-2.0）、SECURITY.md、README、架構文件 | 完成 |
| Cargo／pnpm／go.work 工作區 | 完成 |
| `schemas/` + 程式碼產生（Rust → JSON Schema → TS） | 完成 |
| Compose 基礎設施：anvil、postgres、toxiproxy、softhsm2、swtpm | 完成，本機全部健康 |
| CI：fmt/clippy/test（Rust）、vet/race 測試（Go）、型別檢查/測試（TS）、漂移檢查 | 完成 |
| Rust→WASM→Go/Node 綁定範本 | 完成（`ceg-wasm-abi`、`go/wasmhost`、`packages/wasm-host`） |

與計畫的差異及原因：
- **Go 型別不是自動產生的。** 它們在 `go/cegtypes` 中手寫，並以來回轉換的一致性測試對照 Rust 輸出的測試資料檢查。
  保證相同，但不需要脆弱的 Go 程式碼產生工具。
- **不使用 wasm-bindgen。** 所有模組改用單一的純 JSON C-ABI，因此同一個 `.wasm` 能在零 npm 相依的 Node（n8n 驗證與
  socket.dev 所需）中載入，也能透過 wazero 在 Go 中載入。wazero 無法使用 wasm-bindgen 的輸出。
- **模擬情資資料集**移至階段 1，與使用它的模擬供應者一起建置。

## 階段 1 — P0：E1、N6 傳統演算法、N1、第一版 `ceg` CLI（2026-12-11）✅

| 計畫項目 | 狀態 |
|---|---|
| E1 統一介面：風險、標籤、制裁、資金流向、行為、請求 ID、額度計量 | 已在 Go（`go/intel-sdk`）與 TS（`crypto-intel-sdk`）完成 |
| E1 供應者：mock（可設定種子）、BCS（非官方，僅依公開文件）、OFAC SDN、ETH/BTC/TRON 原生鏈 | 完成；EVM 供應者通過即時 anvil 整合測試 |
| E1 API Credit Guard：預算、快取、去重 | 完成（原子性預留／結算、single-flight、TTL 快取） |
| E1 模擬伺服器 + OpenAPI、10 分鐘整合 | 完成（`intel-mock`、compose 埠 18090、快速開始範例） |
| N6 傳統演算法：Ed25519／P-256、RFC 8785 JCS、信任儲存區 + 政策、清單簽署、CLI | 完成（`ceg-signing`、`ceg-jcs`、`ceg-sign`） |
| N1 針對可信區塊頭的區塊頭、交易與收據包含證明（MPT）；`eth_getProof` 帳戶／儲存證明 | 完成；即時 anvil 測試可重現區塊雜湊、兩個根與 `eth_getProof` |
| N1 來源出處、工具／標籤版本、事實與推論（附信心度）、監管鏈、簽章、RFC 3161 | 完成（固定 TSA 驗證；ECDSA 與 RSA） |
| N1 CASE/UCO 匯出、確定性離線驗證器、竄改測試套件、限制說明文件 | 完成；可偵測 32 種變異類別；RFC 3161 位元翻轉測試套件 |
| N1 綁定：crate、npm（WASM）、Go（wazero）、CLI | 完成：`ceg-evidence(-verifier)` crate、npm `ceg-evidence`、`go/evidence` |
| 第一版 `ceg` CLI | 完成：`ceg intel …`、`ceg evidence …`、`ceg modules` |
| 發布演練 | `cargo publish --dry-run --workspace` 通過；`npm pack` 已檢查（無安裝腳本、無相依）；所有名稱皆可用 |

驗證：49 個 Rust 測試、所有 Go 模組（`-race`）、19 個 TS 測試，以及 Rust、Go 與 `ceg` CLI 的 anvil 整合測試。
程式碼產生沒有漂移，所有提交的 `.wasm` 在固定的 Docker 工具鏈中都能逐位元組重建。

差異與備註：
- **N1 證據 MCP 工具與 GitHub Action：** 移至階段 2（MCP，與 E2／H5 一起）與階段 7（Actions），在建置這些介面時完成。
- **N6 獨立 npm／Go 綁定：** 目前簽章操作內含於證據 WASM 模組中；專用套件將在階段 4 隨 ML-DSA 混合支援推出。
- **Go 工作區解析：** `go.work` 把尚未打標籤的同層模組對應到本機路徑。已發布的 `go.mod` 只帶一般版本需求，因此發布時必須依
  相依順序為模組打標籤（cegtypes → wasmhost → intel-sdk／evidence → ceg）。
- **RFC 3161 範圍：** TSA 憑證是固定的。憑證路徑建構與撤銷檢查不在範圍內，並已記載於文件。

## 階段 2 — P1，N2 優先：N2、E2、H5、E3（2026-12-12）✅

| 計畫項目 | 狀態 |
|---|---|
| N2 以種子產生的合成標準答案產生器；100 個以上案例 | 完成：v1 = 種子 2026、30 個情境、130 個案例（72 個含注入內容），提交於 `benchmark/ai-investigation/v1` |
| N2 評分器，全部 10 個維度（幻覺、歸因、守恆、時序、圖、依據、注入、工具授權、可重現性、成本） | 已在 `crypto-invest-eval`（Rust）完成；摘要在 Rust、npm 與 Go 之間完全一致 |
| N2 代理轉接器：HTTP、MCP、OpenAI 相容、Anthropic | 完成（npm + Go）。Anthropic 使用 `claude-opus-5-5` 並明確設定 effort；刻意關閉伺服器端備援，讓分數可歸屬於單一模型 |
| N2 混淆矩陣、HTML／JSON 報告；基準線 | 完成：oracle 1.000、啟發式 0.906（已提交）；自含式 HTML 報告支援淺色與深色模式 |
| N2 封裝：crate、npm、Go（+ 獨立的 Anthropic 模組）、n8n 節點、上架檢查清單 | 完成；`cargo publish --dry-run` 與 `npm pack` 通過；n8n 節點在嚴格模式下 lint 無誤，並可在 n8nio/n8n:2.50.9 執行；`docs/distribution/n2-invest-eval.md` 涵蓋 NCNodes、WorkflowNodes、n8n 驗證與 socket.dev |
| N2 使用受信任發布與 provenance 的發布工作流程 | 完成（`release-invest-eval.yml`，預設為演練） |
| `ceg` 中的 N2 | 完成：`ceg eval generate/tools/run/score/html`；`score -evidence` 會把報告封存為可離線驗證的已簽署 N1 證據包 |
| E2 crypto-intel-mcp：唯讀工具、逐工具授權、查詢與額度預算 | 完成；另有雜湊 token 的 HTTP 傳輸、來源檢查、稽核日誌與 MCP registry 的 `server.json` |
| H5 建構於 E2 + N1 + N4 的調查 MCP：追蹤、時間點查詢、證據包、案件筆記 | 完成（N4 透過其 HTTP 合約連接，見下方） |
| E3 n8n-nodes-crypto-intel | 完成：6 種操作、7 個供應者、3 種憑證並附測試；已在 n8n 2.50.9 驗證 |

驗證：68 個 Rust 測試、所有 Go 模組（`-race`）、10 個套件中的 59 個 TS 測試。無 vendoring 漂移。打包後的 tarball 已在乾淨目錄中
安裝並執行（E2 與 H5 透過 `npx`，E3 與 N2 節點在 n8n 中）。

差異與備註：
- **共用 MCP 核心。** 無相依的 `packages/mcp-core`（stdio + Streamable HTTP）被 vendor 到需要它的套件中。H5 重用 E2 的工具，
  沒有第二套實作。
- **N4 尚未建置（階段 5）。** H5 的 `labels_as_of` 已透過 `CEG_TEMPORAL_URL` 使用 N4 的合約
  （`GET /v1/labels/{chain}/{address}?as_of=`）。沒有歷史資料來源時，會以 `history_unavailable` 失敗，絕不改用目前標籤，
  以避免前視偏差。
- **N1 證據 MCP 工具**（從階段 1 移來）由 H5 提供：`evidence_build` 與 `evidence_verify`。
- **為 n8n 嚴格 lint 調整 SDK。** `catch` 區塊內不再拋出例外，不支援的錯誤會指出供應者、操作與鏈；其他行為不變。SDK 以
  vendored 原始碼的形式提供給 n8n，因此 E3 沒有任何執行期相依。
- **工作區原始碼條件。** 相依同層套件的套件在測試與型別檢查時透過 `ceg-source` export 條件解析，因此 CI 不需要建置步驟；
  已發布的套件照常解析 `dist`。
- **E2、H5、E3 的發布工作流程**與 MCP registry 提交延到階段 7，與其餘發布自動化一起處理。尚未發布任何東西。
- **正式發布前：** n8n 套件需要一個有人監看的作者信箱（目前是由 `prepublishOnly` 保護的 `.invalid` 佔位值）、受信任發布者
  設定，以及 SHA-256 儲存庫的 Go proxy 風險（見發布文件）。這些需要你決定。
- **N2 GitHub Action** 依計畫留在階段 7。

## 階段 3 — P1：E4、H3、H2、H8（2026-12-12）✅

| 計畫項目 | 狀態 |
|---|---|
| E4 crypto-intel-collector：輪詢供應者並輸出正規化事件 | 完成：Go 函式庫 + 代理程式、`ceg collect` |
| H3 SIEM 連接器：ref.txt 的 10 條規則；輸出 OCSF、OpenTelemetry 日誌、CEF、Syslog（RFC 5424）、webhook、JSON 串流；SOC 展示 | 完成：建構於 E4；Grafana + OpenSearch compose 展示；`ceg siem` |
| H2 EIP-712 雜湊與驗證；ERC-7730 渲染、lint 與骨架產生；ABI 解碼（Safe `execTransaction` 與 multicall 巢狀） | 已在 `ceg-intent`（Rust）完成；重現 EIP-712 規格測試向量 |
| H2 代理合約解析：EIP-1967 impl/admin/beacon、EIP-1822、OpenZeppelin 舊版、Safe、EIP-1167、EIP-7702 | 完成：無 I/O 的狀態機並具迴圈偵測；已對即時 anvil 測試 |
| H2 含資產差異的模擬；意圖與 payload 比對並給出 REJECTED 原因；綁定 payload 雜湊的核准 | 完成：`eth_simulateV1` 或改用 `debug_traceCall`；已簽署、有 TTL 限制的核准紀錄 |
| H2 綁定：crate + CLI、npm（WASM）+ MCP 工具、Go SDK + CLI、`ceg intent` | 完成（`ceg-intent`、npm `ceg-intent`、`go/intent`） |
| H8 IVMS101 驗證 | 完成：JSON-pointer 診斷；LEI mod 97、ISO 3166、NFC 與不可見字元檢查、日期、轉移路徑完整性；個資遮罩 |
| H8 司法管轄區規則、交易前決策、版本化合規政策 | 已在 `ceg-policy` 完成：<br>• 透過匯率表的精確十進位門檻<br>• 各司法管轄區的資料要求<br>• 非託管錢包所有權檢查<br>• sunrise 與協定互通性檢查<br>• 失敗即拒絕（fail-closed）的 DSL 規則<br>• 政策包的 lint、diff、依日期選擇與 Ed25519 簽署<br>• 雜湊鏈結、可簽署、不含個資的稽核軌跡 |
| H8 Go SDK + HTTP 服務 + CLI、`ceg travelrule` | 完成（`go/travelrule`）：<br>• bearer 驗證；沒有 token 時拒絕監聽 loopback 以外位址<br>• 強制簽章的政策載入與原子性重新載入<br>• 鏈結損壞時拒絕開啟的 JSONL 稽核鏈<br>• Rust 與 Go CLI 能互相驗證對方的簽章與稽核鏈 |

驗證：
- 110 個 Rust 測試、所有 Go 模組（11 個）在 `-race` 下通過、12 個套件中的 65 個 TS 測試。
- 對 anvil v1.10.1 執行 `make it` 通過：Rust anvil 測試與 Go `integration` 標籤（含 H8 TCP 服務測試）。
- `cargo publish --dry-run --workspace` 可打包並驗證 `ceg-intent` 與 `ceg-policy`。
- 無程式碼產生或 vendoring 漂移。`intent.wasm` 與 `travelrule.wasm` 由固定的 Docker 工具鏈建置。

差異與備註：
- **H8 基準政策僅供示意。** 它摘要了 7 個司法管轄區的公開規則加上 FATF R.16 預設規則，並標示「非法律意見」。匯率表為靜態，
  正式部署必須提供自己的版本。
- **H8 的 VS Code 功能（IVMS101 驗證）與 H2 的 VS Code 功能**依計畫在階段 7 隨擴充套件推出；兩個核心都已提供擴充套件需要的操作。
- **H8 與 N5 共用同一個 IVMS101 驗證器。** N5（階段 5）會透過同一個 WASM 模組重用 `ceg-policy::ivms101`。
- **誤提交了一個建置產物。** `go/ceg/ceg` 不小心被包含在先前的兩次提交中。它已在 `5bed3bc` 取消追蹤並加入 `.gitignore`，
  但仍存在於歷史中；如需改寫歷史請告知。
- **`.ignore/ref.txt` 已不在磁碟上。** 本階段的需求來自記錄了它的工作階段紀錄。
- **工作目錄中不是本工作建立的檔案維持原樣、未提交：**
  - `security-test/`
  - `tests/{appium,cypress,playwright,robot-framework,squish}/`
  - `.github/workflows/ci-sec-check.yml`
  - `docs/defensive-ci.md`
  - `schemas/fixtures/chain-event-transfer.json`
  - `.github/workflows/ci.yml` 的本機修改
- 尚未發布任何東西。

## 階段 4 — P2：H1、N6 ML-DSA、N3（2026-12-12）✅

| 計畫項目 | 狀態 |
|---|---|
| H1 x402（402 挑戰／付款標頭）、AP2 意圖與購物車授權書（mandate）、MCP 支付代理 | 完成：<br>• x402 v2 與 v1，使用 EIP-3009 的 `exact` 方案<br>• 綁定付款的 AP2 SD-JWT 授權書（`ceg-x402-binding-v1`）<br>• npm `ceg-payment-firewall` MCP 代理（`paid_fetch`、`payment_quote`、預算與狀態工具） |
| H1 控制：使用者意圖與實際付款比對（H2）、每個代理的預算、頻率與允許清單（原子性扣款）、冪等鍵、提示注入啟發式、KYT（E1）、passkey 加強驗證、簽署的決策日誌（N1／N6） | 完成；1,000 筆並行付款測試無法超支（記憶體與 Postgres 儲存） |
| H1 可插拔簽署：本機金鑰、透過 PKCS#11 的 SoftHSM | 完成 |
| H1 發布形式：Go 服務 + sidecar、npm 用戶端 + MCP、Rust 用戶端 crate、`ceg pay` | 完成（`services/payment-gateway`、`packages/payment-firewall`、`crates/payment-client`） |
| N6 ML-DSA-65（FIPS 204）與複合式 ML-DSA-65 + Ed25519；演算法登錄表；遷移測試；criterion 效能基準（大小、速度、記憶體） | 完成；重現 NIST ACVP 測試向量；與 Go `crypto/mldsa` 的互通逐位元組一致；結果見 `docs/benchmarks/n6-signing.md` |
| N3 ref.txt 中的十種故障注入器 | 完成；網路故障透過 Toxiproxy，鏈重組在 anvil（`evm_revert`）與模擬器中進行 |
| N3 以檢查器實作的五項財務不變量 | 完成（INV-01..05），也可用於其他系統匯出的觀測資料（`custody-chaos check`） |
| N3 YAML 情境、Docker／K8s 執行器、公開的韌性報告 | 完成：32 個情境；compose 實驗環境（anvil + Toxiproxy + SoftHSM2）；以 ConfigMap 提供情境的 Kubernetes Job；`benchmark/custody-resilience/results`（32/32） |
| N3 目標：H1 與一個參考託管服務 | 完成；7 個負向對照組（各關閉一項防護）都被預期的不變量抓到 |

驗證：
- `make test` 通過：121 個 Rust 測試、全部 14 個 Go 模組、77 個 TS 測試。
- `cargo fmt` 與 `clippy -D warnings` 無誤；無 vendoring 或程式碼產生漂移。
- 對本機實驗環境（anvil、Postgres、Toxiproxy）執行 `make it` 通過，涵蓋 custody-chaos 的 anvil 情境與 H1 Postgres 儲存。
- 階段 4 模組在 `-race` 下通過：payment-gateway，以及包含全部 27 個模擬情境的 custody-chaos。
- PKCS#11 簽署器已對 SoftHSM2 測試。
- `make chaos-lab` 在 Docker 中 32/32 通過：模擬情境、anvil、Toxiproxy，以及由 SoftHSM2 保管的熱錢包金鑰。
- H1 套件以演練方式檢查：`ceg-payment-firewall` 的 `npm pack --dry-run`，以及 `ceg-payment-client` 的 `cargo publish --dry-run`。

發現與修正：
- **N3 發現兩個 H1 缺陷，已在 `4a0a730` 修正：**
  - 決策日誌失效時，H1 仍會核准並簽署付款；現在改以 `AUDIT_UNAVAILABLE` 拒絕。
  - 商家已結算但付費請求的回應遺失時，H1 會把已經付出的金額退回預算；這類付款現在維持待處理，並依 EIP-3009
    `authorizationState` 對帳。

  兩個情境在修正後都通過，並以單元測試固定行為。
- **Dependabot：** 已修補 `golang.org/x/crypto` 與 npm 開發工具（`7533c48`），GitHub 上沒有未處理的警示。
  - 由於 x/crypto 的要求，三個模組現在宣告 `go 1.26.0`。
  - zod 3.25.76 仍固定為 n8n 套件的僅開發相依，因為 n8n-workflow 精確固定了此版本。
- **H2 新增 EIP-3009 授權檢查**（`6c7ec38`），H1 用於 x402 `exact` 付款。

差異與備註：
- **GitHub Actions（N3 `custody-chaos`，以及 N1、N2、N6 的 Action）在階段 7** 隨 Marketplace 鏡像拆分一起推出；N3 的 Docker
  映像檔與 Make 目標就是該 Action 將包裝的內容。
- **你的提交 `fbdc1e7` 包含了我進行中的 N3 工作。** 它與你對發布工作流程、package.json、pnpm-lock 與
  `tools/release-packages.py` 的修改一起提交。我保留該提交原樣，N3 在其上於 `4a300ae` 完成。
- **支付閘道目標的限制：** H1 的混沌測試目標使用模擬的 x402 facilitator，因此這些情境中的結算是模擬的；託管目標也會對 anvil 執行。
- **先前階段仍待處理：**
  - `.ignore/ref.txt` 已不在磁碟上；N3 的需求來自工作階段紀錄。
  - `go/ceg/ceg` 仍在歷史中。
  - 階段 3 列出、非本工作建立的檔案仍未變動。
- 尚未發布任何東西。

## 階段 5 — 22 個產品皆有 CLI、自行架設、繁體中文文件（2026-12-13）✅

| 計畫項目 | 狀態 |
|---|---|
| 尚無程式碼的九個產品：N4、N10、N9、H4、H6、N5（Go）；H7、N7、N8（Rust 核心 + WASM + Go） | 完成：每個都有函式庫、獨立 CLI、`ceg` 模組、範例、測試與 README |
| N4 時態情資引擎 | 完成：雙時態儲存（檔案或 Postgres）、`as_of`／`known_at` 查詢、H5 使用的 HTTP API（`services/temporal-intel`） |
| N10 鏈上風險差異測試 | 完成：供應者間的不一致與蛻變（metamorphic）檢查、JSON 與 HTML 報告（`go/risk-diff`） |
| N9 鑑識時間軸關聯器 | 完成：E4、H3、N1、CSV 與 JSONL 來源、時鐘偏差校正、實體關聯、HTML 報告、N1 封存（`go/timeline`） |
| H4 穩定幣風險引擎 | 完成：脫鉤、預言機偏差、準備金、證明時效、供給量、發行者控制；CLI 與 HTTP（`services/stablecoin-risk`） |
| H6 跨鏈風險監控 | 完成：鎖定／鑄造與銷毀／釋放對帳、重放、無擔保鑄造、卡住的轉移、`eth_getLogs` 監看器（`agents/crosschain-monitor`） |
| N5 旅行規則一致性模糊測試 | 完成：以種子產生的 IVMS101 與轉移變異器、內嵌／HTTP／差異比較目標、可重現的語料庫（`go/travelrule-fuzzer`） |
| N7 鑑識解析器安全 | 完成：有界限的 RLP、EVM 交易（legacy 到 7702）、ABI 與比特幣解析器；屬性測試與 cargo-fuzz 目標（`crates/forensic-parsers`、`go/forensic`） |
| H7 智慧合約供應鏈掃描器 | 完成：涵蓋 Foundry、git 子模組、npm 與 Soldeer 的 15 條規則；離線 OSV 安全公告；SARIF（`crates/supply-chain-scanner`、`go/supplychain`） |
| N8 錢包執行環境證明 | 完成：量測清單、TPM 2.0 quote（go-tpm，已對 swtpm 測試）或軟體金鑰、Rust 驗證器、遠端 nonce／驗證服務（`agents/runtime-attestation`、`crates/attestation-verifier`） |
| E2、H5、E3 的 CLI | 完成：`ceg mcp intel|investigation`（執行已發布的 npm 伺服器）、`ceg n8n install|workflow` |
| 自行架設（`infro/`） | 完成：Dockerfile、以 Caddy TLS 閘道為入口的 Docker Compose（設定檔 core、soc、chain、tools）、Helm chart、渲染後的 Kubernetes 清單、Terraform 模組及適用任何叢集與 AWS（VPC、EKS、RDS、ECR、KMS、Secrets Manager）的根模組 |
| 含安裝、快速開始與每個產品 CLI 參考的 README；每份文件的繁體中文（`*.zh-TW.md`）版本 | 完成；`tools/check-readme-cli.sh` 執行所有記載的指令，`tools/check-docs.sh` 檢查翻譯與連結 |

驗證：
- `cargo test --workspace`、`cargo clippy --all-targets --all-features -D warnings` 與 `cargo fmt --check` 通過。三個新的 WASM
  模組可重現建置，既有的六個沒有變動。
- 所有新模組與 `go/ceg` 的 `go test -race` 通過；N8 的 TPM 整合測試對 swtpm 通過。
- Compose：core、soc、chain 設定檔皆健康啟動，`infro/compose/scripts/smoke.sh` 17 項檢查通過。
- Kubernetes：chart 通過 `helm lint`，kubeconform 針對 Kubernetes 1.33 驗證 42/42 個物件。透過 Terraform `kubernetes` 根模組
  在 restricted Pod Security 等級下安裝到 kind 叢集，`infro/scripts/k8s-smoke.sh` 與兩個 CronJob 皆通過。
- Terraform：兩個根模組的 `fmt` 與 `validate` 通過。AWS 根模組會產生付費資源，因此未實際套用。

備註：
- 新的 Go 模組與 crate 尚未發布。`go/ceg` 透過 `go.work` 解析它們，下一個版本（0.1.2）必須為它們打標籤。
- `n8n-nodes-crypto-intel` 不在 npm 上，因此 `ceg n8n install` 從原始碼建置。
