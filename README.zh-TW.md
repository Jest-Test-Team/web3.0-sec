[English](README.md) | **繁體中文**

# ChainEvidence Guard

為 AI 代理（AI agents）與數位資產營運打造的開源資安與可驗證證據基礎設施。

ChainEvidence Guard 是一個 monorepo，包含 **22 個可獨立發布的產品**，也能組合成一套整合式堆疊。每個產品都有自己的套件
（Rust crate、Go 模組、npm 套件、MCP 伺服器、n8n 節點或代理程式）、自己的 README 與測試，而且**每個產品都有命令列工具**；
整合式 `ceg` CLI 涵蓋全部產品。共用邏輯只用 Rust 撰寫一次，再編譯成 WebAssembly 供 TypeScript 與 Go 使用，不會重複實作。

> **免責聲明：** 第三方情資 API 的供應者整合（包含 `bcs` 供應者）皆為非官方實作，與各該廠商無任何隸屬或背書關係。
> 本儲存庫中的範例資料（地址、安全公告、政策）僅供示意。

- [安裝](#安裝) · [快速開始](#快速開始) · [產品](#產品) · [CLI 參考](#cli-參考) ·
  [自行架設](#自行架設) · [開發](#開發) · [文件](#文件)

## 安裝

| 需求 | 指令 |
|---|---|
| **`ceg`，涵蓋全部 22 個產品**（從原始碼建置；Go ≥ 1.25，`GOTOOLCHAIN=auto` 會自動下載鎖定的工具鏈版本） | `git clone https://github.com/Jest-Test-Team/web3.0-sec && cd web3.0-sec && go build -o bin/ceg ./go/ceg && export PATH=$PWD/bin:$PATH` |
| 已發布的 `ceg` v0.1.1 | `go install github.com/Jest-Test-Team/web3.0-sec/go/ceg@v0.1.1`：包含 `intel`、`collect`、`evidence`、`eval`、`chaos`、`sign`、`pay`、`intent`、`siem`、`travelrule`；其餘模組會在下一個版本發布，在那之前請從原始碼建置 |
| 單一產品的 CLI | `go install github.com/Jest-Test-Team/web3.0-sec/<模組>/cmd/<名稱>@latest`（模組路徑見[產品](#產品)） |
| npm 套件 | `npm i -g @jef-ai/crypto-intel-sdk`（`crypto-intel`）、`@jef-ai/ceg-evidence`、`@jef-ai/ceg-intent`、`@jef-ai/ceg-signing`；MCP 伺服器：`npx -y @jef-ai/crypto-intel-mcp`、`npx -y @jef-ai/crypto-investigation-mcp` |
| Rust CLI | `cargo install ceg-evidence-verifier`（`ceg-evidence`）、`ceg-intent`、`ceg-policy`、`ceg-signing`（`ceg-sign`）；從原始碼：`cargo install --path crates/forensic-parsers`（`ceg-parse`）、`crates/supply-chain-scanner`（`ceg-supply-chain`）、`crates/attestation-verifier`（`ceg-attest`） |
| Docker | `docker build -f infro/docker/ceg.Dockerfile -t ceg . && docker run --rm ceg modules` |
| 以服務形式部署整個平台 | [`infro/`](infro/README.zh-TW.md)：Docker Compose、Helm、Kubernetes 清單、Terraform（任何叢集或 AWS EKS） |

## 快速開始

五分鐘、離線、不需要 API 金鑰（情資供應者預設為確定性的模擬資料集）：

```sh
git clone https://github.com/Jest-Test-Team/web3.0-sec && cd web3.0-sec
go build -o bin/ceg ./go/ceg && export PATH=$PWD/bin:$PATH
ceg modules                                     # 22 個產品與各自的指令
ceg intel risk ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874         # E1：風險分數、標籤、制裁名單
ceg intent verify go/intent/examples/permit-phishing-request.json          # H2：REJECTED，exit 3
ceg travelrule decide go/travelrule/examples/transfer-sanctioned.json      # H8：REJECT，exit 4
ceg supplychain scan -format text crates/supply-chain-scanner/examples/risky-project   # H7：13 項發現，exit 3
ceg evidence keygen -o analyst.json
ceg timeline build -i go/timeline/examples/collector-events.jsonl -i go/timeline/examples/siem-alerts.jsonl \
    -html timeline.html -seal case.bundle.json -key analyst.json      # N9 時間軸封存為 N1 證據包
ceg evidence verify case.bundle.json -trust-key analyst.pub.json            # N1：PASS，exit 0
```

以單一 TLS 閘道啟動平台的所有服務：

```sh
make infro-up            # = infro/compose/scripts/init.sh + docker compose up（https://localhost:8443）
make infro-smoke         # 17 項端對端檢查
make infro-down
```

## 產品

| 代號 | 產品 | CLI | 程式碼 |
|---|---|---|---|
| E1 | crypto-intel-sdk 加密情資 SDK | `ceg intel` · `crypto-intel`（npm） | `packages/sdk-typescript`、`go/intel-sdk` |
| E2 | crypto-intel-mcp 加密情資 MCP | `ceg mcp intel` · `npx -y @jef-ai/crypto-intel-mcp` | `packages/mcp-server` |
| E3 | n8n-nodes-crypto-intel n8n 節點 | `ceg n8n install` / `ceg n8n workflow` | `packages/n8n-nodes-crypto-intel` |
| E4 | crypto-intel-collector 情資收集器 | `ceg collect` · `intel-collector` | `go/intel-collector` |
| N1 | 可驗證證據引擎 | `ceg evidence` · `ceg-evidence`（Rust）· `ceg-evidence-js` | `crates/evidence-core`、`crates/evidence-verifier`、`go/evidence`、`packages/evidence` |
| N2 | 加密貨幣調查 AI 評測 | `ceg eval` · `crypto-invest-eval` | `crates/invest-eval-core`、`go/invest-eval`、`packages/invest-eval`、`packages/n8n-nodes-crypto-invest-eval`、`benchmark/ai-investigation` |
| N3 | 託管混沌工程 | `ceg chaos` · `custody-chaos` | `go/custody-chaos`、`benchmark/custody-resilience` |
| N4 | 時態情資引擎 | `ceg temporal` · `temporal-intel` | `services/temporal-intel` |
| N5 | 旅行規則一致性模糊測試 | `ceg trfuzz` · `travelrule-fuzzer` | `go/travelrule-fuzzer` |
| N6 | 後量子證據簽章 | `ceg sign` · `ceg-sign`（Rust）· `ceg-sign-js` | `crates/crypto-signing`、`go/signing`、`packages/signing` |
| N7 | 鑑識解析器安全 | `ceg parse` · `ceg-parse`（Rust） | `crates/forensic-parsers`、`go/forensic` |
| N8 | 錢包執行環境證明 | `ceg attest` · `runtime-attestation` · `ceg-attest`（Rust） | `agents/runtime-attestation`、`crates/attestation-verifier` |
| N9 | 鑑識時間軸關聯器 | `ceg timeline` · `timeline` | `go/timeline` |
| N10 | 鏈上風險差異測試 | `ceg riskdiff` · `risk-diff` | `go/risk-diff` |
| H1 | 代理支付防火牆 | `ceg pay` · `payment-gateway` · `ceg-payment-firewall-mcp` | `services/payment-gateway`、`packages/payment-firewall`、`crates/payment-client` |
| H2 | 交易意圖驗證器 | `ceg intent` · `intent-verifier` · `ceg-intent`（Rust） | `crates/intent-verifier`、`go/intent`、`packages/intent` |
| H3 | 鏈上 SIEM 連接器 | `ceg siem` · `siem-connector` | `agents/siem-connector`、`integrations/ocsf` |
| H4 | 穩定幣風險引擎 | `ceg stablecoin` · `stablecoin-risk` | `services/stablecoin-risk` |
| H5 | 區塊鏈調查 MCP | `ceg mcp investigation` · `npx -y @jef-ai/crypto-investigation-mcp` | `packages/investigation-mcp` |
| H6 | 跨鏈風險監控 | `ceg crosschain` · `crosschain-monitor` | `agents/crosschain-monitor` |
| H7 | 智慧合約供應鏈掃描器 | `ceg supplychain` · `ceg-supply-chain`（Rust） | `crates/supply-chain-scanner`、`go/supplychain` |
| H8 | 旅行規則政策引擎 | `ceg travelrule` · `travelrule` · `ceg-policy`（Rust） | `crates/policy-engine`、`go/travelrule` |
| ★ | ChainEvidence Guard 整合式堆疊 | `ceg` | `go/ceg`（CLI）、`infro/`（閘道與部署） |

## CLI 參考

以下列出每個產品的指令與實際範例。所有指令都在儲存庫根目錄、`ceg` 位於 `PATH` 的情況下實際執行過；
`tools/check-readme-cli.sh` 會重新執行每個標記為 `cli-check` 的區塊並比對結束代碼。每個子指令都支援 `ceg <模組> help`；
上表中的獨立執行檔接受相同的指令（例如 `ceg temporal query …` 等同於 `temporal-intel query …`）。

**結束代碼（所有產品通用）：** `0` 正常／核准／可信 · `1` 錯誤、輸入無效或驗證失敗 · `2` 用法錯誤（H2 另表示需要人工審查） ·
`3` 有達到 `-fail-on` 門檻的發現、遭拒絕或不可信 · `4` H8 拒絕／H1 需要加強驗證（step-up）。

### ★ ceg

```sh
ceg modules          # 所有產品、是否可用及其指令
ceg version
ceg <module> help    # 單一模組的用法
```

### E1 crypto-intel-sdk：`ceg intel`

從可插拔的供應者取得正規化的風險、標籤、制裁、行為與資金流向。以
`CEG_INTEL_PROVIDERS=mock,ofac,bcs,evm,esplora,trongrid,ceghttp` 選擇供應者（預設 `mock`），詳見 [`go/intel-sdk`](go/intel-sdk/README.zh-TW.md)。

<!-- cli-check:begin -->
```sh
ceg intel risk ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874
ceg intel labels ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874
ceg intel sanctions ethereum 0x8589427373d6d84e98730d7795d8f6f8731fda16
ceg intel fund-flow ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874
ceg intel behavior ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874
```
<!-- cli-check:end -->

```sh
ceg intel serve -addr 127.0.0.1:8080 -api-key "$KEY"     # 以設定的供應者提供 Intelligence API
crypto-intel risk ethereum 0xd3df…f874                    # npm 版（@jef-ai/crypto-intel-sdk）的同一功能
```

### E2 crypto-intel-mcp：`ceg mcp intel`

把 E1 提供給 AI 代理的 MCP 伺服器：唯讀工具、政策檔、稽核日誌，HTTP 模式使用雜湊後的 bearer token。需要 Node.js 20 以上。

```sh
ceg mcp intel --help
claude mcp add crypto-intel -- npx -y @jef-ai/crypto-intel-mcp --audit -          # stdio，用於 Claude Code
ceg mcp intel hash-token "$TOKEN"                                                    # tokens.json 用的 SHA-256
ceg mcp intel --http 8787 --tokens tokens.json --policy policy.json --audit audit.jsonl   # Streamable HTTP
```

### E3 n8n-nodes-crypto-intel：`ceg n8n`

<!-- cli-check:begin -->
```sh
ceg n8n workflow -o screen.workflow.json     # 地址篩查範例工作流程
```
<!-- cli-check:end -->

```sh
ceg n8n install                              # 從本儲存庫建置節點並安裝到 ~/.n8n/nodes（需要 pnpm、npm）
n8n import:workflow --input=screen.workflow.json                 # 接著重新啟動 n8n
```

### E4 crypto-intel-collector：`ceg collect`

輪詢情資供應者與區塊鏈，輸出正規化的 `ceg.event/1` JSON lines（檔案、webhook、標準輸出）。

<!-- cli-check:begin -->
```sh
ceg collect -kinds                                                     # 事件種類
ceg collect -config go/intel-collector/examples/mock-only.json -once   # 執行一輪，事件輸出到 stdout
```
<!-- cli-check:end -->

### N1 可驗證證據引擎：`ceg evidence`

內容定址的證據包，具備簽章、監管鏈（chain of custody）、鏈上錨定、RFC 3161 時間戳記與 CASE/UCO 匯出。

<!-- cli-check:begin -->
```sh
ceg evidence keygen -o analyst.json                       # analyst.json（0600）+ analyst.pub.json
ceg timeline build -i go/timeline/examples/collector-events.jsonl -seal case.bundle.json -key analyst.json -case-id CASE-1 -o timeline.json
ceg evidence verify case.bundle.json -trust-key analyst.pub.json          # PASS，exit 0
ceg evidence custody case.bundle.json -action transferred -actor alice -key analyst.json
ceg evidence digest case.bundle.json
ceg evidence export-case case.bundle.json > case.jsonld
sed 's/"CASE-1"/"CASE-2"/' case.bundle.json > tampered.json
ceg evidence verify tampered.json -trust-key analyst.pub.json             # 摘要 FAIL，exit 1
```
<!-- cli-check:end -->

連接區塊鏈時（例如以 `make infra-up` 啟動本機 anvil）：

```sh
ceg evidence collect -rpc http://127.0.0.1:8545 -tx 0x… -case-id C1 -title Demo -key analyst.json -o bundle.json -with-intel
ceg evidence verify bundle.json -anchor-rpc http://127.0.0.1:8545 -trust-key analyst.pub.json -strict
```

### N2 加密貨幣調查 AI 評測：`ceg eval`

包含 130 個確定性調查案例的基準測試（可呼叫工具的模擬世界、評分、HTML 報告、封存結果）。

<!-- cli-check:begin -->
```sh
ceg eval generate -o dataset.json                       # 30 個情境、130 個案例
ceg eval run -agent baseline -o base.jsonl              # 基準代理（另有 oracle、http、chat、anthropic）
ceg eval score -o report.json -html report.html base.jsonl
ceg eval score -min-score 0.9 base.jsonl                # 低於門檻時 exit 1
```
<!-- cli-check:end -->

`ceg eval run -agent anthropic` 可評測 Claude 模型（設定 `ANTHROPIC_API_KEY`），詳見 [`go/invest-eval`](go/invest-eval/README.zh-TW.md)。

### N3 託管混沌工程：`ceg chaos`

<!-- cli-check:begin -->
```sh
ceg chaos run -out chaos-report benchmark/custody-resilience/scenarios   # 27 個故障情境、5 項不變量；任何違反都會失敗
```
<!-- cli-check:end -->

含 anvil、Toxiproxy 與 SoftHSM2 的完整實驗環境：`make chaos-lab`。

### N4 時態情資引擎：`ceg temporal`

雙時態（有效時間 + 記錄時間）標籤儲存，回測時絕不會看到當時還沒人知道的標籤。

<!-- cli-check:begin -->
```sh
ceg temporal ingest -store labels.db.jsonl -backfill services/temporal-intel/examples/labels.jsonl
ceg temporal query -store labels.db.jsonl -as-of 2026-04-01T00:00:00Z ethereum 0x000000000000000000000000000000000000aaaa
ceg temporal query -store labels.db.jsonl -as-of 2026-04-01T00:00:00Z -known-at 2026-06-01T00:00:00Z ethereum 0x000000000000000000000000000000000000aaaa
ceg temporal history -store labels.db.jsonl ethereum 0x000000000000000000000000000000000000aaaa
```
<!-- cli-check:end -->

第一個查詢沒有 `mixer-deposit` 標籤：它自 2026-03-01 起有效，但 2026-05-10 才被記錄；第二個（事後回顧）查詢則會包含它。
`ceg temporal serve -postgres "$DATABASE_URL" -read-key … -write-key …` 提供 H5 使用的 HTTP API。

### N5 旅行規則一致性模糊測試：`ceg trfuzz`

<!-- cli-check:begin -->
```sh
ceg trfuzz mutators                                         # 變異器目錄
ceg trfuzz run -mode validate -cases 300 -seed 1 -o fuzz.json   # 內嵌的 H8 引擎
ceg trfuzz run -mode decide -cases 200 -seed 1 -out corpus      # 發現會存成可重現的輸入
```
<!-- cli-check:end -->

`-target http://host:8080 -token T` 可對任何提供 H8 HTTP API 的服務進行模糊測試；`-diff` 比較兩個實作。

### N6 後量子證據簽章：`ceg sign`

混合式後量子簽章（ML-DSA-65 + Ed25519），支援情境綁定、門檻簽章與簽署清單。

<!-- cli-check:begin -->
```sh
ceg sign algorithms
ceg sign keygen -alg ml-dsa-65+ed25519 -out pq.json
ceg sign pubkey pq.json > pq.pub.json
ceg sign sign -key pq.json -context ceg/report -out README.sig.json README.md
ceg sign verify -trust pq.pub.json -context ceg/report -sig README.sig.json README.md     # exit 0
ceg sign verify -trust pq.pub.json -context other -sig README.sig.json README.md         # 情境錯誤，exit 1
```
<!-- cli-check:end -->

### N7 鑑識解析器安全：`ceg parse`

有界限且不會 panic 的解析器，支援 RLP、EVM 交易（legacy、2930、1559、4844、7702）、ABI calldata 與比特幣交易；
惡意輸入會以帶代碼的錯誤拒絕。

<!-- cli-check:begin -->
```sh
ceg parse evm-tx 0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83
ceg parse abi -sig 'transfer(address,uint256)' 0xa9059cbb000000000000000000000000d3dfe119538e4c935d507c6d9bb6a336af25f87400000000000000000000000000000000000000000000000000000000000003e8
ceg parse rlp 0xb80100                  # 非正規長度，exit 1
```
<!-- cli-check:end -->

### N8 錢包執行環境證明：`ceg attest`

將錢包或簽署器的執行環境（執行檔、設定檔）量測到 PCR，以 TPM（`-tpm /dev/tpmrm0` 或 swtpm 的 `tcp://`）或軟體金鑰產生
quote，再依參考值驗證。

<!-- cli-check:begin -->
```sh
cp -R agents/runtime-attestation/examples attest-demo
ceg attest keygen -key ak.pem
ceg attest quote -manifest attest-demo/manifest.json -key ak.pem -nonce c0ffee -o evidence.json
ceg attest policy -evidence evidence.json -o policy.json             # 黃金參考值
ceg attest verify -evidence evidence.json -nonce c0ffee -policy policy.json   # 可信，exit 0
echo tampered >> attest-demo/wallet/signer.toml
ceg attest quote -manifest attest-demo/manifest.json -key ak.pem -nonce c0ffee -o evidence.json
ceg attest verify -evidence evidence.json -nonce c0ffee -policy policy.json   # POLICY_MEASUREMENTS，exit 3
```
<!-- cli-check:end -->

`ceg attest serve` 執行遠端驗證服務（`POST /v1/nonce`、`POST /v1/verify`）；`ceg attest attest -server URL` 為代理端。

### N9 鑑識時間軸關聯器：`ceg timeline`

<!-- cli-check:begin -->
```sh
ceg timeline build -i go/timeline/examples/collector-events.jsonl -i go/timeline/examples/siem-alerts.jsonl -i csv:go/timeline/examples/exchange-log.csv@-90s -html timeline.html -csv timeline.csv -o timeline.json
```
<!-- cli-check:end -->

將 E4 事件、H3 警示與時鐘快 90 秒的交易所 CSV 合併為一條時間軸（8 個事件、1 起事件群）。

### N10 鏈上風險差異測試：`ceg riskdiff`

<!-- cli-check:begin -->
```sh
ceg riskdiff run -provider mock -provider dataset:go/risk-diff/examples/vendor-b.json=vendor-b -addresses go/risk-diff/examples/addresses.txt -metamorphic -html riskdiff.html -o riskdiff.json   # 1 項嚴重的制裁判定不一致，exit 3
```
<!-- cli-check:end -->

### H1 代理支付防火牆：`ceg pay`

給 AI 代理使用的 x402／AP2 支付閘道，具備預算、允許清單、冪等性、加強驗證核准與簽署的決策日誌。

<!-- cli-check:begin -->
```sh
ceg pay keygen -out pay.key       # secp256k1 付款金鑰（0600），印出其地址
ceg pay token                     # CEG_PAYMENT_GATEWAY_TOKENS 用的 bearer token
```
<!-- cli-check:end -->

```sh
ceg pay mock &                                                       # 本機 x402 商家與 facilitator
CEG_PAYMENT_GATEWAY_TOKENS=research-bot:$(ceg pay token) ceg pay serve -config services/payment-gateway/examples/gateway.json
ceg pay fetch -config services/payment-gateway/examples/gateway.json -agent research-bot -url http://127.0.0.1:4021/report
ceg pay verify-log -log decisions.jsonl -trust log-key.pub.json
```

### H2 交易意圖驗證器：`ceg intent`

<!-- cli-check:begin -->
```sh
ceg intent verify go/intent/examples/transfer-request.json                 # APPROVED，exit 0
ceg intent verify go/intent/examples/swapped-recipient-request.json        # 收款人與意圖不符，exit 3
ceg intent verify go/intent/examples/permit-phishing-request.json          # 以無上限 Permit 偽裝 Login，exit 3
ceg intent decode -data 0xa9059cbb000000000000000000000000d3dfe119538e4c935d507c6d9bb6a336af25f87400000000000000000000000000000000000000000000000000000000000003e8
```
<!-- cli-check:end -->

`ceg intent approve`／`check` 會把簽署的核准綁定到確切的 payload；`simulate` 與 `proxy` 接受 `-rpc`。

### H3 鏈上 SIEM 連接器：`ceg siem`

<!-- cli-check:begin -->
```sh
ceg siem -rules                       # Web3 偵測規則
ceg siem -demo -format ocsf           # 以腳本模擬的事件通過規則，輸出 OCSF（或 json、cef）
```
<!-- cli-check:end -->

`ceg collect … | ceg siem -config agents/siem-connector/examples/connector.json` 會將即時的 E4 事件送到 Splunk HEC、
Elastic/OpenSearch、syslog CEF 或 webhook。SOC 儀表板位於 `infro/`（`--profile soc`）。

### H4 穩定幣風險引擎：`ceg stablecoin`

<!-- cli-check:begin -->
```sh
ceg stablecoin assess -format text services/stablecoin-risk/examples/healthy.json    # 分數 0，exit 0
ceg stablecoin assess -format text services/stablecoin-risk/examples/stressed.json   # 嚴重：準備金不足、脫鉤；exit 3
ceg stablecoin assess -events services/stablecoin-risk/examples/collector-events.jsonl -fail-on none services/stablecoin-risk/examples/healthy.json
```
<!-- cli-check:end -->

`ceg stablecoin serve -addr 127.0.0.1:8096 -api-key K` 提供 `POST /v1/assess`。

### H5 區塊鏈調查 MCP：`ceg mcp investigation`

透過 MCP 提供案件管理、追蹤、聚類、時間點標籤（N4）與封存證據（N1）。

```sh
ceg mcp investigation --help
claude mcp add crypto-investigation -- npx -y @jef-ai/crypto-investigation-mcp --cases-dir ./cases --key ./analyst.json
CEG_TEMPORAL_URL=http://127.0.0.1:8095 ceg mcp investigation --cases-dir ./cases --key analyst.json
```

### H6 跨鏈風險監控：`ceg crosschain`

<!-- cli-check:begin -->
```sh
ceg crosschain sources -config agents/crosschain-monitor/examples/config.json
ceg crosschain check -config agents/crosschain-monitor/examples/config.json agents/crosschain-monitor/examples/bridge-events.jsonl   # 無擔保鑄造、重放、卡住的轉移；exit 3
```
<!-- cli-check:end -->

`ceg crosschain watch -config c.json -webhook URL` 會對每條設定的鏈輪詢 `eth_getLogs` 並串流輸出警示。

### H7 智慧合約供應鏈掃描器：`ceg supplychain`

<!-- cli-check:begin -->
```sh
ceg supplychain scan -format text crates/supply-chain-scanner/examples/risky-project      # 名稱仿冒、http、浮動參照…；exit 3
ceg supplychain scan crates/supply-chain-scanner/examples/clean-project                    # 0 項發現，exit 0
ceg supplychain scan -advisories crates/supply-chain-scanner/examples/osv-advisories.json -format sarif -o scan.sarif -fail-on none crates/supply-chain-scanner/examples/risky-project
```
<!-- cli-check:end -->

可將 `scan.sarif` 上傳到 GitHub code scanning；`-advisories` 指向 OSV 匯出檔即可離線比對已知漏洞。

### H8 旅行規則政策引擎：`ceg travelrule`

<!-- cli-check:begin -->
```sh
ceg travelrule decide go/travelrule/examples/transfer-eu-hosted.json             # ALLOW，exit 0
ceg travelrule decide go/travelrule/examples/transfer-unhosted-unverified.json   # 錢包驗證前先 HOLD，exit 3
ceg travelrule decide go/travelrule/examples/transfer-sanctioned.json            # REJECT，exit 4
ceg travelrule validate go/travelrule/examples/ivms101-complete.json             # 有效的 IVMS101，exit 0
ceg travelrule validate go/travelrule/examples/ivms101-broken.json               # 7 個錯誤，exit 1
ceg travelrule baseline > policy.json
ceg travelrule lint policy.json
```
<!-- cli-check:end -->

`ceg travelrule sign`／`verify` 處理簽署的政策包，`audit-verify` 檢查雜湊鏈結的稽核日誌，`serve` 執行 HTTP 決策服務。

## 自行架設

[`infro/`](infro/README.zh-TW.md) 可部署整個平台：E1 API、以 HTTP 提供的 E2 與 H5 MCP、N4、H4、H8、H1、N8，加上 SOC 管線
（E4 → H3 → OpenSearch → Grafana）、H6，以及以 CronJob 執行的 N10 與 N3。所有服務都位於單一 Caddy 閘道之後。內容包括
Docker Compose（`make infro-up`）、Helm chart、純 Kubernetes 清單，以及適用於任何叢集或 AWS（VPC、EKS、RDS、ECR、KMS）的 Terraform。

## 開發

```sh
make test            # Rust + Go + TypeScript
make wasm            # 重新建置共用 WASM 模組（可重現的 Docker 建置）
make codegen-check   # 產生的 schema 與型別是最新的
make infra-up && make it    # 整合測試（anvil、Postgres、swtpm…）
make infro-check     # 檢查並驗證 Helm、清單、Compose 與 Terraform
tools/check-readme-cli.sh   # 執行 README.md 與 README.zh-TW.md 中所有 cli-check 區塊
tools/check-docs.sh         # 每份文件都有 zh-TW 翻譯，且相對連結有效
```

工具鏈：Rust 1.100（edition 2024）、Go（工作區 `go.work`）、Node.js 20+ 與 pnpm、Docker。

## 文件

- [架構](docs/architecture.zh-TW.md) · [進度](docs/progress.zh-TW.md) · [安全政策](SECURITY.zh-TW.md)
- [自行架設](infro/README.zh-TW.md) · [套件發布](docs/distribution/package-release.zh-TW.md) · [防禦性 CI](docs/defensive-ci.zh-TW.md) ·
  [非功能性 CI](docs/nonfunctional-ci.zh-TW.md) · [安全測試](security-test/README.zh-TW.md)
- 各產品的 README（路徑見[產品](#產品)）；每份文件旁都有繁體中文版本（`*.zh-TW.md`）。

## 授權

Apache-2.0
