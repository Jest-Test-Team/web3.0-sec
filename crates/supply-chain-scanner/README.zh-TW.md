[English](README.md) | **繁體中文**

# ceg-supply-chain（H7：智慧合約供應鏈掃描器）

掃描 Solidity 專案的相依供應鏈：Foundry 的 `foundry.toml` 與 `remappings.txt`、git 子模組（`.gitmodules`）、Soldeer
（`soldeer.lock`）、npm 與 Hardhat（`package.json`、`package-lock.json`），以及 `pragma solidity` 宣告。回報項目：

| 規則 | 嚴重度 | 偵測內容 |
|---|---|---|
| `INSECURE_TRANSPORT` | high | `http://`／`git://` 來源：程式碼可能在傳輸中被替換 |
| `TYPOSQUAT` | high | `@openzepelin/contracts`、`0penZeppelin/…` 等與知名套件與儲存庫極為相似的仿冒名稱 |
| `SUSPICIOUS_INSTALL_SCRIPT` | high | 會下載或 `eval` 程式碼的 `preinstall`／`postinstall` 腳本 |
| `KNOWN_VULNERABILITY` | 依 OSV | 落在 OSV 安全公告範圍內的已安裝 npm 版本（`--advisories`） |
| `UNOFFICIAL_SOURCE` | medium | 知名儲存庫名稱但擁有者不同（分支或冒充者） |
| `FLOATING_REF` | medium | 追蹤分支的子模組，以及沒有完整 commit 雜湊的 git 相依 |
| `REMAPPING_CONFLICT` | medium | 同一個 import 前綴對應到兩個位置：編譯結果取決於順序 |
| `REMAPPING_OUTSIDE_PROJECT` | medium | 指向 `../` 或絕對路徑的 remapping |
| `MISSING_INTEGRITY` | medium | 沒有 checksum 或 integrity 雜湊的 lockfile 項目 |
| `LOCKFILE_MISSING` | medium | 有 `package.json` 相依卻沒有 lockfile |
| `INSTALL_SCRIPTS` | medium | 安裝時會執行程式碼的已安裝套件（`hasInstallScript`） |
| `UNPINNED_VERSION` | low–medium | `*`、`latest`、`>=`、`^`、`~` |
| `FLOATING_PRAGMA` | low | `pragma solidity ^0.8.x`（只回報一次並附數量） |

漏洞資料**只**來自你提供的 OSV 紀錄，例如從 [osv.dev](https://osv.dev) 下載或 `osv-scanner` 的輸出。本工具不內附任何可能過時的
手動維護 CVE 清單。

## CLI

```sh
cargo install ceg-supply-chain
ceg-supply-chain scan examples/risky-project --advisories examples/osv-advisories.json --format text
#   5 files, 9 dependencies, 14 findings {"high": 5, "low": 2, "medium": 7}   → exit 3
ceg-supply-chain scan examples/clean-project --format text                 # 0 項發現 → exit 0
ceg-supply-chain scan . --format sarif -o supply-chain.sarif --fail-on none  # 用於 GitHub code scanning
```

選項：`--format json|sarif|text`、`-o FILE`，以及 `--fail-on info|low|medium|high|critical|none`（預設 `high`）。結束代碼：`0` 低於
門檻、`1` 錯誤、`2` 用法錯誤、`3` 有達到門檻的發現。掃描器不會進入 `.git`、`node_modules`、`lib`、`out`、`cache`、`dependencies`
等目錄（vendor 的程式碼由其清單涵蓋），也絕不跟隨符號連結。

同一個掃描器也可從 Go 以 [`go/supplychain`](../../go/supplychain) 使用，或以 `ceg supplychain scan` 使用（WASM feature
`supplychain`）。由 Go 讀取檔案、Rust 核心進行分析，因此結果完全相同。

## 函式庫

```rust
let report = ceg_supply_chain::scan(&ceg_supply_chain::Input { files, advisories: None });
let sarif = ceg_supply_chain::sarif::to_sarif(&report, "0.1.2");
```

`osv-advisories.json` 範例中只有一筆明確標示為示意用的紀錄，並非真實的漏洞資料。
