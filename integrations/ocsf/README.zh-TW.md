[English](README.md) | **繁體中文**

# OCSF 整合

[SIEM 連接器](../../agents/siem-connector)將每個警示輸出為 OCSF **Detection Finding**：class 2004、category 2、activity
`Create`、OCSF 1.4.0。發現內含 `finding_info`、`severity_id`、`metadata.product` 與 `resources`。

鏈上脈絡放在 `web3` 物件中，由本資料夾的 **`ceg_web3`** 擴充定義。

| 檔案 | 用途 |
|---|---|
| `ceg_web3/extension.json` | 擴充的中繼資料（uid 999 是私有範圍內的佔位值） |
| `ceg_web3/dictionary.json` | 屬性：rule、chain、address、tx_hash、block_number、block_hash、events、tags、facts、provenance |
| `ceg_web3/objects/web3.json` | `web3` 物件 |
| `ceg_web3/events/detection_finding.json` | 將 `web3` 加入 Detection Finding |

要載入本機的 [OCSF schema server](https://github.com/ocsf/ocsf-server)，請將 `ceg_web3` 複製到 schema 儲存庫的 `extensions/`
資料夾。每個發現都會在 `metadata.extensions` 中列出此擴充。

試試看：
```sh
go run ./agents/siem-connector/cmd/siem-connector -demo -format ocsf | head -1 | jq .
```
