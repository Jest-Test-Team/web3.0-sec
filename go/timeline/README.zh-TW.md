[English](README.md) | **繁體中文**

# timeline（N9：鑑識時間軸關聯器）

將多個鑑識來源合併為一條依時間排序的時間軸，校正各來源的時鐘偏差，並把在時間窗內共享同一實體的事件連結成**事件群**（incident）。

| 格式 | 判斷依據 | 產生的事件 |
|---|---|---|
| `events` | E4 crypto-intel-collector JSONL（`"spec_version":"ceg.event/1"`） | 每個事件一筆 |
| `alerts` | H3 SIEM 連接器 JSONL（`rule` + `severity`） | 每個警示一筆，附嚴重度 |
| `bundle` | N1 證據包（`"spec":"ceg-evidence/…"`） | 每個收集項目一筆，每個監管鏈項目一筆 |
| `csv` | 有標題列的 `.csv`；必須有 `time`／`timestamp`／`date` 欄位 | 每列一筆 |
| `jsonl` | 任何帶有 `time`／`timestamp`／`@timestamp`／`ts` 欄位的 JSON lines | 每行一筆 |

實體會從每個欄位擷取：EVM 地址（`addr:`）、32 位元組雜湊（`tx:`）、IPv4（`ip:`）、比特幣地址（`btc:`），以及
`account`／`user_id` 類欄位（`account:`）。EVM 十六進位一律轉小寫。出現在超過 `-max-fanout` 個事件中的實體（交易所熱錢包、
NAT 閘道）會被回報，但不會用來連結事件，避免單一繁忙地址把無關案件合併在一起。重複匯出（同一 ID）的事件只算一次。

## 安裝

```bash
go install github.com/Jest-Test-Team/web3.0-sec/go/timeline/cmd/timeline@latest   # 或：ceg timeline …
```

## CLI

```bash
timeline build -window 1h \
  -i examples/collector-events.jsonl \
  -i alerts:examples/siem-alerts.jsonl \
  -i examples/exchange-log.csv@-90s \
  -o timeline.json -html timeline.html -csv timeline.csv \
  -seal timeline.bundle.json -key analyst.json
# stderr：8 events from 3 sources, 1 incidents
# INC-001：新裝置登入 -> 提領 -> 無上限授權 -> 盜領，由
#          account:U-1029、ip:203.0.113.7、受害者地址與兩筆交易雜湊連結

ceg evidence verify timeline.bundle.json -trust-key analyst.pub.json   # 封存的時間軸可離線驗證
```

輸入的寫法為 `[FORMAT:]PATH[@SKEW]`。`@-90s` 表示該來源的時鐘快了 90 秒。`-seal` 會把時間軸存成 N1 證據包：文件本身以*事實*
（其雜湊）記錄，每個事件群則是*推論*，信心度為 0.5，每多一個佐證來源加 0.1，上限 0.9——因為關聯是分析，不是證明。

結束代碼：0 正常、1 錯誤、2 用法錯誤。
