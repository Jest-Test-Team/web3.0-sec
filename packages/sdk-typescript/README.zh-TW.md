[English](README.md) | **繁體中文**

# crypto-intel-sdk

給 TypeScript 與 JavaScript 使用的廠商中立加密情資 SDK：以單一介面提供**地址風險、標籤、制裁篩查、資金流向與交易行為**。
內建 **API Credit Guard**，避免 AI 代理與自動化流程燒光付費 API 額度。

- **零執行期相依。** 只使用 `fetch` 與 WebCrypto，可在 Node ≥ 20、Deno、Bun 與瀏覽器執行。
- 每個結果都帶有來源出處：供應者、方法、請求 ID、擷取時間、回應的 SHA-256 與額度。
- 與 Go SDK（`github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk`）使用相同的資料模型與供應者。

```sh
npm install crypto-intel-sdk
```

## 10 分鐘快速開始（不需 API 金鑰）
```ts
import { IntelClient, MockProvider, CreditGuard } from "crypto-intel-sdk";

const mock = new MockProvider(); // 合成的虛構資料集
const client = new IntelClient([mock], { guard: new CreditGuard({ budget: 100, defaultCost: 5, cacheTtlMs: 60_000 }) });

const drainer = mock.find("phishing-drainer")!;
const risk = await client.riskScore({ chain: drainer.chain, address: drainer.address });
const flow = await client.fundFlow({ chain: drainer.chain, address: drainer.address }, { depth: 2 });
console.log(risk.level, flow.edges.length, client.guard.usage());
```

或在 shell 中：`npx crypto-intel risk ethereum 0x...`

## 供應者

| 供應者 | 類別 | 操作 | 需求 |
|---|---|---|---|
| 模擬資料集 | `MockProvider` | 全部 | 無 |
| OFAC SDN 名單 | `OfacProvider` + `SdnList` | 制裁 | SDN.CSV（檔案或下載） |
| BCS Intelligence API（**非官方**） | `BcsProvider` | 全部 | API 金鑰 |
| EVM JSON-RPC | `EvmProvider` | 資金流向（ERC-20） | RPC URL |
| Esplora（比特幣） | `EsploraProvider` | 資金流向 | Esplora URL |
| TronGrid | `TronGridProvider` | 資金流向（TRC-20） | 可選的金鑰 |
| CEG Intelligence API | `CegHttpProvider` | 全部 | 伺服器 URL（模擬伺服器或閘道） |

> `BcsProvider` 為非官方實作，與 BlockChain Security 無任何隸屬或背書關係，依該廠商的公開 API 文件撰寫。

`clientFromEnv()` 會依 `CEG_INTEL_PROVIDERS`、`BCS_API_KEY`、`CEG_INTEL_BUDGET` 等變數建立用戶端，名稱與 Go SDK 相同。

## API Credit Guard
- 每次上游呼叫前先預留額度，並行呼叫絕不會超出預算。
- 失敗的呼叫會退還額度。
- 進行中的相同呼叫會合併為一次。
- 結果依 TTL 快取。

`guard.usage()` 回報已花費、已預留、呼叫數、快取命中、去重呼叫與拒絕次數。

## 授權
Apache-2.0
