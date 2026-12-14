[English](README.md) | **繁體中文**

# ceg-intent

給錢包、代理與共同簽署者使用的**交易意圖驗證器**。在任何人簽署之前，確認交易或 EIP-712 簽章確實做了使用者要求的事。這是
ChainEvidence Guard 的產品 H2。

- EIP-712 驗證與簽署摘要。
- ERC-7730 清晰簽署渲染（可偵測隱藏參數），以及描述檔 linter。
- Calldata 解碼，包含巢狀的 Safe `execTransaction` 與 `multicall`。
- 代理合約解析：EIP-1967、beacon、EIP-1822、clone、EIP-7702、Safe。
- 模擬（`eth_simulateV1`，失敗時改用 `debug_traceCall`），並提供每個持有者的資產變化。
- `approved`／`review`／`rejected` 判定與原因代碼（`RECIPIENT_MISMATCH`、`UNLIMITED_APPROVAL`、`PERMIT_SIGNATURE`、
  `DELEGATECALL`、`UNEXPECTED_OUTFLOW`…）。
- 綁定 payload 雜湊的已簽署核准。

**零執行期相依、沒有安裝腳本。** Rust 核心以內嵌 WebAssembly 提供，與 Rust crate `ceg-intent` 及 Go 模組 `go/intent` 是同一套程式碼。

```bash
npm install ceg-intent
```

## 快速開始（10 分鐘）

```ts
import { IntentVerifier, Rpc } from "ceg-intent";

const v = new IntentVerifier();
const verdict = await v.verifyOnline(new Rpc("http://127.0.0.1:8545"), {
  intent: { action: "transfer", chain_id: 1, token: USDC, decimals: 6, amount: "100", recipient: BOB, from: ME },
  payload: { tx: { chainId: 1, from: ME, to: USDC, data: calldata } },
  descriptors: [erc7730Descriptor],                 // 來自你信任的登錄處
});
if (verdict.decision !== "approved") throw new Error(verdict.reasons.map((r) => r.code).join(", "));
const approval = v.bind(request, approverKey, { ttl: 300 });
// 在簽署端
v.checkBinding(approval, payload, [approverPublicKey]).ok;
```

### 給代理使用的 MCP 伺服器

`npx ceg-intent-js mcp` 透過 stdio 提供唯讀工具：
- `verify_intent`
- `hash_typed_data`
- `decode_calldata`
- `render_clear_signing`
- `lint_erc7730`
- `resolve_proxy`
- `simulate_transaction`

設定 `CEG_EVM_RPC_URL` 即可啟用線上工具。沒有任何工具會簽署或廣播任何東西。

### CLI

```bash
npx ceg-intent-js verify request.json --descriptor d.json    # exit 0 核准、2 需審查、3 拒絕
npx ceg-intent-js lint descriptor.json
npx ceg-intent-js hash-typed typed-data.json
```

原因代碼與限制：見 [crate README](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/crates/intent-verifier#readme)。
