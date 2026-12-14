[English](walkthrough.md) | **繁體中文**

# 操作示範：釣魚盜領合約（模擬資料，不需 API 金鑰）

對連接到 `crypto-investigation-mcp` 的 MCP 用戶端下達的提示：

> 開一個案件「Drainer 0xe28a…0fac」。追蹤 ethereum 上 0xe28a717b9a1f1bba93743b6f6ed48cf33d240fac 的資金流向，檢查每個終點的風險，記下你的結論，並封存一個證據包，其中每項主張都要引用其觀測資料。

預期的工具呼叫：

1. `case_open {title}` 回傳 `case_id`。
2. `trace_funds {chain, address, case_id}` 依序追蹤 drainer → peel-hop-1 → peel-hop-2，並停在混幣器（10 ETH）與跨鏈橋（7.2 ETH）。這是 `obs-1`。
3. 對每個終點呼叫 `intel_risk_score {…, case_id}`：`obs-2`、`obs-3`。
4. `case_add_note {case_id, text, basis: "inference"}`。
5. `evidence_build {case_id, assertions: [{statement, basis, confidence, supports: ["obs-1"]}, …]}` 回傳證據包檔案與摘要。
6. 任何人都能離線驗證此證據包：`ceg evidence verify cases/<case>/evidence-….json -trust-key analyst.pub.json`。
