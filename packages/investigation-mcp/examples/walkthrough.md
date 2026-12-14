**English** | [繁體中文](walkthrough.zh-TW.md)

# Walkthrough: phishing drainer (mock data, no API key)

Prompt to an MCP client connected to `crypto-investigation-mcp`:

> Open a case "Drainer 0xe28a…0fac". Trace where the funds from 0xe28a717b9a1f1bba93743b6f6ed48cf33d240fac on ethereum went, check the risk of every endpoint, note your conclusions, and seal an evidence bundle where each assertion cites its observations.

The tool calls you should expect:

1. `case_open {title}` returns `case_id`.
2. `trace_funds {chain, address, case_id}` follows drainer → peel-hop-1 → peel-hop-2 and stops at the mixer (10 ETH) and the bridge (7.2 ETH). This is `obs-1`.
3. `intel_risk_score {…, case_id}` for each endpoint: `obs-2`, `obs-3`.
4. `case_add_note {case_id, text, basis: "inference"}`.
5. `evidence_build {case_id, assertions: [{statement, basis, confidence, supports: ["obs-1"]}, …]}` returns the bundle file and digest.
6. Anyone can verify the bundle offline: `ceg evidence verify cases/<case>/evidence-….json -trust-key analyst.pub.json`.
