[English](README.md) | **繁體中文**

# Robot Framework 測試 — ChainEvidence Guard

ChainEvidence Guard 產品（證據收集／驗證、情資 SDK、支付防火牆等）的驗收式、關鍵字驅動測試。

## 目錄結構

```
tests/robot-framework/
├── README.md
├── resources/
│   └── chain_evidence_keywords.resource   # 可重用的關鍵字
└── tests/
    └── evidence_collection.robot          # 範例驗收測試
```

## 執行

需要 [Robot Framework](https://robotframework.org/)，並視受測產品搭配 `robotframework-requests`／
`robotframework-seleniumlibrary` 函式庫。

```bash
# 在 tests/robot-framework 中
robot -d results tests/
```

## 慣例

- 每個產品／功能一個 `.robot` 檔。
- 關鍵字放在 `resources/*.resource`；不要在測試案例中重複邏輯。
- 以 `README.md` 中的產品代號為測試加上標籤（例如 `N1`、`E1`、`H1`）。
- 絕不提交機密／金鑰；從環境變數載入（`${CEG_KEY}`）。
