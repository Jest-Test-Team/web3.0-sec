[English](README.md) | **繁體中文**

# Playwright 測試 — ChainEvidence Guard

適用於任何具網頁 UI 的 ChainEvidence Guard 產品的端對端瀏覽器測試（例如 `ceg` CLI 儀表板、MCP inspector、n8n 節點設定面板）。

## 目錄結構

```
tests/playwright/
├── README.md
├── playwright.config.ts
└── tests/
    └── evidence.spec.ts
```

## 執行

需要 [Node.js](https://nodejs.org/) 與 Playwright。

```bash
# 在 tests/playwright 中
npm install
npx playwright test
```

## 慣例

- 每個面向使用者的功能一個 spec。
- 保持選擇器穩定（`data-testid` 屬性），避免脆弱的 DOM 路徑。
- 不要提交 `test-results/`、`playwright-report/` 或 `playwright/.auth/`。
- 機密來自環境變數，絕不放在儲存庫中。
