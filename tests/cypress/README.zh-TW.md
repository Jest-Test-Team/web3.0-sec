[English](README.md) | **繁體中文**

# Cypress 測試 — ChainEvidence Guard

ChainEvidence Guard 網頁介面的端對端 UI 測試，與 Playwright 測試套件互補（斷言風格與 fixture 做法不同）。

## 目錄結構

```
tests/cypress/
├── README.md
├── cypress.config.js
└── e2e/
    └── evidence.cy.js
```

## 執行

需要 [Node.js](https://nodejs.org/) 與 Cypress。

```bash
# 在 tests/cypress 中
npm install
npx cypress open        # 互動模式
npx cypress run         # 無頭模式（CI）
```

## 慣例

- 每個功能一個 spec 檔。
- 使用 `data-cy` 屬性作為穩定的選擇器。
- Fixture 放在 `cypress/fixtures/`；絕不提交機密。
- `cypress.config.js` 從 `CEG_BASE_URL` 設定 `baseURL`。
