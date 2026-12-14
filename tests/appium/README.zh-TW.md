[English](README.md) | **繁體中文**

# Appium 測試 — ChainEvidence Guard

適用時，針對 ChainEvidence Guard 行動介面（錢包執行環境證明、託管 App）的行動 App 測試。

## 目錄結構

```
tests/appium/
├── README.md
└── tests/
    └── wallet_attestation.spec.js
```

## 執行

需要 [Node.js](https://nodejs.org/)、[Appium](https://appium.io/)，以及模擬器或實體裝置。

```bash
# 在 tests/appium 中
npm install
npx wdio run wdio.conf.js   # 使用 WebdriverIO 時，或
npx mocha tests/            # 使用純 Appium 用戶端時
```

## 慣例

- 每個行動畫面／流程一個 spec。
- 盡可能使用無障礙 ID（`accessibilityId`）。
- Desired capabilities 來自環境變數（`APPIUM_*`），絕不提交。
- 儲存庫中不得有真實裝置 UDID 或憑證。
