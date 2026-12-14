[English](README.md) | **繁體中文**

# Squish 測試 — ChainEvidence Guard

ChainEvidence Guard 桌面／Qt 介面的 GUI 迴歸測試（Squish 支援 Qt、Web、Java、Android、iOS 等）。

## 目錄結構

```
tests/squish/
├── README.md
└── suites/
    └── chain_evidence/
        ├── suite.conf
        ├── test.py          # 範例測試案例（Python）
        └── data/
            └── cases.tsv
```

## 執行

需要 [froglogic Squish](https://www.froglogic.com/squish/)。

```bash
# 在 tests/squish/suites/chain_evidence 中
squishrunner --testcase test_py --suite .
```

## 慣例

- 每個使用者故事一個測試案例；測試資料放在 `data/`。
- 使用 Squish Object Map 中的符號化物件名稱，避免寫死座標或易變的屬性鏈。
- 測試資料中不得有機密或真實 API 金鑰。
