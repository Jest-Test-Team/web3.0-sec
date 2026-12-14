**English** | [繁體中文](README.zh-TW.md)

# Playwright tests — ChainEvidence Guard

End-to-end browser tests for any ChainEvidence Guard product with a web UI
(e.g. the `ceg` CLI dashboards, MCP inspector, n8n node configuration panels).

## Layout

```
tests/playwright/
├── README.md
├── playwright.config.ts
└── tests/
    └── evidence.spec.ts
```

## Run

Requires [Node.js](https://nodejs.org/) and Playwright.

```bash
# from tests/playwright
npm install
npx playwright test
```

## Conventions

- One spec per user-facing feature.
- Keep selectors stable (`data-testid` attributes); avoid brittle DOM paths.
- Do not commit `test-results/`, `playwright-report/`, or `playwright/.auth/`.
- Secrets come from env vars, never from the repo.
