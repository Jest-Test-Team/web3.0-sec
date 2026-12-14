**English** | [繁體中文](README.zh-TW.md)

# Cypress tests — ChainEvidence Guard

End-to-end UI tests for ChainEvidence Guard web surfaces, complementary to
the Playwright suite (different assertion style / fixture approach).

## Layout

```
tests/cypress/
├── README.md
├── cypress.config.js
└── e2e/
    └── evidence.cy.js
```

## Run

Requires [Node.js](https://nodejs.org/) and Cypress.

```bash
# from tests/cypress
npm install
npx cypress open        # interactive
npx cypress run         # headless CI
```

## Conventions

- One spec file per feature.
- Use `data-cy` attributes for stable selectors.
- Fixtures under `cypress/fixtures/`; never commit secrets.
- `cypress.config.js` sets `baseURL` from `CEG_BASE_URL`.
