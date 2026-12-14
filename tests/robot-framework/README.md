**English** | [繁體中文](README.zh-TW.md)

# Robot Framework tests — ChainEvidence Guard

Acceptance-style keyword-driven tests for ChainEvidence Guard products
(evidence collection/verification, intel SDK, payment firewall, etc.).

## Layout

```
tests/robot-framework/
├── README.md
├── resources/
│   └── chain_evidence_keywords.resource   # reusable keywords
└── tests/
    └── evidence_collection.robot          # sample acceptance test
```

## Run

Requires [Robot Framework](https://robotframework.org/) and the
`robotframework-requests`/`robotframework-seleniumlibrary` libraries as
appropriate to the product under test.

```bash
# from tests/robot-framework
robot -d results tests/
```

## Conventions

- One `.robot` file per product/feature.
- Keywords live in `resources/*.resource`; never duplicate logic in test cases.
- Tag tests with the product ID from `README.md` (e.g. `N1`, `E1`, `H1`).
- Secrets/keys are never committed; load them from env vars (`${CEG_KEY}`).
