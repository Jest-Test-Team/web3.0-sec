**English** | [繁體中文](README.zh-TW.md)

# Squish tests — ChainEvidence Guard

GUI regression tests for ChainEvidence Guard desktop/Qt interfaces (Squish
supports Qt, Web, Java, Android, iOS, etc.).

## Layout

```
tests/squish/
├── README.md
└── suites/
    └── chain_evidence/
        ├── suite.conf
        ├── test.py          # sample test case (Python)
        └── data/
            └── cases.tsv
```

## Run

Requires [froglogic Squish](https://www.froglogic.com/squish/).

```bash
# from tests/squish/suites/chain_evidence
squishrunner --testcase test_py --suite .
```

## Conventions

- One test case per user story; keep test data in `data/`.
- Use symbolic object names from the Squish Object Map; avoid hardcoded
  coordinates or volatile property chains.
- No secrets or real API keys in test data.
