**English** | [繁體中文](README.zh-TW.md)

# temporal-intel (N4: Temporal Intelligence Engine)

A bitemporal store for address labels. Each record has a **valid time** (`valid_from` to
`valid_to`, when the label was true) and a **transaction time** (`recorded_at`, when this system
learned it). A query "as of T" returns only the labels that were **valid at T and recorded by
T**. Investigations and backtests therefore never see information that was not yet known, so
there is no look-ahead bias.

- Records are append-only. A correction is a new record with the same key (chain, address,
  source, name, valid_from) and a later `recorded_at`. A record with `"retracted": true` withdraws a label.
- The HTTP API always stamps `recorded_at` with server time, so nobody can rewrite history through it.
  Historical imports go through `ingest -backfill`, and every imported record is flagged `backfilled`.
- Storage is a JSONL file by default, or Postgres with `-postgres DSN`.
- The Blockchain Investigation MCP (H5) uses it for `labels_as_of` through `CEG_TEMPORAL_URL`.

## Install

```bash
go install github.com/Jest-Test-Team/web3.0-sec/services/temporal-intel/cmd/temporal-intel@latest
# or use the integrated CLI: ceg temporal …
```

## CLI

```bash
temporal-intel ingest -backfill examples/labels.jsonl          # historical import
temporal-intel query -as-of 2026-04-01T00:00:00Z ethereum 0x000000000000000000000000000000000000aaaa
#   -> no mixer-deposit label: it was valid from 2026-03-01 but only recorded on 2026-05-10
temporal-intel query -as-of 2026-04-01T00:00:00Z -known-at 2026-06-01T00:00:00Z ethereum 0x…aaaa
#   -> hindsight query: includes mixer-deposit
temporal-intel history ethereum 0x…aaaa                        # every record
temporal-intel snapshot -chain ethereum examples/addresses.txt # record today's E1 labels (CEG_INTEL_PROVIDERS)
temporal-intel serve -addr 0.0.0.0:8095 -read-key "$READ" -write-key "$WRITE"
```

| Flag / env | Meaning |
|---|---|
| `-store` / `CEG_TEMPORAL_STORE` | JSONL store file (default `temporal-labels.jsonl`) |
| `-postgres` / `CEG_TEMPORAL_DATABASE_URL` | Postgres DSN; creates table `ceg_temporal_labels` |
| `-read-key`, `-write-key` / `CEG_TEMPORAL_READ_KEYS`, `CEG_TEMPORAL_WRITE_KEYS` | API keys (comma-separated in env). The server refuses a non-loopback listener without keys. |

Exit codes: 0 success, 1 error, 2 usage.

## HTTP API

| Method | Path | Notes |
|---|---|---|
| GET | `/healthz` | liveness |
| GET | `/v1/labels/{chain}/{address}?as_of=T[&known_at=T]` | T is RFC 3339 or unix seconds. Returns `{subject, as_of, known_at, labels[], source}` |
| GET | `/v1/labels/{chain}/{address}/history` | all records |
| POST | `/v1/labels` | JSON array of records; needs a write key |

Authentication uses `Authorization: Bearer <key>` or `X-API-Key`. Keys are compared as SHA-256 hashes in constant time.

## Record format

```json
{"chain":"ethereum","address":"0x…","name":"mixer-deposit","category":"mixer","entity":"…",
 "source":"analyst","valid_from":"2026-03-01T00:00:00Z","valid_to":null,"recorded_at":"…","retracted":false}
```
