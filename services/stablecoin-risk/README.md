**English** | [繁體中文](README.zh-TW.md)

# stablecoin-risk (H4: Stablecoin Risk Engine)

Scores a point-in-time snapshot of a stablecoin and explains the score. Every finding carries the
points it contributed. The total score is capped at 100 and mapped to a level: none (0), low (1–19),
medium (20–39), high (40–69) or severe (70 and above). A single severe finding (for example,
undercollateralization) always makes the level at least high.

| Code | Points | Trigger (defaults) |
|---|---|---|
| `DEPEG` | 15 / 30 / 50 | median of fresh prices ≥ 50 / 100 / 300 bps from the peg |
| `ORACLE_DIVERGENCE` | 10 | spread between fresh sources ≥ 50 bps |
| `STALE_PRICE`, `SINGLE_PRICE_SOURCE`, `NO_PRICE` | 3, 3, 20 | a source older than 1h is ignored; one source only; no fresh price |
| `UNDERCOLLATERALIZED` | 40 | reserves < supply × peg (the shortfall is in `facts`) |
| `THIN_RESERVE_BUFFER` | 5 | coverage < 100.5% |
| `LOW_RESERVE_QUALITY` | 10 / 20 | cash, T-bills, repo and MMF < 80% / < 50% of reserves |
| `ATTESTATION_STALE` | 10 / 20 | attestation older than 35 / 95 days |
| `NO_ATTESTATION`, `ATTESTATION_UNDATED`, `ATTESTATION_FUTURE_DATED`, `ATTESTATION_INCONSISTENT` | 25, 10, 10, 10 | missing, undated, dated after the snapshot, or composition ≠ total (±0.5%) |
| `SUPPLY_SURGE` | 10 / 20 | net mint ≥ 5% / 10% of supply in the window |
| `MINT_CONCENTRATION` | 8 | ≥ 80% of new supply to one account (mints ≥ 1% of supply) |
| `FREEZE_ACTIVITY` | 2 / 5 | issuer freezes or destroys (≥ 10 → 5) |
| `CONTRACT_PAUSED`, `REDEMPTIONS_PAUSED` | 30 each | transfers or redemptions halted |

All amounts are exact decimal strings (`math/big`). Supply-side data can come straight from the
crypto-intel-collector (E4): `-events` merges `stablecoin.supply`, `stablecoin.freeze` and
`stablecoin.pause` events for the token (base units are scaled by `decimals`).

## Install

```bash
go install github.com/Jest-Test-Team/web3.0-sec/services/stablecoin-risk/cmd/stablecoin-risk@latest   # or: ceg stablecoin …
```

## CLI

```bash
stablecoin-risk assess examples/healthy.json                  # level none, exit 0
stablecoin-risk assess -format text examples/stressed.json    # score 100/100, severe, exit 3
stablecoin-risk assess -events examples/collector-events.jsonl -fail-on medium examples/healthy.json
#   + CONTRACT_PAUSED and FREEZE_ACTIVITY from E4 events -> medium, exit 3
stablecoin-risk serve -addr 0.0.0.0:8096 -api-key "$KEY"      # POST /v1/assess, GET /healthz
```

Exit codes: 0 below `-fail-on` (default `high`), 1 error, 2 usage, 3 level at or above `-fail-on`.

## Snapshot format

See [`examples/stressed.json`](examples/stressed.json): `asset`, `peg {currency, target}`, `at`,
`decimals`, `prices[] {source, price, at}`, `reserves {total_usd, attested_at, attester,
composition[] {type, usd}}`, `supply[] {chain, circulating}`, `mints[]`, `burns[]`
`{account, amount, at}`, `freezes[] {account, action, at}`, `paused` and `redemptions_paused`.
Unknown fields are rejected.

## HTTP API

`POST /v1/assess` takes a snapshot and returns the assessment. With `-api-key` or
`CEG_STABLECOIN_API_KEYS` set, it needs `Authorization: Bearer <key>` or `X-API-Key`. The server
refuses to listen on a non-loopback address without a key.
