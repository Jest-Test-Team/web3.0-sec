**English** | [繁體中文](README.zh-TW.md)

# timeline (N9: Forensic Timeline Correlator)

Merges forensic sources into one time-ordered timeline, corrects each source's clock skew and
links events that share an entity within a time window into **incidents**.

| Format | Detected from | Events produced |
|---|---|---|
| `events` | E4 crypto-intel-collector JSONL (`"spec_version":"ceg.event/1"`) | one per event |
| `alerts` | H3 SIEM connector JSONL (`rule` + `severity`) | one per alert, with severity |
| `bundle` | N1 evidence bundle (`"spec":"ceg-evidence/…"`) | one per collected item, one per chain-of-custody entry |
| `csv` | `.csv` with a header; a `time`/`timestamp`/`date` column is required | one per row |
| `jsonl` | any JSON lines with a `time`/`timestamp`/`@timestamp`/`ts` field | one per line |

Entities are extracted from every field: EVM addresses (`addr:`), 32-byte hashes (`tx:`), IPv4
(`ip:`), Bitcoin addresses (`btc:`) and `account`/`user_id`-style columns (`account:`). EVM hex is
lower-cased. Entities that appear in more than `-max-fanout` events (exchange hot wallets, NAT
gateways) are reported but never link events, so one busy address cannot merge unrelated cases.
An event exported twice (same ID) counts once.

## Install

```bash
go install github.com/Jest-Test-Team/web3.0-sec/go/timeline/cmd/timeline@latest   # or: ceg timeline …
```

## CLI

```bash
timeline build -window 1h \
  -i examples/collector-events.jsonl \
  -i alerts:examples/siem-alerts.jsonl \
  -i examples/exchange-log.csv@-90s \
  -o timeline.json -html timeline.html -csv timeline.csv \
  -seal timeline.bundle.json -key analyst.json
# stderr: 8 events from 3 sources, 1 incidents
# INC-001: login from a new device -> withdrawal -> unlimited approval -> drain, linked by
#          account:U-1029, ip:203.0.113.7, the victim address and both tx hashes

ceg evidence verify timeline.bundle.json -trust-key analyst.pub.json   # the sealed timeline verifies offline
```

An input is written `[FORMAT:]PATH[@SKEW]`. `@-90s` means that source's clock runs 90 seconds fast.
`-seal` stores the timeline as an N1 evidence bundle. The document is recorded as a *fact*
(its hash), and each incident is an *inference* with a confidence of 0.5 plus 0.1 per
corroborating source, capped at 0.9. This is because correlation is analysis, not proof.

Exit codes: 0 OK, 1 error, 2 usage.
