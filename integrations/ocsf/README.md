**English** | [繁體中文](README.zh-TW.md)

# OCSF integration

The [SIEM connector](../../agents/siem-connector) emits each alert as an OCSF **Detection
Finding**: class 2004, category 2, activity `Create`, OCSF 1.4.0. The finding carries `finding_info`, `severity_id`,
`metadata.product` and `resources`.

On-chain context goes in a `web3` object, which the **`ceg_web3`** extension in this folder defines.

| File | Purpose |
|---|---|
| `ceg_web3/extension.json` | Extension metadata (uid 999 is a placeholder from the private range) |
| `ceg_web3/dictionary.json` | Attributes: rule, chain, address, tx_hash, block_number, block_hash, events, tags, facts, provenance |
| `ceg_web3/objects/web3.json` | The `web3` object |
| `ceg_web3/events/detection_finding.json` | Adds `web3` to Detection Finding |

To load it into a local [OCSF schema server](https://github.com/ocsf/ocsf-server), copy `ceg_web3` into
the schema repository's `extensions/` folder. Every finding lists the extension in `metadata.extensions`.

Try it:
```sh
go run ./agents/siem-connector/cmd/siem-connector -demo -format ocsf | head -1 | jq .
```
