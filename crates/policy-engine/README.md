**English** | [繁體中文](README.zh-TW.md)

# ceg-policy: Travel Rule Policy Engine

Rust core of the ChainEvidence Guard Travel Rule Policy Engine (H8). It covers:

- **IVMS101 validation.** Every finding has a JSON pointer, a stable code and a severity. Checks include:
  - names, addresses, national IDs and LEIs (ISO 17442 / ISO 7064 mod 97);
  - ISO 3166 country codes and dates of birth;
  - invisible characters, NFC normalization and transfer-path sequence.
  It can also redact a payload before logging: every string is replaced by its hash.
- **Jurisdiction rules.** Each jurisdiction profile sets:
  - a threshold in its own currency, converted to USD through the bundle's FX table;
  - the originator and beneficiary data required above and below the threshold;
  - unhosted-wallet ownership verification;
  - how to treat counterparties in jurisdictions where the Travel Rule is not yet in force ("sunrise");
  - what to do when data is incomplete.
- **Pre-transaction decisions.** Each decision is `allow`, `review`, `hold` or `reject`. It comes with reasons, obligations (transmit data, verify wallet ownership, keep records, …), a missing-data list and the policy that applied. Decisions hold no PII: the input is kept only as a hash.
- **Versioned compliance policies.** Bundles are JSON with an `id`, a `version` and an effective window, and you pick the bundle in effect at the transfer time. You can also:
  - lint a bundle: it fails on unknown currencies, overlapping countries, bad rule expressions and duplicate rule IDs;
  - diff two versions in readable form;
  - sign a bundle with `ceg-signing` (Ed25519; ML-DSA hybrids arrive with N6).
- **Custom rules.** A small, total expression language over facts that are PII-free:

  ```text
  risk.score >= 75 or risk.level in ['high', 'critical']
  wallet.type == 'unhosted' and transfer.value_usd >= 10000
  ```

  If a rule fails to evaluate, the decision is `hold` (fail closed), never a silent `allow`.
- **Audit trail.** Records are hash-chained and can be signed. Editing, deleting or reordering any record breaks the chain.

Amounts are exact decimals; there is no floating point. The crate does no I/O and builds for `wasm32`, which is how the Go SDK and service (`go/travelrule`) embed it.

> **Not legal advice.** The built-in `policies/baseline.json` summarizes public rules for the EU (TFR), UK, US, Singapore, Hong Kong, Canada and Korea, plus a FATF R.16 fallback. It exists for demos and tests. Review every profile with counsel, and set your own FX source, before production use.

## 10-minute quickstart

```sh
cargo install --path crates/policy-engine          # or: cargo run -p ceg-policy --
ceg-policy baseline > policy.json
ceg-policy lint policy.json
ceg-policy validate --complete --today 2026-12-10 crates/policy-engine/testdata/ivms-complete.json
ceg-policy decide --policy policy.json --audit audit.jsonl crates/policy-engine/testdata/transfer-eu-hosted.json
echo "exit $?"                                      # 0 allow, 2 review, 3 hold, 4 reject
ceg-policy audit-verify audit.jsonl
```

To sign a policy and require the signature when deciding:

```sh
ceg-sign keygen --out owner.key.json          # from crates/crypto-signing
ceg-sign pubkey owner.key.json > owner.pub.json
ceg-policy sign-policy policy.json --key owner.key.json -o policy.signed.json
ceg-policy decide --policy policy.signed.json --policy-trust owner.pub.json transfer.json
```

## Library

```rust
let bundle: ceg_policy::Bundle = serde_json::from_str(ceg_policy::BASELINE)?;
let transfer: ceg_policy::TransferContext = serde_json::from_str(&input)?;
let decision = ceg_policy::decide(&bundle, &transfer)?;
println!("{:?} {:?}", decision.decision, decision.reasons);
```

## Transfer input

| Field | Notes |
|---|---|
| `id`, `direction` (`outgoing`/`incoming`), `at` (RFC 3339 UTC) | required |
| `asset`, `amount`, `value: {amount, currency}` | amounts are decimal strings |
| `counterparty_vasp: {id, name, country, protocols, lei}` | used to pick the counterparty jurisdiction, check sunrise status and check protocol interoperability |
| `wallet` (`hosted`/`unhosted`/`unknown`), `wallet_ownership_verified` | |
| `ivms101` | IVMS101 IdentityPayload |
| `risk`, `extra` | free-form facts for rules (for example, `crypto-intel-sdk` screening) |

## Reason codes

| Code | Meaning |
|---|---|
| `POLICY_NOT_EFFECTIVE` | the policy's effective window does not include `at` |
| `IVMS101_MISSING` | Travel Rule data is required but none was provided |
| `REQUIRED_DATA_MISSING` | required data is missing |
| `IVMS101_INVALID` | the IVMS101 payload is invalid |
| `UNHOSTED_OWNERSHIP_UNVERIFIED` | an unhosted wallet is above the verification threshold and ownership is unverified |
| `WALLET_TYPE_UNKNOWN` | the counterparty wallet type is unknown |
| `COUNTERPARTY_VASP_UNKNOWN` | the counterparty VASP is not identified |
| `COUNTERPARTY_SUNRISE` | the counterparty's jurisdiction has not implemented the Travel Rule |
| `NO_INTEROPERABLE_PROTOCOL` | no shared Travel Rule protocol (TRISA, TRP, …) |
| `RULE` | a policy rule matched; see `rule` |
| `RULE_ERROR` | a rule could not be evaluated; the decision fails closed to `hold` |

License: Apache-2.0
