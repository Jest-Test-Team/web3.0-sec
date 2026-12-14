**English** | [繁體中文](README.zh-TW.md)

# ceg-attest (N8: Wallet Runtime Attestation verifier)

This verifies that a wallet or signer host runs exactly the binaries and configuration you approved. The
host's agent ([`agents/runtime-attestation`](../../agents/runtime-attestation)) measures them,
extends the measurements into a TPM PCR and returns a **TPM 2.0 quote** over your nonce. This crate checks
it:

| Check | Fails when |
|---|---|
| `QUOTE_FORMAT` | `TPMS_ATTEST` is malformed, is not TPM-generated (magic), or is not a quote |
| `SIGNATURE` | the ECDSA P-256/SHA-256 signature (`TPMT_SIGNATURE`) does not verify |
| `KEY_TRUSTED` | the attestation key is not in the policy's `trusted_keys` |
| `NONCE` | the quote's `extraData` is not your nonce (stale or replayed quote), compared in constant time |
| `PCR_DIGEST` | the reported PCR values do not hash to the quoted digest |
| `EVENT_LOG` | replaying the event log does not reproduce the PCR (log altered or incomplete) |
| `POLICY_PCR` | a PCR differs from its reference value |
| `POLICY_MEASUREMENTS` | a file changed, is missing, or is not in the policy (unless `allow_unlisted`) |
| `ROOT_OF_TRUST` | the evidence is from software mode and the policy has `require_tpm` |
| `CLOCK_SAFE` | `require_safe_clock` is set and the TPM clock is not marked safe |

Evidence produced in software mode (an ECDSA key in a file, for development and CI) has the same format.
Verdicts on it carry the warning `SOFTWARE_ROOT_OF_TRUST`.

## CLI

```sh
cargo install ceg-attest
ceg-attest verify --evidence evidence.json --nonce c0ffee --policy policy.json   # exit 0 trusted, 3 not
```

The same verifier runs in Go, through the WASM feature `attest`, as `ceg attest verify` and in the agent's verifier service.

## Formats

The evidence is `{"mode": "tpm"|"software", "attest": hex, "signature": hex, "public_key": SEC1 hex, "pcrs": {"16": hex}, "event_log": [{"pcr": 16, "name": "signer", "digest": sha256-hex}]}`.
The policy is `{"trusted_keys": [...], "pcrs": {...}, "measurements": {"signer": sha256-hex}, "allow_unlisted": false, "require_tpm": true, "require_safe_clock": false}`.

Tests cover a good quote, tampering with each part (nonce, event log, PCR, signature, key, mode,
extra measurement) and a byte-by-byte mutation sweep that must never panic. The Go integration test
checks a real quote from swtpm against this verifier.
