**English** | [繁體中文](README.zh-TW.md)

# runtime-attestation (N8: Wallet Runtime Attestation)

A wallet signer that has been swapped, patched or reconfigured can still sign. Runtime attestation lets
the system that sends signing requests (a wallet backend, custody orchestrator or policy engine) **check
first** that the signer host runs exactly the approved binaries and configuration.

1. **measure**: hash the files a manifest lists (binary, config, policy files), in a fixed order.
2. **quote**: reset PCR 16, extend every measurement into it, and get a **TPM 2.0 quote** over the
   verifier's nonce from a restricted ECDSA P-256 attestation key. The key comes from a fixed template, so the same TPM
   always yields the same pinnable key. For development, `-key` signs the same quote format
   with a software key instead.
3. **verify**: the Rust verifier ([`crates/attestation-verifier`](../../crates/attestation-verifier), embedded
   as WASM) checks the signature, key, nonce, PCR digest and event-log replay, and compares them with reference values.

## Quick start (software key)

```sh
go install github.com/Jest-Test-Team/web3.0-sec/agents/runtime-attestation/cmd/runtime-attestation@latest
cd agents/runtime-attestation
runtime-attestation keygen  -key ak.pem
runtime-attestation measure -manifest examples/manifest.json
runtime-attestation quote   -manifest examples/manifest.json -key ak.pem -nonce c0ffee -o evidence.json
runtime-attestation policy  -evidence evidence.json -o policy.json      # "golden" reference values
runtime-attestation verify  -evidence evidence.json -nonce c0ffee -policy policy.json   # trusted, exit 0
echo tampered >> examples/wallet/signer.toml
runtime-attestation quote -manifest examples/manifest.json -key ak.pem -nonce c0ffee -o evidence.json
runtime-attestation verify  -evidence evidence.json -nonce c0ffee -policy policy.json   # POLICY_MEASUREMENTS, exit 3
git checkout examples/wallet/signer.toml
```

All commands also work as `ceg attest …`.

## With a TPM

```sh
runtime-attestation quote -manifest m.json -tpm /dev/tpmrm0 -nonce "$NONCE"         # Linux TPM resource manager
docker compose -f deploy/compose/dev.yml up -d swtpm                               # software TPM 2.0
runtime-attestation quote -manifest m.json -tpm tcp://127.0.0.1:2321 -nonce "$NONCE"
```

Only the resettable PCRs 16 and 23 are used, so the agent can start each quote from a known zero state.
To pin the attestation key in the policy (`trusted_keys`), set `require_tpm: true` and refuse software evidence.

## Verifier service

```sh
export CEG_ATTEST_API_KEYS="$(openssl rand -hex 24)"
runtime-attestation serve -addr 0.0.0.0:8097 -policy policy.json
# on the wallet host: fetch a nonce, quote, submit, in one step
CEG_ATTEST_API_KEY=… runtime-attestation attest -server https://verifier:8097 -manifest m.json -tpm /dev/tpmrm0
```

| Endpoint | |
|---|---|
| `POST /v1/nonce` | a 32-byte random nonce, valid for 5 minutes (`-nonce-ttl`) and usable once |
| `POST /v1/verify` | `{"evidence": …, "nonce": hex}` → verdict; `409` for an unknown, expired or reused nonce |
| `GET /healthz` | liveness |

The service needs API keys (`Authorization: Bearer`, compared as SHA-256 in constant time) and refuses to
listen beyond loopback without them.

Exit codes: `0` trusted / OK, `1` error, `2` usage, `3` not trusted.

## Tests

```sh
go test -race ./...                                                  # software mode, service, CLI
docker compose -f deploy/compose/dev.yml up -d swtpm
CEG_SWTPM=tcp://127.0.0.1:2321 go test -tags integration ./attest    # real TPM 2.0 quote → verifier
```
