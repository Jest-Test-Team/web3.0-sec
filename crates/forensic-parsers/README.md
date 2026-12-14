**English** | [繁體中文](README.zh-TW.md)

# ceg-forensic (N7: Forensic Parser Security)

These are hardened parsers for the binary formats that forensic and compliance tools read from untrusted
sources: **RLP**, **EVM transactions** (legacy, EIP-2930, EIP-1559, EIP-4844 including the network
form, EIP-7702), **Solidity ABI calldata**, and **Bitcoin transactions** (legacy and SegWit).

An evidence pipeline that crashes on, or silently "fixes", a crafted input loses evidence. These parsers
are built so that they cannot:

- **No panics.** The crate has `#![forbid(unsafe_code)]` and denies `indexing_slicing`, `unwrap`,
  `expect` and `panic` outside tests. Every read is bounds-checked.
- **Bounded work.** Limits cover input size (default 1 MiB, hard cap 64 MiB), nesting depth (32) and item count
  (100 000). Lengths are checked against the remaining bytes *before* any allocation, and ABI
  decoding has a global budget, so aliased offsets cannot blow up the output.
- **Strict, canonical decoding.** The parsers reject non-minimal RLP lengths, single bytes wrapped as
  strings, leading zeros in integers, non-minimal Bitcoin CompactSize, trailing bytes,
  duplicate Bitcoin inputs (CVE-2018-17144), output sums above 21M BTC, SegWit markers with no
  witness data, and dirty ABI padding in addresses, bools, small integers and `bytesN`.
- **Findings, not just errors.** Valid but suspicious inputs carry warnings: high-S signatures
  (malleable), no replay protection (pre-EIP-155), contract creation, EIP-7702 authorizations
  valid on any chain, trailing calldata, invisible or bidi characters in ABI strings, multiple
  OP_RETURN outputs, and similar.
- **Stable error codes** (`NON_CANONICAL_LENGTH`, `TRUNCATED`, `SELECTOR_MISMATCH`, …) with byte
  offsets, so a rejection can be cited in a report.

## CLI

```sh
cargo install ceg-forensic          # binary: ceg-parse
ceg-parse rlp 0xc88363617483646f67
ceg-parse evm-tx 0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83
ceg-parse abi --sig 'transfer(address,uint256)' 0xa9059cbb000000000000000000000000111111111111111111111111111111111111111100000000000000000000000000000000000000000000000000000000000003e8
ceg-parse btc-tx --network mainnet @tx.hex
ceg-parse rlp b80100                 # rejected: NON_CANONICAL_LENGTH, exit 1
```

Input is hex (`0x` optional), `@file` (hex text, or raw bytes with `--raw`), or `-` for stdin.
Limits can be set with `--max-input`, `--max-depth` and `--max-items`. Output is JSON. Exit codes: `0` parsed, `1`
rejected (the error JSON goes to stdout), `2` usage.

The same parsers are available from Go as [`go/forensic`](../../go/forensic) and as
`ceg parse rlp|evm-tx|abi|btc-tx` (WASM feature `forensic` of `ceg-wasm`).

## Library

```rust
use ceg_forensic::{Limits, evm_tx, abi, btc, rlp};
let tx = evm_tx::parse(&raw, &Limits::default())?;          // serde_json::Value
let call = abi::decode("transfer(address,uint256)", &data, &Limits::default())?;
let btc = btc::parse(&raw, &Limits::default(), &btc::MAINNET)?;
```

## Testing and fuzzing

```sh
cargo test -p ceg-forensic                     # known vectors + 20 000-case random-input tests per parser
cd crates/forensic-parsers/fuzz && cargo +nightly fuzz run evm_tx -- -max_total_time=300
```

The fuzz targets are `rlp`, `evm_tx`, `abi` and `btc_tx`, and `cargo-fuzz` needs a nightly toolchain. The known vectors are
the EIP-155 example transaction, Bitcoin block 170 (`f4184fc5…9e16`), and the BIP 173 and BIP 350 addresses.
