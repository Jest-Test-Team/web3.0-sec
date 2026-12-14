//! ceg-parse: hardened forensic parsers on the command line.
//!
//! ceg-parse rlp|evm-tx|btc-tx [--network mainnet|testnet|regtest] INPUT
//! ceg-parse abi --sig 'transfer(address,uint256)' INPUT
//!
//! INPUT is hex (0x optional), @file (hex text or raw bytes with --raw) or - for stdin.
//! Exit codes: 0 parsed, 1 rejected (error JSON on stdout), 2 usage.
use ceg_forensic::{Limits, ParseError, abi, btc, decode_hex, evm_tx, rlp};
use std::io::Read;
use std::process::ExitCode;

const USAGE: &str = "usage: ceg-parse <rlp|evm-tx|abi|btc-tx> [--sig SIG] [--network NET] [--raw] [--max-input N] [--max-depth N] [--max-items N] <hex|@file|->";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(Failure::Usage(m)) => {
            eprintln!("{m}\n{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Parse(e)) => {
            println!("{}", serde_json::json!({"error": e}));
            eprintln!("rejected: {e}");
            ExitCode::from(1)
        }
    }
}

enum Failure {
    Usage(String),
    Parse(ParseError),
}

impl From<ParseError> for Failure {
    fn from(e: ParseError) -> Self {
        Failure::Parse(e)
    }
}

fn run(args: &[String]) -> Result<serde_json::Value, Failure> {
    let mut it = args.iter();
    let kind = it.next().ok_or_else(|| Failure::Usage("missing parser".into()))?;
    if kind == "help" || kind == "-h" || kind == "--help" {
        return Err(Failure::Usage(String::new()));
    }
    let (mut sig, mut net, mut raw, mut input) = (None, btc::MAINNET, false, None);
    let mut l = Limits::default();
    while let Some(a) = it.next() {
        let mut num = |name: &str| -> Result<usize, Failure> {
            it.next().and_then(|v| v.parse().ok()).ok_or_else(|| Failure::Usage(format!("{name} needs a number")))
        };
        match a.as_str() {
            "--sig" => sig = Some(it.next().cloned().ok_or_else(|| Failure::Usage("--sig needs a value".into()))?),
            "--network" => {
                let n = it.next().ok_or_else(|| Failure::Usage("--network needs a value".into()))?;
                net = btc::network(n).ok_or_else(|| Failure::Usage(format!("unknown network {n}")))?;
            }
            "--raw" => raw = true,
            "--max-input" => l.max_input = num("--max-input")?,
            "--max-depth" => l.max_depth = num("--max-depth")?,
            "--max-items" => l.max_items = num("--max-items")?,
            _ if input.is_none() => input = Some(a.clone()),
            _ => return Err(Failure::Usage(format!("unexpected argument {a}"))),
        }
    }
    let input = input.ok_or_else(|| Failure::Usage("missing input".into()))?;
    let cap = l.max_input.min(ceg_forensic::HARD_MAX_INPUT);
    let read_limited = |r: &mut dyn Read| -> Result<Vec<u8>, Failure> {
        let mut buf = Vec::new();
        // read at most 2*cap+3 bytes: hex doubles the size; anything longer is rejected anyway
        r.take((cap as u64) * 2 + 3).read_to_end(&mut buf).map_err(|e| Failure::Usage(e.to_string()))?;
        Ok(buf)
    };
    let bytes_in = if input == "-" {
        read_limited(&mut std::io::stdin())?
    } else if let Some(p) = input.strip_prefix('@') {
        let mut f = std::fs::File::open(p).map_err(|e| Failure::Usage(format!("{p}: {e}")))?;
        read_limited(&mut f)?
    } else {
        input.into_bytes()
    };
    let data = if raw { bytes_in } else { decode_hex(&String::from_utf8_lossy(&bytes_in))? };
    Ok(match kind.as_str() {
        "rlp" => rlp::decode_json(&data, &l)?,
        "evm-tx" => evm_tx::parse(&data, &l)?,
        "btc-tx" => btc::parse(&data, &l, &net)?,
        "abi" => abi::decode(&sig.ok_or_else(|| Failure::Usage("abi needs --sig".into()))?, &data, &l)?,
        k => return Err(Failure::Usage(format!("unknown parser {k}"))),
    })
}
