//! ceg-attest: verify wallet runtime attestation evidence.
//!
//! ceg-attest verify --evidence FILE --nonce HEX [--policy FILE]
//! Exit codes: 0 trusted, 1 error, 2 usage, 3 not trusted.
use ceg_attest::{Evidence, Policy, verify};
use std::process::ExitCode;

const USAGE: &str = "usage: ceg-attest verify --evidence evidence.json --nonce HEX [--policy policy.json]";

fn read<T: serde::de::DeserializeOwned>(p: &str) -> Result<T, String> {
    let s = std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?;
    serde_json::from_str(&s).map_err(|e| format!("{p}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("verify") {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let (mut ev, mut nonce, mut pol) = (None, None, None);
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        let v = it.next().cloned();
        match (a.trim_start_matches('-'), v) {
            ("evidence", Some(v)) => ev = Some(v),
            ("nonce", Some(v)) => nonce = Some(v),
            ("policy", Some(v)) => pol = Some(v),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(ev), Some(nonce)) = (ev, nonce) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let run = || -> Result<ceg_attest::Verdict, String> {
        let e: Evidence = read(&ev)?;
        let p: Policy = match &pol {
            Some(p) => read(p)?,
            None => Policy::default(),
        };
        let n = hex::decode(nonce.trim_start_matches("0x")).map_err(|e| format!("nonce: {e}"))?;
        Ok(verify(&e, &n, &p))
    };
    match run() {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            if v.trusted { ExitCode::SUCCESS } else { ExitCode::from(3) }
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
