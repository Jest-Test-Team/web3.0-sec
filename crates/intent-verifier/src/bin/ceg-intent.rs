//! `ceg-intent`: transaction intent verification CLI.

use ceg_intent::abi::{Function, decode_call, parse_abi};
use ceg_intent::binding::{self, SignedApproval};
use ceg_intent::eip712::TypedData;
use ceg_intent::erc7730::{self, Registry, Severity, Subject};
use ceg_intent::intent::{Decision, Intent, Payload, Request};
use ceg_intent::rpc::Rpc;
use ceg_intent::tx::Tx;
use ceg_intent::util::unhex;
use ceg_intent::{proxy, simulate};
use ceg_signing::{KeyFile, TrustStore, VerifyPolicy};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "ceg-intent",
    version,
    about = "Transaction intent verifier: EIP-712, ERC-7730, calldata, proxies, simulation, signed approvals"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate EIP-712 typed data and print domain separator, struct hash and digest.
    HashTyped { file: PathBuf },
    /// Decode calldata (built-in ABIs plus an optional ABI file).
    Decode {
        #[arg(long)]
        data: String,
        #[arg(long, default_value = "0x0000000000000000000000000000000000000000")]
        to: String,
        #[arg(long)]
        abi: Option<PathBuf>,
    },
    /// Render a payload (tx or typed data JSON) with ERC-7730 descriptors.
    Render {
        #[arg(long)]
        payload: PathBuf,
        #[arg(long = "descriptor", required = true)]
        descriptors: Vec<PathBuf>,
        #[arg(long)]
        abi: Option<PathBuf>,
        #[arg(long)]
        registry: Option<PathBuf>,
    },
    /// Lint ERC-7730 descriptors. Exit 1 on errors (or warnings with --strict).
    Lint {
        files: Vec<PathBuf>,
        #[arg(long)]
        strict: bool,
    },
    /// Generate an ERC-7730 descriptor skeleton from an ABI.
    Scaffold {
        #[arg(long)]
        abi: PathBuf,
        #[arg(long)]
        chain_id: u64,
        #[arg(long)]
        address: String,
    },
    /// Resolve a proxy chain over JSON-RPC.
    Proxy {
        address: String,
        #[arg(long, env = "CEG_EVM_RPC_URL")]
        rpc: String,
        #[arg(long, default_value = "latest")]
        block: String,
    },
    /// Simulate a transaction (eth_simulateV1, falling back to debug_traceCall) and print asset changes.
    Simulate {
        tx: PathBuf,
        #[arg(long, env = "CEG_EVM_RPC_URL")]
        rpc: String,
        #[arg(long, default_value = "latest")]
        block: String,
    },
    /// Verify a payload against an intent. Exit 0 approved, 2 review, 3 rejected.
    Verify {
        /// Request JSON: {intent, payload, abi?, descriptors?, registry?, proxy?, simulation?}
        request: PathBuf,
        /// Resolve the target's proxy chain and simulate over this RPC endpoint.
        #[arg(long)]
        rpc: Option<String>,
        #[arg(long = "descriptor")]
        descriptors: Vec<PathBuf>,
    },
    /// Verify, then sign an approval record bound to the payload hash.
    Approve {
        request: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, default_value_t = 300)]
        ttl: u64,
        /// Review reason codes the approver acknowledges.
        #[arg(long = "ack")]
        ack: Vec<String>,
        #[arg(long)]
        approver: Option<String>,
        #[arg(long)]
        rpc: Option<String>,
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Check that a payload is exactly what a signed approval covers.
    Check {
        #[arg(long)]
        approval: PathBuf,
        #[arg(long)]
        payload: PathBuf,
        #[arg(long)]
        intent: Option<PathBuf>,
        /// Trusted public key files.
        #[arg(long = "trust", required = true)]
        trust: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min_signatures: usize,
    },
}

fn read_json(p: &Path) -> Result<Value, String> {
    let b = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
    serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn print(v: &impl serde::Serialize) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn build_request(path: &Path, rpc: Option<&str>, descriptors: &[PathBuf]) -> Result<Request, String> {
    let mut req: Request = serde_json::from_value(read_json(path)?).map_err(|e| format!("request: {e}"))?;
    for d in descriptors {
        req.descriptors.push(read_json(d)?);
    }
    if req.now.is_none() {
        req.now = Some(now());
    }
    if let Some(url) = rpc {
        if let Payload::Tx(tx) = Payload::from_json(&req.payload)? {
            let client = Rpc::new(url);
            if let Some(to) = tx.to_addr()? {
                if req.proxy.is_none() {
                    req.proxy = Some(proxy::resolve_with(&to, "latest", |m, p| client.call(m, p))?);
                }
            }
            if req.simulation.is_none() {
                let mut t = tx.clone();
                if t.from.is_none() {
                    t.from = req.intent.from.clone();
                }
                req.simulation = Some(simulate::simulate_with(&t, "latest", |m, p| client.call(m, p))?);
            }
        }
    }
    Ok(req)
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.cmd {
        Cmd::HashTyped { file } => {
            let td = TypedData::from_json(&read_json(&file)?)?;
            print(&td.hash()?);
        }
        Cmd::Decode { data, to, abi } => {
            let abi = abi.map(|p| read_json(&p).and_then(|v| parse_abi(&v))).transpose()?.unwrap_or_default();
            print(&decode_call(&abi, &to, &unhex(&data)?)?);
        }
        Cmd::Render { payload, descriptors, abi, registry } => {
            let reg: Registry = registry
                .map(|p| read_json(&p).and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string())))
                .transpose()?
                .unwrap_or_default();
            let descs = descriptors.iter().map(|p| read_json(p)).collect::<Result<Vec<_>, _>>()?;
            let out = match Payload::from_json(&read_json(&payload)?)? {
                Payload::TypedData(v) => {
                    let td = TypedData::from_json(&v)?;
                    descs
                        .iter()
                        .map(|d| erc7730::render(d, &Subject::Typed { data: &td }, &reg))
                        .find(|c| c.matched)
                        .unwrap_or_else(|| erc7730::render(&descs[0], &Subject::Typed { data: &td }, &reg))
                }
                Payload::Tx(tx) => {
                    let abi = abi.map(|p| read_json(&p).and_then(|v| parse_abi(&v))).transpose()?.unwrap_or_default();
                    let to = tx.to_addr()?.ok_or("tx has no to")?;
                    let value = tx.value()?;
                    let call = decode_call(&abi, &to, &tx.data_bytes()?)?;
                    let s = Subject::Call {
                        chain_id: tx.chain_id(),
                        from: tx.from.as_deref(),
                        to: &to,
                        value: &value,
                        call: &call,
                    };
                    descs
                        .iter()
                        .map(|d| erc7730::render(d, &s, &reg))
                        .find(|c| c.matched)
                        .unwrap_or_else(|| erc7730::render(&descs[0], &s, &reg))
                }
            };
            print(&out);
            if !out.matched {
                return Ok(ExitCode::from(2));
            }
        }
        Cmd::Lint { files, strict } => {
            let mut bad = false;
            let mut all = Vec::new();
            for f in &files {
                let d = erc7730::lint(&read_json(f)?);
                bad |= d.iter().any(|x| x.severity == Severity::Error || (strict && x.severity == Severity::Warning));
                all.push(json!({"file": f.display().to_string(), "diagnostics": d}));
            }
            print(&all);
            if bad {
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::Scaffold { abi, chain_id, address } => {
            let fns: Vec<Function> = parse_abi(&read_json(&abi)?)?;
            print(&erc7730::scaffold(chain_id, &address, &fns));
        }
        Cmd::Proxy { address, rpc, block } => {
            let c = Rpc::new(&rpc);
            print(&proxy::resolve_with(&address, &block, |m, p| c.call(m, p))?);
        }
        Cmd::Simulate { tx, rpc, block } => {
            let t: Tx = serde_json::from_value(read_json(&tx)?).map_err(|e| e.to_string())?;
            let c = Rpc::new(&rpc);
            print(&simulate::simulate_with(&t, &block, |m, p| c.call(m, p))?);
        }
        Cmd::Verify { request, rpc, descriptors } => {
            let req = build_request(&request, rpc.as_deref(), &descriptors)?;
            let v = ceg_intent::verify(&req)?;
            print(&v);
            return Ok(ExitCode::from(match v.decision {
                Decision::Approved => 0,
                Decision::Review => 2,
                Decision::Rejected => 3,
            }));
        }
        Cmd::Approve { request, key, ttl, ack, approver, rpc, out } => {
            let req = build_request(&request, rpc.as_deref(), &[])?;
            let v = ceg_intent::verify(&req)?;
            let kf: KeyFile = serde_json::from_value(read_json(&key)?).map_err(|e| e.to_string())?;
            let sk = kf.signing_key().map_err(|e| e.to_string())?;
            let rec = binding::record_for(&v, &req.intent, now(), ttl, &ack, approver, None)?;
            let signed = binding::sign(&rec, &sk)?;
            let s = serde_json::to_string_pretty(&signed).map_err(|e| e.to_string())?;
            match out {
                Some(p) => std::fs::write(&p, s + "\n").map_err(|e| format!("{}: {e}", p.display()))?,
                None => println!("{s}"),
            }
        }
        Cmd::Check { approval, payload, intent, trust, min_signatures } => {
            let a: SignedApproval = serde_json::from_value(read_json(&approval)?).map_err(|e| e.to_string())?;
            let i: Option<Intent> = intent
                .map(|p| read_json(&p).and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string())))
                .transpose()?;
            let mut ts = TrustStore::new();
            for p in &trust {
                let kf: KeyFile = serde_json::from_value(read_json(p)?).map_err(|e| e.to_string())?;
                ts.add(&kf, &p.display().to_string()).map_err(|e| e.to_string())?;
            }
            let pol = VerifyPolicy { min_signatures, ..Default::default() };
            let r = binding::check(&a, &read_json(&payload)?, i.as_ref(), &ts, &pol, now())?;
            print(&r);
            if !r.ok {
                return Ok(ExitCode::from(1));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ceg-intent: {e}");
            ExitCode::from(4)
        }
    }
}
