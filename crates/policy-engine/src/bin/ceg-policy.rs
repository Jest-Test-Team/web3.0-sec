//! `ceg-policy`: Travel Rule policy engine CLI.

use ceg_policy::audit::{self, Record};
use ceg_policy::bundle::{self, Action, Bundle, SignedBundle};
use ceg_policy::decide::TransferContext;
use ceg_policy::ivms101::{self, Options};
use ceg_signing::{KeyFile, TrustStore, VerifyPolicy};
use clap::{Parser, Subcommand};
use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "ceg-policy",
    version,
    about = "Travel Rule policy engine: IVMS101 validation, jurisdiction rules, pre-transaction decisions, versioned policies, audit trail"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Validate an IVMS101 IdentityPayload. Exit 1 if invalid.
    Validate {
        file: PathBuf,
        /// Require originator, beneficiary and both VASPs.
        #[arg(long)]
        complete: bool,
        /// Date for the date-of-birth-in-past check (YYYY-MM-DD).
        #[arg(long)]
        today: Option<String>,
    },
    /// Replace every string in an IVMS101 payload with a short hash (for logs).
    Redact { file: PathBuf },
    /// Decide on a transfer. Exit 0 allow, 2 review, 3 hold, 4 reject.
    Decide {
        transfer: PathBuf,
        /// Policy bundle (plain or signed); defaults to the built-in baseline.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Require a valid signature on the policy from these keys.
        #[arg(long = "policy-trust")]
        policy_trust: Vec<PathBuf>,
        /// Append the decision to this JSONL audit log.
        #[arg(long)]
        audit: Option<PathBuf>,
        /// Sign audit records with this key.
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        actor: Option<String>,
    },
    /// Lint a policy bundle. Exit 1 on errors.
    Lint { policy: PathBuf },
    /// Show what changed between two policy versions.
    Diff { old: PathBuf, new: PathBuf },
    /// Sign a policy bundle.
    SignPolicy {
        policy: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Verify a signed policy bundle.
    VerifyPolicy {
        policy: PathBuf,
        #[arg(long = "trust", required = true)]
        trust: Vec<PathBuf>,
    },
    /// Verify an audit log's hash chain (and signatures with --trust).
    AuditVerify {
        log: PathBuf,
        #[arg(long = "trust")]
        trust: Vec<PathBuf>,
    },
    /// Print the built-in baseline policy.
    Baseline,
}

fn read_json(p: &Path) -> Result<Value, String> {
    serde_json::from_slice(&std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?)
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn print(v: &impl serde::Serialize) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn trust_store(paths: &[PathBuf]) -> Result<TrustStore, String> {
    let mut t = TrustStore::new();
    for p in paths {
        let k: KeyFile = serde_json::from_value(read_json(p)?).map_err(|e| e.to_string())?;
        t.add(&k, &p.display().to_string()).map_err(|e| e.to_string())?;
    }
    Ok(t)
}

/// Loads a plain or signed bundle; with trust keys, a valid signature is required.
fn load_policy(p: Option<&Path>, trust: &[PathBuf]) -> Result<Bundle, String> {
    let v = match p {
        Some(p) => read_json(p)?,
        None => serde_json::from_str(ceg_policy::BASELINE).map_err(|e| e.to_string())?,
    };
    if v.get("bundle").is_some() {
        let sb: SignedBundle = serde_json::from_value(v).map_err(|e| format!("signed policy: {e}"))?;
        if !trust.is_empty() {
            let rep = bundle::verify(&sb, &trust_store(trust)?, &VerifyPolicy::default())?;
            if !rep.ok {
                return Err(format!("policy signature invalid: {}", rep.policy_failures.join("; ")));
            }
        }
        return Ok(sb.bundle);
    }
    if !trust.is_empty() {
        return Err("--policy-trust given but the policy is not signed".into());
    }
    serde_json::from_value(v).map_err(|e| format!("policy: {e}"))
}

fn now() -> String {
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (days, rem) = ((s / 86400) as i64, s % 86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

fn read_log(p: &Path) -> Result<Vec<Record>, String> {
    if !p.exists() {
        return Ok(vec![]);
    }
    std::fs::read_to_string(p)
        .map_err(|e| e.to_string())?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(i, l)| serde_json::from_str(l).map_err(|e| format!("{} line {}: {e}", p.display(), i + 1)))
        .collect()
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.cmd {
        Cmd::Validate { file, complete, today } => {
            let r = ivms101::validate(
                &read_json(&file)?,
                &Options {
                    require_originator: complete,
                    require_beneficiary: complete,
                    require_vasps: complete,
                    today,
                },
            );
            print(&r);
            if !r.valid {
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::Redact { file } => print(&ivms101::redact(&read_json(&file)?)),
        Cmd::Decide { transfer, policy, policy_trust, audit: audit_path, key, actor } => {
            let b = load_policy(policy.as_deref(), &policy_trust)?;
            let ctx: TransferContext =
                serde_json::from_value(read_json(&transfer)?).map_err(|e| format!("transfer: {e}"))?;
            let d = ceg_policy::decide(&b, &ctx)?;
            if let Some(p) = audit_path {
                let log = read_log(&p)?;
                let chk = audit::verify(&log, None);
                if !chk.ok {
                    return Err(format!(
                        "audit log {} is broken; refusing to append: {}",
                        p.display(),
                        chk.problems.join("; ")
                    ));
                }
                let sk = key
                    .map(|k| {
                        read_json(&k)
                            .and_then(|v| serde_json::from_value::<KeyFile>(v).map_err(|e| e.to_string()))
                            .and_then(|kf| kf.signing_key().map_err(|e| e.to_string()))
                    })
                    .transpose()?;
                let rec = audit::append(log.last(), &d, &now(), actor, sk.as_ref())?;
                let mut f =
                    std::fs::OpenOptions::new().create(true).append(true).open(&p).map_err(|e| e.to_string())?;
                writeln!(f, "{}", serde_json::to_string(&rec).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            }
            print(&d);
            return Ok(ExitCode::from(match d.decision {
                Action::Allow => 0,
                Action::Review => 2,
                Action::Hold => 3,
                Action::Reject => 4,
            }));
        }
        Cmd::Lint { policy } => {
            let v = read_json(&policy)?;
            let b: Bundle =
                serde_json::from_value(v.get("bundle").cloned().unwrap_or(v)).map_err(|e| format!("policy: {e}"))?;
            let f = b.lint();
            print(&serde_json::json!({"id": b.id, "version": b.version, "hash": b.hash(), "findings": f}));
            if f.iter().any(|x| x.severity == "error") {
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::Diff { old, new } => {
            let a = load_policy(Some(&old), &[])?;
            let b = load_policy(Some(&new), &[])?;
            for line in bundle::diff(&a, &b) {
                println!("{line}");
            }
        }
        Cmd::SignPolicy { policy, key, out } => {
            let b = load_policy(Some(&policy), &[])?;
            b.compile()?;
            let kf: KeyFile = serde_json::from_value(read_json(&key)?).map_err(|e| e.to_string())?;
            let sb = bundle::sign(&b, &kf.signing_key().map_err(|e| e.to_string())?)?;
            let s = serde_json::to_string_pretty(&sb).map_err(|e| e.to_string())?;
            match out {
                Some(p) => std::fs::write(&p, s + "\n").map_err(|e| e.to_string())?,
                None => println!("{s}"),
            }
        }
        Cmd::VerifyPolicy { policy, trust } => {
            let sb: SignedBundle = serde_json::from_value(read_json(&policy)?).map_err(|e| e.to_string())?;
            let rep = bundle::verify(&sb, &trust_store(&trust)?, &VerifyPolicy::default())?;
            print(&rep);
            if !rep.ok {
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::AuditVerify { log, trust } => {
            let t = if trust.is_empty() { None } else { Some(trust_store(&trust)?) };
            let r = audit::verify(&read_log(&log)?, t.as_ref());
            print(&r);
            if !r.ok {
                return Ok(ExitCode::from(1));
            }
        }
        Cmd::Baseline => print!("{}", ceg_policy::BASELINE),
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ceg-policy: {e}");
            ExitCode::from(1)
        }
    }
}
