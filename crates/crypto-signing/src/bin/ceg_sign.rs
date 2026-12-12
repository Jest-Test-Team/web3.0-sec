//! ceg-sign: key generation, signing and verification for files, JSON and manifests.
use ceg_signing::manifest::{Manifest, SignedManifest};
use ceg_signing::*;
use clap::{Parser, Subcommand};
use std::{fs, path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(name = "ceg-sign", version, about = "Crypto-agile evidence and manifest signing")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a key file (contains the secret; protect it).
    Keygen {
        #[arg(long, default_value = "ed25519")]
        alg: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Print the public part of a key file.
    Pubkey { key: PathBuf },
    /// Sign a file; writes a detached signature JSON.
    Sign {
        #[arg(long)]
        key: Vec<PathBuf>,
        #[arg(long)]
        context: String,
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a detached signature set against trusted public keys.
    Verify {
        #[arg(long = "trust")]
        trust: Vec<PathBuf>,
        #[arg(long)]
        context: String,
        file: PathBuf,
        #[arg(long)]
        sig: PathBuf,
        #[arg(long, default_value_t = 1)]
        min: usize,
        /// Require a valid signature of this algorithm (repeatable).
        #[arg(long = "require-alg")]
        require_alg: Vec<String>,
        /// Migration stage policy: classical, hybrid or post-quantum.
        #[arg(long)]
        stage: Option<String>,
    },
    /// Build and sign a manifest of every file under a directory.
    ManifestSign {
        dir: PathBuf,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        key: Vec<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify a signed manifest and compare it to a directory.
    ManifestVerify {
        dir: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long = "trust")]
        trust: Vec<PathBuf>,
        #[arg(long, default_value_t = 1)]
        min: usize,
        #[arg(long = "require-alg")]
        require_alg: Vec<String>,
        /// Migration stage policy: classical, hybrid or post-quantum.
        #[arg(long)]
        stage: Option<String>,
    },
    /// List supported algorithms and their status.
    Algorithms,
}

fn parse_alg(s: &str) -> Result<Algorithm, String> {
    Algorithm::parse(s).ok_or_else(|| {
        format!(
            "unknown algorithm {s} (known: {})",
            Algorithm::ALL.iter().map(|a| a.as_str()).collect::<Vec<_>>().join(", ")
        )
    })
}

fn parse_stage(s: &str) -> Result<migration::Stage, String> {
    serde_json::from_value(serde_json::Value::String(s.into()))
        .map_err(|_| format!("unknown stage {s} (classical, hybrid, post-quantum)"))
}

fn load_key(p: &PathBuf) -> Result<KeyFile, String> {
    serde_json::from_slice(&fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?).map_err(|e| e.to_string())
}

fn trust_store(paths: &[PathBuf]) -> Result<TrustStore, String> {
    let mut t = TrustStore::new();
    for p in paths {
        t.add(&load_key(p)?, &p.display().to_string()).map_err(|e| e.to_string())?;
    }
    Ok(t)
}

fn policy(min: usize, req: &[String], stage: Option<&str>) -> Result<VerifyPolicy, String> {
    let base = match stage {
        Some(s) => parse_stage(s)?.policy(),
        None => VerifyPolicy::default(),
    };
    Ok(VerifyPolicy {
        min_signatures: min,
        required_algorithms: req.iter().map(|s| parse_alg(s)).collect::<Result<_, _>>()?,
        ..base
    })
}

fn now() -> String {
    // seconds precision UTC without extra dependencies
    let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (d, s) = (secs / 86400, secs % 86400);
    let (y, m, day) = civil_from_days(d as i64);
    format!("{y:04}-{m:02}-{day:02}T{:02}:{:02}:{:02}Z", s / 3600, (s / 60) % 60, s % 60)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

fn run(cli: Cli) -> Result<bool, String> {
    let e = |e: Error| e.to_string();
    match cli.cmd {
        Cmd::Keygen { alg, out } => {
            let k = SigningKey::generate(parse_alg(&alg)?).map_err(e)?;
            let json = serde_json::to_vec_pretty(&k.to_key_file()).unwrap();
            write_private(&out, &json)?;
            println!("{}", k.kid());
        }
        Cmd::Pubkey { key } => println!("{}", serde_json::to_string_pretty(&load_key(&key)?.public_only()).unwrap()),
        Cmd::Sign { key, context, file, out } => {
            let data = fs::read(&file).map_err(|x| x.to_string())?;
            let mut sigs = Vec::new();
            for k in &key {
                sigs.push(sign(&load_key(k)?.signing_key().map_err(e)?, &context, &data).map_err(e)?);
            }
            fs::write(&out, serde_json::to_vec_pretty(&sigs).unwrap()).map_err(|x| x.to_string())?;
        }
        Cmd::Verify { trust, context, file, sig, min, require_alg, stage } => {
            let data = fs::read(&file).map_err(|x| x.to_string())?;
            let sigs: Vec<Signature> =
                serde_json::from_slice(&fs::read(&sig).map_err(|x| x.to_string())?).map_err(|x| x.to_string())?;
            let r =
                trust_store(&trust)?.verify_set(&context, &data, &sigs, &policy(min, &require_alg, stage.as_deref())?);
            println!("{}", serde_json::to_string_pretty(&r).unwrap());
            return Ok(r.ok);
        }
        Cmd::ManifestSign { dir, subject, key, out } => {
            let keys = key.iter().map(|k| load_key(k)?.signing_key().map_err(e)).collect::<Result<Vec<_>, _>>()?;
            let m = Manifest::from_dir(&subject, &now(), &dir).map_err(e)?;
            let sm = m.sign(&keys.iter().collect::<Vec<_>>()).map_err(e)?;
            fs::write(&out, serde_json::to_vec_pretty(&sm).unwrap()).map_err(|x| x.to_string())?;
            println!("{} files signed by {} key(s)", sm.manifest.files.len(), sm.signatures.len());
        }
        Cmd::ManifestVerify { dir, manifest, trust, min, require_alg, stage } => {
            let sm: SignedManifest =
                serde_json::from_slice(&fs::read(&manifest).map_err(|x| x.to_string())?).map_err(|x| x.to_string())?;
            let report = sm.verify(&trust_store(&trust)?, &policy(min, &require_alg, stage.as_deref())?).map_err(e)?;
            let diff = sm.manifest.diff(&manifest::scan(&dir).map_err(e)?);
            let ok = report.ok && diff.is_clean();
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({"ok": ok, "signatures": report, "files": diff}))
                    .unwrap()
            );
            return Ok(ok);
        }
        Cmd::Algorithms => println!(
            "{}",
            serde_json::to_string_pretty(&Algorithm::ALL.iter().map(|a| a.info()).collect::<Vec<_>>()).unwrap()
        ),
    }
    Ok(true)
}

fn write_private(path: &PathBuf, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        f.write_all(data).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    fs::write(path, data).map_err(|e| e.to_string())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
