//! ceg-supply-chain: scan a Solidity project's dependency supply chain.
//!
//! ceg-supply-chain scan [DIR] [--advisories osv.json] [--format json|sarif|text] [-o FILE] [--fail-on SEV]
//! Exit codes: 0 clean (below --fail-on), 1 error, 2 usage, 3 findings at or above --fail-on.
use ceg_supply_chain::{Input, SKIP_DIRS, sarif, scan, severity_rank, wanted};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: ceg-supply-chain scan [DIR] [--advisories osv.json] [--format json|sarif|text] [-o FILE] [--fail-on info|low|medium|high|critical|none]";
const MAX_FILE: u64 = 8 << 20;
const MAX_FILES: usize = 20_000;

fn walk(root: &Path, dir: &Path, depth: usize, out: &mut BTreeMap<String, String>) -> std::io::Result<()> {
    if depth > 24 || out.len() >= MAX_FILES {
        return Ok(());
    }
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let ft = e.file_type()?;
        let name = e.file_name().to_string_lossy().to_string();
        let p = e.path();
        if ft.is_symlink() {
            continue; // never follow links out of the project
        }
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                walk(root, &p, depth + 1, out)?;
            }
            continue;
        }
        let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
        if ft.is_file() && wanted(&rel) && e.metadata()?.len() <= MAX_FILE {
            if let Ok(s) = std::fs::read_to_string(&p) {
                out.insert(rel, s);
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(c) => ExitCode::from(c),
        Err((c, m)) => {
            eprintln!("{m}");
            if c == 2 {
                eprintln!("{USAGE}");
            }
            ExitCode::from(c)
        }
    }
}

fn run(args: &[String]) -> Result<u8, (u8, String)> {
    let mut it = args.iter();
    match it.next().map(String::as_str) {
        Some("scan") => {}
        Some("-h" | "--help" | "help") => {
            println!("{USAGE}");
            return Ok(0);
        }
        _ => return Err((2, "missing command".into())),
    }
    let (mut dir, mut adv, mut format, mut out, mut fail_on) =
        (".".to_string(), None, "json".to_string(), None, "high".to_string());
    while let Some(a) = it.next() {
        let mut val = |f: &str| it.next().cloned().ok_or((2u8, format!("{f} needs a value")));
        match a.as_str() {
            "--advisories" | "-advisories" => adv = Some(val(a)?),
            "--format" | "-format" => format = val(a)?,
            "-o" | "--output" => out = Some(val(a)?),
            "--fail-on" | "-fail-on" => fail_on = val(a)?,
            s if !s.starts_with('-') => dir = s.to_string(),
            s => return Err((2, format!("unknown flag {s}"))),
        }
    }
    if fail_on != "none" && severity_rank(&fail_on) == 0 {
        return Err((2, format!("bad --fail-on {fail_on}")));
    }
    let root = Path::new(&dir);
    let mut files = BTreeMap::new();
    walk(root, root, 0, &mut files).map_err(|e| (1, format!("{dir}: {e}")))?;
    let advisories = match adv {
        Some(p) => Some(
            serde_json::from_str(&std::fs::read_to_string(&p).map_err(|e| (1, format!("{p}: {e}")))?)
                .map_err(|e| (1, format!("{p}: {e}")))?,
        ),
        None => None,
    };
    let report = scan(&Input { files, advisories });
    let text = match format.as_str() {
        "json" => serde_json::to_string_pretty(&report).unwrap_or_default(),
        "sarif" => {
            serde_json::to_string_pretty(&sarif::to_sarif(&report, env!("CARGO_PKG_VERSION"))).unwrap_or_default()
        }
        "text" => {
            let mut s = format!(
                "{} files, {} dependencies, {} findings {:?}\n",
                report.files_scanned,
                report.dependencies.len(),
                report.findings.len(),
                report.summary
            );
            for f in &report.findings {
                let loc = f.line.map(|l| format!("{}:{l}", f.file)).unwrap_or_else(|| f.file.clone());
                s += &format!("{:<8} {:<26} {loc}  {}\n", f.severity.to_uppercase(), f.rule, f.message);
            }
            s
        }
        f => return Err((2, format!("unknown format {f}"))),
    };
    match out {
        Some(p) => std::fs::write(&p, text + "\n").map_err(|e| (1, format!("{p}: {e}")))?,
        None => println!("{text}"),
    }
    let hit = fail_on != "none" && severity_rank(report.max_severity()) >= severity_rank(&fail_on);
    Ok(if hit { 3 } else { 0 })
}
