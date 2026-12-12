use ceg_security_test::{evaluate_gate, ScanOutcome};
use anyhow::Result;

fn main() -> Result<()> {
    let outcomes = vec![
        ScanOutcome { tool: "semgrep".into(), domain: "sast".into(), severity: "high".into(), count: 0, blocking: true },
        ScanOutcome { tool: "trivy".into(), domain: "sca".into(), severity: "medium".into(), count: 2, blocking: true },
    ];
    let mode = std::env::var("CEG_SECURITY_GATE_MODE").unwrap_or_else(|_| "audit".into());
    let failing = evaluate_gate(&outcomes, &mode)?;
    println!("security gate mode={mode} failing={failing}");
    if failing {
        anyhow::bail!("security gate: blocking findings present");
    }
    Ok(())
}
