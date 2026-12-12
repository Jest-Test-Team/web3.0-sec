#!/usr/bin/env python3
"""Turn the AppSec job reports into the OPA input of security-test/policies/security-gate.rego.

    python3 -I security/gate/summarize.py <reports-dir> <mode> <out.json> [summary.md]

<reports-dir> holds the artifacts the ci-sec-check.yml jobs uploaded, one sub-directory per job.
Known report files are counted by severity; RASP and IAST results become UNSUPPORTED/FAIL
entries. Unknown files are ignored. Report contents are untrusted: only counts and fixed
labels are written out, never rule messages or matched source text.
"""
import json
import sys
from collections import Counter
from pathlib import Path

SEVERITIES = ("critical", "high", "medium", "low", "info")
# Domains whose high/critical findings block the build once SECURITY_GATE_MODE=block.
BLOCKING_DOMAINS = {"sast", "sca", "secrets", "iac", "container", "dast", "rasp"}


def load(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def sarif_severity(result, rules):
    props = result.get("properties") or {}
    rule = rules.get(result.get("ruleId")) or {}
    score = props.get("security-severity") or (rule.get("properties") or {}).get("security-severity")
    try:
        score = float(score)
        return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
    except (TypeError, ValueError):
        pass
    level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
    return {"error": "high", "warning": "medium", "note": "low"}.get(level, "info")


def count_sarif(doc):
    counts = Counter()
    for run in doc.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        rules = {r.get("id"): r for r in driver.get("rules") or [] if isinstance(r, dict)}
        for result in run.get("results") or []:
            if (result.get("suppressions") or []) or result.get("kind") in ("pass", "notApplicable"):
                continue
            counts[sarif_severity(result, rules)] += 1
    return counts


def norm(sev):
    sev = str(sev or "").lower()
    return {"moderate": "medium", "negligible": "info", "unknown": "info", "informational": "info"}.get(sev, sev) \
        if sev else "info"


def count_osv(doc):
    counts = Counter()
    for result in doc.get("results") or []:
        for package in result.get("packages") or []:
            for group in package.get("groups") or [{}] * len(package.get("vulnerabilities") or []):
                score = group.get("max_severity")
                try:
                    score = float(score)
                    sev = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
                except (TypeError, ValueError):
                    sev = "medium"
                counts[sev] += 1
    return counts


def count_bandit(doc):
    return Counter(norm(r.get("issue_severity")) for r in doc.get("results") or [])


def count_grype(doc):
    return Counter(norm((m.get("vulnerability") or {}).get("severity")) for m in doc.get("matches") or [])


def count_zap(doc):
    counts = Counter()
    for site in doc.get("site") or []:
        for alert in site.get("alerts") or []:
            risk = str(alert.get("riskcode", "0"))
            counts[{"3": "high", "2": "medium", "1": "low"}.get(risk, "info")] += 1
    return counts


def count_nuclei(path):
    counts = Counter()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            counts[norm((json.loads(line).get("info") or {}).get("severity"))] += 1
        except ValueError:
            continue
    return counts


# (glob, tool, domain, counter)
SOURCES = [
    ("**/semgrep.sarif", "semgrep", "sast", count_sarif),
    ("**/gosec.sarif", "gosec", "sast", count_sarif),
    ("**/bandit.json", "bandit", "sast", count_bandit),
    ("**/osv.json", "osv-scanner", "sca", count_osv),
    ("**/gitleaks.sarif", "gitleaks", "secrets", count_sarif),
    ("**/checkov.sarif", "checkov", "iac", count_sarif),
    ("**/trivy-config.sarif", "trivy-config", "iac", count_sarif),
    ("**/trivy-fs.sarif", "trivy-fs", "container", count_sarif),
    ("**/zizmor.sarif", "zizmor", "ci", count_sarif),
    ("**/grype.json", "grype", "sbom", count_grype),
    ("**/zap-baseline.json", "zap-baseline", "dast", count_zap),
    ("**/zap-full.json", "zap-full", "dast", count_zap),
    ("**/zap-api.json", "zap-api", "dast", count_zap),
]


def main():
    reports, mode, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
    if mode not in ("audit", "block"):
        raise SystemExit("mode must be audit or block")
    findings, rows = [], []

    def add(tool, domain, counts, status="ran"):
        rows.append((tool, domain, status, counts))
        for sev in SEVERITIES:
            if counts.get(sev):
                findings.append({"tool": tool, "domain": domain, "severity": sev, "count": counts[sev],
                                 "blocking": domain in BLOCKING_DOMAINS})

    for pattern, tool, domain, counter in SOURCES:
        for path in sorted(reports.glob(pattern)):
            doc = load(path)
            if doc is None:
                rows.append((tool, domain, "unreadable report", Counter()))
                continue
            add(tool, domain, counter(doc))
    for path in sorted(reports.glob("**/nuclei.jsonl")):
        add("nuclei", "dast", count_nuclei(path))
    for path in sorted(reports.glob("**/rasp-*.json")):
        doc = load(path) or {}
        mode_name = str(doc.get("mode", "?"))
        failed = int(doc.get("fail", 0) or 0)
        status = "FAIL" if failed else "UNSUPPORTED" if int(doc.get("unsupported", 0) or 0) else "PASS"
        add(f"rasp-{mode_name}", "rasp", Counter({"high": failed}), status)
    for path in sorted(reports.glob("**/iast.json")):
        doc = load(path) or {}
        add("iast", "iast", Counter(), str(doc.get("status", "UNSUPPORTED")))

    out.write_text(json.dumps({"mode": mode, "findings": findings}, indent=2) + "\n", encoding="utf-8")
    if len(sys.argv) > 4:
        lines = ["| Tool | Domain | Status | Critical | High | Medium | Low | Info |",
                 "|------|--------|--------|---------:|-----:|-------:|----:|-----:|"]
        for tool, domain, status, counts in rows:
            lines.append(f"| {tool} | {domain} | {status} | " + " | ".join(str(counts.get(s, 0)) for s in SEVERITIES) + " |")
        if not rows:
            lines.append("| (no reports found) | | | | | | | |")
        Path(sys.argv[4]).write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
