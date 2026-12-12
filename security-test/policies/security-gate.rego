package security_gate

# OPA policy for security gates & governance (Rego v1 syntax, OPA >= 1.0).
#
# Graduated enforcement:
#   - mode = "audit"  -> never block (tune false positives)
#   - mode = "block"  -> block on any high/critical finding marked blocking
#
# Input (example) supplied by the security-gate job in .github/workflows/ci-sec-check.yml:
#   {
#     "mode": "audit" | "block",
#     "findings": [
#       {"tool": "semgrep", "domain": "sast", "severity": "high", "count": 1, "blocking": true},
#       ...
#     ]
#   }

blocking_severities := {"high", "critical"}

# Findings that would block a build in "block" mode (reported in both modes, for dashboards).
blocking_findings contains f if {
	some f in input.findings
	f.blocking
	f.severity in blocking_severities
	f.count > 0
}

# Audit mode never blocks; only "block" mode turns blocking findings into a failed gate.
default block := false

block if {
	input.mode == "block"
	count(blocking_findings) > 0
}

decision := {
	"mode": input.mode,
	"block": block,
	"blocking_findings": count(blocking_findings),
}
