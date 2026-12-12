package security_gate

# OPA policy for security gates & governance.
#
# Graduated enforcement:
#   - mode = "audit"  -> never block (tune false positives)
#   - mode = "block"  -> block on any high/critical finding
#
# Input (example) supplied by the aggregate gate job:
#   {
#     "mode": "audit" | "block",
#     "findings": [
#       {"tool": "semgrep", "domain": "sast", "severity": "high", "count": 1, "blocking": true},
#       ...
#     ]
# }

default block = false

block {
    input.mode == "block"
    some f in input.findings
    f.blocking
    f.severity == "high"
    f.count > 0
}

block {
    input.mode == "block"
    some f in input.findings
    f.blocking
    f.severity == "critical"
    f.count > 0
}

# Never block in audit mode (warnings only).
block {
    input.mode == "audit"
    false
}

# Expose which findings drive the decision (for dashboards).
blocking_findings[f] {
    some f in input.findings
    f.blocking
    f.severity == "high"
    f.count > 0
}

blocking_findings[f] {
    some f in input.findings
    f.blocking
    f.severity == "critical"
    f.count > 0
}
