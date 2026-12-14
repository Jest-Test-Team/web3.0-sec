**English** | [繁體中文](SECURITY.zh-TW.md)

# Security policy — ChainEvidence Guard security-test

## Supported versions

This is a security-testing scaffold, not a production service. No release
channels are formally supported.

## Reporting a vulnerability

Please disclose security issues responsibly. Open a GitHub issue (or contact the
repository maintainers) with:

- affected component / path
- reproduction steps
- severity assessment (CVSS if available)
- suggested fix

Do not post secrets, tokens, or real credentials in issues.

## Scan findings

Findings from SAST/SCA/container/IaC/DAST are tracked as GitHub code-scanning
alerts (SARIF uploads). Tune in `audit` mode before enabling `block` gates so
legitimate findings are not lost in false-positive noise.

## Disclaimer

Provider/tool integrations (Semgrep, CodeQL, Snyk, Trivy, Checkov, ZAP, Nuclei,
cosign) are configured as examples. Pin versions and adapt thresholds to your
environment before production use.
