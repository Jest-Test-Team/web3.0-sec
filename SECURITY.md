**English** | [繁體中文](SECURITY.zh-TW.md)

# Security Policy

ChainEvidence Guard is security infrastructure. Please report vulnerabilities privately via
[GitHub Security Advisories](https://github.com/Jest-Test-Team/web3.0-sec/security/advisories/new).
Do not open public issues for undisclosed vulnerabilities.

- We aim to acknowledge reports within 3 business days.
- Supported versions: the latest minor release of each package.
- Scope: every crate, Go module, npm package, GitHub Action and the VS Code extension in this repository.

## Design principles
- Read-only by default: intelligence and investigation tools never move funds.
- Fail-closed for policy decisions unless a policy explicitly opts into fail-open.
- Forensic parsers extract metadata only; they never decrypt or brute-force wallet secrets.
- Releases ship with SBOMs, build provenance and signatures (classical + ML-DSA hybrid).
