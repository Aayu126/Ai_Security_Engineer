# Changelog

All notable changes to **AI Security Engineer** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] - 2026-11-29

### Added
- **Core CLI Commands:**
  - `ai-security-engineer scan`: Primary audit command with severity thresholds (`--severity`), build failure gates (`--fail-on`), and multiple output formats (`table`, `json`, `sarif`, `markdown`).
  - `ai-security-engineer doctor`: Environment diagnostics verifying Python runtime, Git binary, scanner health, loopback proxy bypass (`ProxyHandler({})`), and offline advisory DB status.
  - `ai-security-engineer detect`: Technology stack detection for Python, Node.js, Docker, and CI/CD pipelines.
  - `ai-security-engineer rules`: Comprehensive rule catalog displaying all 44 registered security rules across 5 categories with CWE mappings and descriptions.
  - `ai-security-engineer explain`: Vulnerability guidance with deterministic offline remediation explanations and optional local loopback Ollama LLM integration (`--ai`).
  - `ai-security-engineer fix`: Interactive approval-based remediation engine with syntax-highlighted unified diffs, AST syntax pre-validation, `.ai_security_engineer.bak` snapshot backups, and atomic writes.
- **CLI Aliases:**
  - `ai-security-engineer`: Primary standard command.
  - `aisec`: Official concise shorthand alias.
  - `kavachly`: Legacy compatibility alias retained from early development (deprecated; may be removed in a future major release).
- **Scanner Engines (44 Registered Rules):**
  - **Secrets Scanner (9 rules: `SEC-001` - `SEC-009`):** Shannon entropy calculation (>4.2 bits/char), multiline PEM private key scrubbing, and regex patterns for AWS keys, GitHub tokens, Slack webhooks, OpenAI API keys, JWTs, generic high-entropy tokens, database connection URIs (PostgreSQL, MongoDB, MySQL, Redis), and Supabase `service_role` keys. Credentials masked across all outputs.
  - **SAST Scanner (16 rules: `SAST-001` - `SAST-016`):** Pure Python AST parsing detecting command injection (`subprocess shell=True`, `os.system`), insecure deserialization (`pickle`, PyYAML `yaml.load`), dangerous dynamic evaluation (`eval`, `exec`), weak hashing (`md5`, `sha1`), debug modes in web frameworks (`debug=True`), disabled TLS verification (`verify=False`), missing route rate limiting (`SAST-009`), unbounded file upload DoS (`SAST-010`), BOLA/IDOR route ownership checks (`SAST-011`), verbose traceback leakage (`SAST-012`), insecure cookie flags (`SAST-013`), SQL injection via unparameterized execution (`SAST-014`), path traversal boundary containment (`SAST-015`), and reflected XSS (`SAST-016`).
  - **Mobile Scanner (4 rules: `MOB-001` - `MOB-004`):** MobSF-inspired static audits of `AndroidManifest.xml` (debuggable, allowBackup, cleartext traffic), exported Android components lacking permission guards, iOS `Info.plist` App Transport Security (ATS) bypasses, and insecure mobile WebView file access.
  - **SCA Scanner (9 rules: 8 curated CVEs + `SCA-UNSUPPORTED-MANIFEST`):** Static dependency manifest parser for Python (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`) and Node.js (`package.json`, `package-lock.json` v1/v2/v3, `yarn.lock`, `pnpm-lock.yaml`) with mathematical version interval algebra supporting multi-branch CVEs (urllib3, flask). Explicit reporting for unsupported manifest formats (`Cargo.lock`, `go.mod`).
  - **Misconfiguration Scanner (6 rules: `MISC-001` - `MISC-006`):** Dockerfile root user detection (`MISC-001`), cleartext HTTP URLs (`MISC-002`), session replay analytics capturing unmasked sensitive inputs under DPDP Act (`MISC-003`), missing minor age verification gate (`MISC-004`), wildcard CORS with credentials allowed (`MISC-005`), and missing baseline web security headers (`MISC-006`).
- **Security Hardened Architecture:**
  - Complete elimination of untrusted code execution during audits.
  - Path canonicalization with strict repository root containment (`is_relative_to`) and symlink escape defenses.
  - Repository configuration isolation preventing untrusted `.ai_security_engineer.yaml` from disabling security rules or modifying ignored paths.
  - Output sanitization preventing Rich markup tag injection and dynamic markdown code-fence length expansion.
  - Valid OASIS SARIF 2.1.0 output compliant with GitHub Code Scanning specifications.
  - Local AI SSRF protection enforcing loopback-only connections, IP pinning, DNS rebinding mitigation, `ProxyHandler({})` ambient proxy bypass, and HTTP redirect blocking.
  - GitHub Actions composite action (`action.yml`) with strict input allowlists and option isolation delimiter (`--`).

### Operational Scope Disclosures
- **Offline Curated SCA Scope:** The embedded dependency advisory database contains 8 curated high-impact advisories (Requests, Urllib3, Flask, Jinja2, Cryptography, Lodash, Axios, JSONWebToken) for air-gapped offline operation. It does not connect to live vulnerability feeds (NVD, OSV, Snyk) and is not an exhaustive vulnerability database.
- **Safety Backups:** Automated remediation creates local `.ai_security_engineer.bak` snapshot backups prior to modifying target files; repeated runs overwrite existing `.bak` snapshots.
- **Test Suite Status:** 269 passed, 3 skipped, 0 failed on Windows AMD64 (Python 3.13.7). The 3 skipped tests evaluate symlink boundary containment, which require elevated privileges (`SeCreateSymbolicLinkPrivilege`) under Windows security policy. Synthetic test fixtures validate detection logic mechanics and do not represent measured real-world detection accuracy across arbitrary production codebases.

### Security
- Comprehensive independent security audit and remediation covering 14 original findings (`KAV-SEC-01` through `KAV-SEC-14`) and 4 pre-release review blockers (`NEW-01` through `NEW-04`).
- Zero telemetry and 100% offline-first audit operation.
