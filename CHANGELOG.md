# Changelog

All notable changes to **AI Security Engineer** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] - 2026-11-27

### Added
- **Core CLI Commands:**
  - `ai-security-engineer scan`: Primary audit command with severity thresholds (`--severity`), build failure gates (`--fail-on`), and multiple output formats (`table`, `json`, `sarif`, `markdown`).
  - `ai-security-engineer doctor`: Environment diagnostics verifying Python runtime, Git binary, scanner health, and offline advisory DB status.
  - `ai-security-engineer detect`: Technology stack detection for Python, Node.js, Docker, and CI/CD pipelines.
  - `ai-security-engineer rules`: Comprehensive rule catalog displaying 27 registered security rules with CWE mappings and descriptions.
  - `ai-security-engineer explain`: Vulnerability guidance with deterministic offline remediation explanations and optional local LLM integration.
  - `ai-security-engineer fix`: Interactive approval-based remediation engine with syntax-highlighted unified diffs, atomic writes, and permission preservation.
- **Scanner Engines:**
  - **Secrets Scanner:** Shannon entropy calculation, multiline PEM private key scrubbing, and regex patterns for AWS keys, GitHub tokens, Slack webhooks, OpenAI API keys, JWTs, and generic tokens.
  - **SAST Scanner:** Pure Python AST parsing detecting command injection (`shell=True`, `os.system`), insecure deserialization (`pickle`, PyYAML `yaml.load`), dangerous dynamic evaluation (`eval`, `exec`), weak hashing (`hashlib.md5`, `hashlib.sha1`), debug mode in web frameworks (`debug=True`), and disabled TLS verification (`verify=False`).
  - **SCA Scanner:** Static dependency manifest parser for `requirements.txt` and npm `package-lock.json` with version specifier range overlap checking and unpinned dependency warnings. Explicit reporting for unsupported manifest formats (`poetry.lock`, `Cargo.lock`, `go.mod`, etc.) via `SCA-UNSUPPORTED-MANIFEST`.
  - **Misconfiguration Scanner:** Dockerfile root user detection (`MISC-001`) and cleartext HTTP URL transmission detection (`MISC-002`).
- **Security Hardened Architecture:**
  - Complete elimination of untrusted code execution during audits.
  - Path canonicalization with strict repository root containment and symlink escape defenses.
  - Repository configuration isolation preventing untrusted `.ai_security_engineer.yaml` from disabling security rules or changing AI endpoints.
  - Output sanitization preventing Rich markup tag injection and dynamic markdown code-fence length expansion.
  - Valid SARIF 2.1.0 output generation compliant with GitHub Code Scanning specifications.
  - Local AI SSRF protection enforcing loopback-only connections, IP pinning, DNS rebinding mitigation, and HTTP redirect blocking.
  - GitHub Actions composite action (`action.yml`) with strict input allowlists and option isolation delimiter (`--`).

### Security
- Comprehensive independent security audit and remediation covering 14 original findings (`KAV-SEC-01` through `KAV-SEC-14`) and 4 pre-release review blockers (`NEW-01` through `NEW-04`).
- Zero telemetry and 100% offline-first audit operation.
