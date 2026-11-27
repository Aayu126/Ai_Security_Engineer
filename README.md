# 🛡️ Kavachly (कवच)

> **Build Fast. Secure Smarter.**
> *Open-Source, Local-First Application Security Auditing CLI*
> *Zero telemetry • Untrusted-safe • Approval-based remediation*

[![CI](https://github.com/Aayu126/-kavachly/actions/workflows/ci.yml/badge.svg)](https://github.com/Aayu126/-kavachly/actions/workflows/ci.yml)
[![Security Self-Audit](https://github.com/Aayu126/-kavachly/actions/workflows/security-audit.yml/badge.svg)](https://github.com/Aayu126/-kavachly/actions/workflows/security-audit.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

---

## 🌟 What is Kavachly?

**Kavachly** (*Kavach* = armor / protective shield in Sanskrit and Hindi) is an open-source, developer-first application security CLI designed to audit codebases locally—without transmitting proprietary source code or credentials to external clouds or third-party servers.

Modern development moves fast, but security tooling often introduces friction, privacy risks, or opaque cloud dependencies. Kavachly combines static application security testing (SAST), secrets scanning, software composition analysis (SCA), and misconfiguration checks into a single, high-performance binary that runs 100% offline.

### Core Philosophy

1. **Developer Privacy & Zero Telemetry:** No analytics, no phone-homes, and zero outbound network calls required. All audit engines run entirely on your local workstation.
2. **Safe Scanning of Untrusted Repositories:** Security tools frequently audit third-party, cloned, or untrusted repositories. Kavachly treats scanned code as *adversarial input*: it strictly avoids executing build scripts (`npm install`, `setup.py`), isolates untrusted repository configuration (`.kavachly.yaml`), enforces anti-symlink containment boundaries, skips oversized or binary files, and protects against ReDoS.
3. **Approval-Based Remediation:** Automated fixes never mutate your files silently. Proposed patches display syntax-colored unified diffs and require explicit interactive confirmation (`[y/N]`) with automatic `.kavachly.bak` snapshot backups, atomic file replacement, and permission preservation.

---

## 🚀 Quick Start

### Installation

```bash
# Install from source
git clone https://github.com/Aayu126/-kavachly.git
cd kavachly
pip install .

# Or install in editable mode for local development
pip install -e ".[dev]"
```

### Basic Commands

```bash
# 1. Audit the current repository
kavachly scan

# 2. Audit a specific project directory with table output
kavachly scan /path/to/project

# 3. Export a standard SARIF 2.1.0 report for GitHub Code Scanning
kavachly scan . --format sarif --output results.sarif

# 4. Enforce a CI/CD build gate (exit code 1 on HIGH or CRITICAL issues)
kavachly scan . --fail-on HIGH

# 5. Run diagnostic health checks on your environment and scanners
kavachly doctor

# 6. Detect project frameworks, language ecosystems, and dependency lockfiles
kavachly detect .

# 7. View the complete catalog of 27 registered security rules and CWEs
kavachly rules

# 8. Explain a vulnerability rule and get remediation advice
kavachly explain SAST-001

# 9. Interactively review and apply safe, verified code fixes
kavachly fix
```

---

## 📊 Example Scan Output

When you run `kavachly scan`, findings are displayed in structured, color-coded terminal panels with clear line locations, confidence scores, CWE classifications, and redacted code snippets:

```text
Target: /workspace/sample-app
Threshold: LOW | Fail-On: HIGH

Scan Completed: /workspace/sample-app
Duration: 0.284s | Files Scanned: 42

┌─────────── HIGH  Command Injection via Shell Execution (SAST-001) ───────────┐
│ File: app/routes.py:34                                                        │
│ Category: SAST | Confidence: HIGH | CWE: CWE-78                               │
│ Direct shell execution via subprocess(shell=True) allows arbitrary command    │
│ execution if untrusted input is interpolated.                                 │
│                                                                               │
│ subprocess.run(f"ping {host}", shell=True)                                    │
└───────────────────────────────────────────────────────────────────────────────┘

┌───────────── CRITICAL  AWS Access Key ID Detected (SEC-001) ─────────────────┐
│ File: config/aws.py:12                                                        │
│ Category: SECRETS | Confidence: HIGH | CWE: CWE-798                           │
│ Hardcoded cloud provider credential found. Leaked keys can lead to full       │
│ cloud infrastructure compromise.                                              │
│                                                                               │
│ AWS_KEY = "AKIA************"                                                  │
└───────────────────────────────────────────────────────────────────────────────┘

┌───────────── HIGH  Vulnerable Dependency: requests (SCA-CVE-2023-32681) ──────┐
│ File: requirements.txt:4                                                      │
│ Category: SCA | Confidence: HIGH | CWE: CWE-1395                              │
│ requests < 2.31.0 leaks Proxy-Authorization headers on cross-origin redirects.│
│                                                                               │
│ requests==2.28.1                                                              │
└───────────────────────────────────────────────────────────────────────────────┘

                      Security Audit Summary
┌────────────────┬────────────────┬───────────────────────────────┐
│ Severity       │ Findings Count │ Quality Gate Status           │
├────────────────┼────────────────┼───────────────────────────────┤
│  CRITICAL      │              1 │ ✘ FAIL (Threshold: HIGH)      │
│  HIGH          │              2 │ ✘ FAIL                        │
│  MEDIUM        │              0 │ ✔ PASS                        │
│  LOW           │              0 │ ✔ PASS                        │
├────────────────┼────────────────┼───────────────────────────────┤
│ Total Findings │              3 │ Action Required               │
└────────────────┴────────────────┴───────────────────────────────┘
```

---

## 🔍 Features & Scope in v0.1.0

| Engine | Detection Mechanisms | Covered Patterns / Targets | Real-World Status |
| :--- | :--- | :--- | :--- |
| **Secrets Scanner** | Shannon entropy analysis, regex pattern matching, multiline PEM scrubbing, automatic secret redaction | AWS Keys (`AKIA...`), GitHub PATs, Slack Webhooks, OpenAI Keys, PEM Private Keys (RSA/EC/DSA/PKCS#8), JWTs, Generic API Keys | **Implemented** (Curated for high-impact tokens; low-entropy custom strings require entropy tuning) |
| **SAST Scanner** | Pure Python AST parsing and syntax tree inspection without code execution | Command Injection (`shell=True`, `os.system`), Insecure Deserialization (`pickle`, PyYAML `yaml.load`), Dynamic Execution (`eval`, `exec`), Weak Hashes (MD5/SHA-1), Web Debug Mode (`debug=True`), Disabled TLS (`verify=False`) | **Implemented** (AST context-aware for Python code) |
| **SCA Scanner** | Static dependency manifest parsing against offline vulnerability advisories with version range overlap detection | Python (`requirements.txt`), Node.js (`package-lock.json`) | **Partially Implemented (Curated Offline Subset):** Includes 8 high-impact advisories (requests, urllib3, flask, jinja2, cryptography, lodash, axios, jsonwebtoken). Does NOT replace live NVD feeds. Unsupported manifests (`poetry.lock`, `Cargo.lock`) are explicitly reported. |
| **Misconfiguration** | Static pattern heuristics for infrastructure and environment hygiene | Dockerfile running as root (`USER` missing), cleartext HTTP endpoints | **Implemented** |
| **Remediation Engine** | Interactive patch application with unified diffs, AST pre-validation, atomic replace, and permission preservation | Command injection fixes, PyYAML safe loader replacement, TLS verification reenabling | **Implemented** |

---

## 🛡️ Security Coverage & Limitations Matrix

A high-level summary across standard application security domains:

| # | Vulnerability Category | Status in v0.1.0 | Rule IDs / Heuristics |
| :- | :--- | :--- | :--- |
| 1 | Hardcoded Secrets & API Keys | **Implemented** | `SEC-001` to `SEC-008` |
| 2 | Command Injection | **Implemented** | `SAST-001`, `SAST-002` |
| 3 | Insecure Deserialization | **Implemented** | `SAST-003`, `SAST-004` |
| 4 | Dangerous Dynamic Code Execution | **Implemented** | `SAST-005` (`eval`, `exec`) |
| 5 | Weak Cryptographic Hashes | **Implemented** | `SAST-006` (`md5`, `sha1`) |
| 6 | Disabled SSL/TLS Verification | **Implemented** | `SAST-008` (`verify=False`) |
| 7 | Container Running as Root | **Implemented** | `MISC-001` (Dockerfile `USER`) |
| 8 | Cleartext HTTP Transmission | **Implemented** | `MISC-002` (Plain HTTP URLs) |
| 9 | Software Composition Analysis | **Partially Implemented** | `SCA-CVE-*` (8 offline advisories) |
| 10 | SQL Injection | **Planned (v0.2.0)** | AST taint analysis planned |
| 11 | Cross-Site Scripting (XSS) | **Planned (v0.2.0)** | Template escaping checks planned |
| 12 | Path Traversal in App Code | **Planned (v0.2.0)** | AST filesystem taint tracking planned |
| 13 | Server-Side Request Forgery | **Partially Implemented** | Known library CVEs (`SCA-CVE-2024-39338`) |
| 14 | Sensitive Config in Repositories | **Implemented** | `SEC-001`–`SEC-008`, `MISC-002` |
| 15 | Web Framework Debug Mode | **Implemented** | `SAST-007` (Flask/Django `debug=True`) |
| 16 | Server-Side Template Injection (SSTI) | **Partially Implemented** | `SCA-CVE-2024-22195` (Jinja2 offline advisory) |
| 17–30 | Advanced runtime & business logic checks | **Planned / Manual Review** | See comprehensive matrix |

*For full details on detection boundaries, assumptions, and unsupported domains, read the complete [Supported Checks Matrix](docs/SUPPORTED_CHECKS.md).*

---

> [!IMPORTANT]
> **Disclaimer & Scope of Static Auditing:**
> Kavachly is a static analysis and security auditing tool designed to identify common security defects, exposed credentials, and known vulnerable dependencies early in the development lifecycle. **Kavachly does NOT replace professional manual penetration testing, concolic execution, runtime vulnerability monitoring, or architectural threat modeling.** Static analysis cannot detect business logic flaws, complex multi-step authorization bypasses, or zero-day vulnerabilities in uncataloged software.

---

## 🛠️ Approval-Based Remediation

Kavachly includes automated fix recipes for common vulnerabilities. To protect developers, fixes follow strict security constraints:

1. **Visual Diff Inspection:** Displays unified diffs with before/after lines.
2. **Interactive Confirmation:** Always prompts `[y/N]` before modifying any file.
3. **Safety Snapshots:** Creates `.kavachly.bak` backups before modifying files.
4. **Atomic Writes:** Uses temporary files with atomic rename (`os.replace`) to avoid corruption.
5. **Permission Preservation (KAV-SEC-12):** Captures and preserves original file permission bits (`chmod`).
6. **Pre-Validation:** Parses modified files with `ast.parse()` to guarantee no syntax errors are introduced.
7. **Path Traversal Defense (KAV-SEC-03):** Strictly restricts file modifications to within the authorized scan root.

```bash
# Preview diffs without applying any changes
kavachly fix --dry-run

# Interactive remediation
kavachly fix

# Non-interactive mode (for automated pipelines)
kavachly fix --yes
```

---

## 🤖 Optional Local AI Integration

Kavachly is **100% functional without an AI API key or network access**. When optional AI explanations are enabled (`--ai`):

* Connects strictly to a **local loopback Ollama instance** (`http://127.0.0.1:11434`).
* Enforces loopback connection pinning to eliminate DNS rebinding attacks.
* Disables ambient proxy routing (`urllib.request.ProxyHandler({})`) to prevent proxy interception.
* Disallows HTTP redirects (`NoRedirectHandler`) and rejects cloud metadata IP addresses (`169.254.169.254`, `fd00:ec2::254`).
* Sanitizes snippets and masks all credentials **before** prompt generation.
* Falls back seamlessly to curated deterministic explanations if the local LLM is offline.

---

## 📚 Security & Architectural Documentation

* [Threat Model](docs/THREAT_MODEL.md) — STRIDE analysis and defense against hostile repository attacks.
* [Security Policy](SECURITY.md) — Vulnerability reporting and patch timelines.
* [Privacy Guarantee](PRIVACY.md) — Zero telemetry commitment and local-first data protection.
* [Supported Checks Matrix](docs/SUPPORTED_CHECKS.md) — Status across 30 application security domains.
* [Learning Guide](docs/LEARNING_GUIDE.md) — Educational guide on AST security analysis and audit lessons learned.
* [Architecture Guide](docs/ARCHITECTURE.md) — Technical component design and boundaries.
* [Contributing Guide](CONTRIBUTING.md) — Guidelines for contributing code, tests, and new security rules.
* [Changelog](CHANGELOG.md) — Release notes and version history.

---

## 🤝 Contributing

We welcome community contributions! Please read our [Contributing Guide](CONTRIBUTING.md) before submitting pull requests.

For security vulnerabilities in Kavachly itself, please refer to our [Security Policy](SECURITY.md) and use responsible disclosure.

---

## 📄 License

Licensed under the [Apache License, Version 2.0](LICENSE).
