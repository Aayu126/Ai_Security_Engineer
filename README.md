# AI Security Engineer

<p align="center">
  <img src="assets/ai-security-engineer-banner.svg" alt="AI Security Engineer — Build Fast. Secure Smarter." width="100%">
</p>

<p align="center">
  <strong>Build Fast. Secure Smarter.</strong><br>
  <em>Open-Source, Local-First Application Security Auditing CLI</em>
</p>

<p align="center">
  <a href="https://github.com/Aayu126/Ai_Security_Engineer/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Aayu126/Ai_Security_Engineer/ci.yml?branch=main&amp;label=CI&amp;logo=githubactions&amp;logoColor=white&amp;style=flat-square" alt="CI"></a>
  <a href="https://github.com/Aayu126/Ai_Security_Engineer/actions/workflows/security-audit.yml"><img src="https://img.shields.io/github/actions/workflow/status/Aayu126/Ai_Security_Engineer/security-audit.yml?branch=main&amp;label=Security%20Audit&amp;logo=github&amp;logoColor=white&amp;style=flat-square" alt="Security Audit"></a>
  <a href="https://pypi.org/project/ai-security-engineer/"><img src="https://img.shields.io/pypi/v/ai-security-engineer?logo=pypi&amp;logoColor=white&amp;style=flat-square" alt="PyPI Version"></a>
  <a href="https://github.com/pre-commit/pre-commit"><img src="https://img.shields.io/badge/pre--commit-enabled-brightgreen?logo=pre-commit&amp;logoColor=white&amp;style=flat-square" alt="pre-commit"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&amp;logoColor=white&amp;style=flat-square" alt="Python Version"></a>
  <a href="https://opensource.org/licenses/Apache-2.0"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg?logo=apache&amp;logoColor=white&amp;style=flat-square" alt="License"></a>
  <a href="PRIVACY.md"><img src="https://img.shields.io/badge/Telemetry-Zero%20%28100%25%20Offline%29-brightgreen?logo=shield&amp;logoColor=white&amp;style=flat-square" alt="Zero Telemetry"></a>
  <a href="https://github.com/Aayu126/Ai_Security_Engineer/stargazers"><img src="https://img.shields.io/github/stars/Aayu126/Ai_Security_Engineer?style=social" alt="GitHub Stars"></a>
</p>

<p align="center">
  ⭐ <strong>If you find AI Security Engineer helpful, please consider giving it a star on GitHub — it helps more developers discover local-first security!</strong> ⭐
</p>

---

## ⚡ Quick Start: 2-3 Commands for Any Project

Audit and fix any project or deployed repository immediately with just 2-3 commands:

```bash
# 1. Install directly from GitHub
pip install git+https://github.com/Aayu126/Ai_Security_Engineer.git

# 2. Audit your target project directory
ai-security-engineer scan .

# 3. Interactively preview and apply verified code fixes (optional)
ai-security-engineer fix
```

> **Zero-Install Runner (`uvx`):**
> ```bash
> uvx --from git+https://github.com/Aayu126/Ai_Security_Engineer.git ai-security-engineer scan .
> ```

> **🤖 Use Directly as an AI Agent Skill (Claude Code / Antigravity / Cursor):**
> This repository is a standardized Agent Skill. Add it to your project skills folder so your AI coding assistant can audit security automatically:
> ```bash
> # For Antigravity / Gemini agents:
> git clone https://github.com/Aayu126/Ai_Security_Engineer.git .gemini/skills/ai-security-engineer
>
> # For Claude Code:
> git clone https://github.com/Aayu126/Ai_Security_Engineer.git .claude/skills/ai-security-engineer
> ```

---

## What is AI Security Engineer?

AI Security Engineer is an open-source, local-first application security command-line tool. It audits repositories for hardcoded credentials, static code vulnerabilities in Python, known security issues in dependencies, and common infrastructure misconfigurations.

AI Security Engineer runs entirely on your local computer or inside your CI/CD pipelines. It does not send source code, configuration files, or credentials to external clouds or third-party servers.

### Supported Ecosystems & Platforms

| Ecosystem / Platform | Scope in AI Security Engineer | Supported Technologies |
| :--- | :--- | :--- |
| **Python** | Pure AST Security Scanning & Manifest Audits | <img src="https://img.shields.io/badge/Python-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white" alt="Python"> <img src="https://img.shields.io/badge/pip-3775A9?style=flat-square&amp;logo=pypi&amp;logoColor=white" alt="pip"> |
| **Node.js** | Static Manifest Parsing (`package-lock.json`) | <img src="https://img.shields.io/badge/Node.js-339933?style=flat-square&amp;logo=nodedotjs&amp;logoColor=white" alt="Node.js"> <img src="https://img.shields.io/badge/npm-CB3837?style=flat-square&amp;logo=npm&amp;logoColor=white" alt="npm"> |
| **Mobile (Android & iOS)** | Manifest Security Auditing & Insecure WebViews | <img src="https://img.shields.io/badge/Android-3DDC84?style=flat-square&amp;logo=android&amp;logoColor=white" alt="Android"> <img src="https://img.shields.io/badge/iOS-000000?style=flat-square&amp;logo=apple&amp;logoColor=white" alt="iOS"> |
| **Containers** | Dockerfile Configuration & Non-Root Auditing | <img src="https://img.shields.io/badge/Docker-2496ED?style=flat-square&amp;logo=docker&amp;logoColor=white" alt="Docker"> |
| **CI / CD** | Automated Quality Gates & SARIF 2.1.0 Alerts | <img src="https://img.shields.io/badge/GitHub_Actions-2088FF?style=flat-square&amp;logo=github-actions&amp;logoColor=white" alt="GitHub Actions"> <img src="https://img.shields.io/badge/GitLab_CI-FC6D26?style=flat-square&amp;logo=gitlab&amp;logoColor=white" alt="GitLab CI"> |
| **Operating Systems** | Verified Cross-Platform Support | <img src="https://img.shields.io/badge/Linux-FCC624?style=flat-square&amp;logo=linux&amp;logoColor=black" alt="Linux"> <img src="https://img.shields.io/badge/macOS-000000?style=flat-square&amp;logo=apple&amp;logoColor=white" alt="macOS"> <img src="https://img.shields.io/badge/Windows-0078D6?style=flat-square&amp;logo=windows&amp;logoColor=white" alt="Windows"> |

---

## Why AI Security Engineer?

Securing software early should be fast, private, and safe:

* **Local-first and zero telemetry:** Scans run entirely offline. Your source code, secret keys, and scan reports never leave your machine.
* **Safe auditing of untrusted code:** Security tools frequently scan third-party code, open-source forks, or unfamiliar repositories. AI Security Engineer treats scanned code as untrusted input. It never executes build scripts (`setup.py`, `npm install`), ignores untrusted repository configurations by default, enforces path boundary guards, and skips binary or oversized files.
* **Approval-based remediation:** Automated fixes are never applied silently. AI Security Engineer shows syntax-highlighted unified diffs, asks for explicit confirmation before changing any file, creates safety backups (`.ai_security_engineer.bak`), pre-checks syntax, and preserves original file permissions.

---

## Key Features

* **Secret Detection:** Scans text files and configuration files for exposed credentials, including AWS access keys, GitHub personal access tokens, Slack webhook URLs, OpenAI keys, multiline PEM private keys, JSON Web Tokens (JWTs), database connection strings (PostgreSQL, MongoDB, MySQL, Redis), and Supabase `service_role` admin keys. Generic high-entropy secrets are validated using Shannon entropy calculations. Discovered secrets are masked immediately across all outputs.
* **Python Static Analysis (SAST):** Inspects Python source code using pure Abstract Syntax Tree (AST) parsing without executing untrusted code. Detects command injection (`shell=True`, `os.system`), insecure deserialization (`pickle`, unsafe `yaml.load`), dangerous dynamic evaluation (`eval`, `exec`), weak cryptographic hashes (`md5`, `sha1`), web framework debug flags, disabled SSL/TLS certificate verification, missing API rate limiting on sensitive routes, unbounded file uploads (DoS risk), verbose error/traceback leakage, and insecure cookie flags (`httponly`, `secure`, `samesite`).
  * **AST-Based SQL Injection Detection (`SAST-014` / CWE-89):** Flags database execution calls (`cursor.execute()`, `session.execute()`) that assemble query strings via unescaped string formatting (`f"SELECT...{uid}"`, `%` formatting, `.format()`) rather than parameterized tuples. *(Verified in `tests/test_new_security_rules.py::test_sast_014_sql_injection_detection`)*.
  * **AST-Based Reflected XSS Detection (`SAST-016` / CWE-79):** Flags unescaped variable interpolation inside raw HTTP response constructors (`Response(f"...")`, `HTMLResponse(f"...")`) and unescaped Jinja template rendering (`render_template_string(f"...")`). *(Verified in `tests/test_new_security_rules.py::test_sast_016_xss_detection`)*.
  * **Route-Level BOLA / IDOR Heuristics (`SAST-011` / CWE-639):** Flags route handlers fetching database models by client-provided route ID parameters without session ownership verification checks against `current_user` / `session["user_id"]`. *(Verified in `tests/test_new_security_rules.py::test_sast_011_detects_bola_idor_flaw`)*.
  * **Path Traversal Boundary Detection (`SAST-015` / CWE-22):** Flags untrusted user filenames concatenated into `open()` or `os.path.join()` without path boundary containment (`is_relative_to()`). *(Verified in `tests/test_new_security_rules.py::test_sast_015_path_traversal_detection`)*.
  *(Note: SAST analysis is AST-based syntactic/semantic pattern matching on Python source code; it does not perform inter-procedural dataflow taint propagation or dynamic execution).*
* **Mobile Application Security (Android & iOS):** Inspired by MobSF, statically audits `AndroidManifest.xml` (detecting `android:debuggable="true"`, `android:allowBackup="true"`, cleartext traffic, and exported components lacking permission guards), iOS `Info.plist` (detecting App Transport Security bypasses via `NSAllowsArbitraryLoads`), and insecure mobile WebView file access permissions.
* **Dependency Checking (SCA - Offline Reference Engine):** Evaluates dependency manifests (`requirements.txt` for Python, `package-lock.json` for Node.js) against an embedded offline database of **8 curated high-impact advisories** (Requests, Urllib3, Flask, Jinja2, Cryptography, Lodash, Axios, JSONWebToken). Flags exact vulnerable versions, unpinned packages, and version ranges that overlap with known vulnerable versions. Explicitly reports unsupported manifests (`poetry.lock`, `Cargo.lock`, `go.mod`).
  > **⚠️ Important Scope Note on SCA:** This scanner is built strictly for **local, air-gapped, zero-network environments** and uses an embedded reference set of 8 advisories. **It does NOT connect to live vulnerability feeds (such as NIST NVD, GitHub Advisory Database, OSV.dev, or Snyk) and does NOT provide comprehensive vulnerability scanning for every package in the npm or PyPI ecosystems.** Passing the local SCA audit does not guarantee that dependencies are free from uncatalogued CVEs.
* **Security Misconfiguration & Privacy Compliance:** Identifies Dockerfiles that run containers as root without a non-root `USER` instruction, cleartext `http://` URLs in code and configuration files, unmasked session replay analytics recording sensitive inputs (violating privacy laws like DPDP Act), user registration models lacking minor age verification gates, wildcard CORS configurations with credentials allowed, and missing baseline HTTP defense-in-depth headers.
* **Technology & Ecosystem Detection:** Automatically discovers project programming languages, supported and unsupported dependency lockfiles, Docker setups, and CI/CD pipeline definitions.
* **Approval-Based Code Remediation:** Interactively previews unified diffs and applies verified code fixes for common vulnerabilities, including command injection, unsafe YAML loading, weak hashing, and disabled TLS verification.
* **Multi-Format Reporting:** Generates color-coded terminal tables, structured JSON files, OASIS SARIF 2.1.0 reports for GitHub Code Scanning, and injection-safe Markdown summaries.
* **Optional Local AI Explanations:** Provides educational vulnerability explanations and remediation advice. Uses deterministic offline text by default, with optional support for querying a local loopback model on your workstation without cloud dependencies.

---

## Feature Support and Limitations

| Security Domain | Status in v0.1.0 | Detection Mechanism | Implementation Scope & Limitations |
| :--- | :--- | :--- | :--- |
| **Hardcoded Secrets** | Implemented | Curated regex patterns & Shannon entropy (>4.2 bits/char) | Detects AWS keys, GitHub tokens, Slack webhooks, OpenAI keys, PEM keys, JWTs, PostgreSQL/MongoDB connection URIs, Supabase service_role keys, and generic high-entropy assignments. Discovered secrets are masked across all outputs. |
| **Python SAST** | Implemented | Pure Python Abstract Syntax Tree (AST) & Semantic analysis | Detects command injection, insecure deserialization, dynamic code evaluation, weak hashes, debug modes, disabled TLS, missing rate limiting, unbounded file uploads, verbose error leakage, and insecure cookie flags. <br><br>**Specific Evidence & Boundaries for Advanced Checks:**<br>• **SQL Injection (`SAST-014`):** Flags raw string formatting (f-strings, `%`, `.format()`) in DB-API/SQLAlchemy execution calls. Validated in `tests/test_new_security_rules.py::test_sast_014_sql_injection_detection`. Does not trace custom multi-file ORM abstraction layers.<br>• **Reflected XSS (`SAST-016`):** Flags unescaped string injection in raw HTTP responses (`Response(f"...")`) and template string rendering. Validated in `test_sast_016_xss_detection`. Client-side DOM XSS is out of scope.<br>• **BOLA / IDOR (`SAST-011`):** Flags record lookups by route parameter without authenticated session checks. Validated in `test_sast_011_detects_bola_idor_flaw`. Complex enterprise RBAC matrices require manual review.<br>• **Path Traversal (`SAST-015`):** Flags unsanitized user inputs in `os.path.join()` without containment checks. Validated in `test_sast_015_path_traversal_detection`. |
| **Mobile Security** | Implemented | XML manifest & Plist parsing | Inspired by MobSF: Audits `AndroidManifest.xml` (debuggable, allowBackup, cleartext traffic, exported components without permissions), iOS `Info.plist` (ATS bypasses), and insecure mobile WebView file access. |
| **Dependency Checking (SCA)** | Partially Implemented | Static manifest parsing against offline advisory records | **Curated Offline Reference DB Only (8 Advisories):** Evaluates `requirements.txt` (including version range overlaps) and `package-lock.json` against 8 curated advisories (Requests CVE-2023-32681, Urllib3 CVE-2023-45803, Flask CVE-2023-30861, Jinja2 CVE-2024-22195, Cryptography CVE-2023-49083, Lodash CVE-2021-23337, Axios CVE-2024-39338, JSONWebToken CVE-2022-23529). **Does NOT connect to live CVE feeds (NVD/OSV/Snyk) and does NOT provide exhaustive ecosystem intelligence.** Unflagged packages are not guaranteed safe. Unsupported lockfiles (`poetry.lock`, `Cargo.lock`, `go.mod`) are explicitly reported as unsupported. |
| **Security Misconfiguration & Privacy** | Implemented | Static pattern heuristics | Detects missing `USER` declarations in Dockerfiles, cleartext `http://` URLs, unmasked session replay analytics (DPDP Act), missing minor age consent gates, wildcard CORS with credentials, and disabled baseline HTTP headers. |
| **Technology Detection** | Implemented | File extension and manifest presence heuristics | Identifies programming languages, dependency lockfiles, Docker containers, mobile frameworks, and CI/CD workflows. |
| **Automated Remediation** | Implemented | Rule-based code rewrite recipes with AST pre-validation | Automated fixes available for 5 specific patterns (`subprocess shell=False`, `yaml.safe_load`, `hashlib.sha256`, `debug=False`, `verify=True`). Other findings require manual code changes. |
| **Reporting & Export** | Implemented | Terminal tables, JSON, SARIF 2.1.0, Markdown | Full schema compliance. Markdown output uses dynamic code fence lengths to prevent breakout injection. |
| **Local AI Explanations** | Implemented | Optional local loopback LLM with offline fallback | Connects strictly to a local loopback service on port 11434. Uses deterministic offline text when AI is disabled or unreachable. External cloud APIs are rejected. |

---

## How AI Security Engineer Works

```text
Target Directory or File
           │
           ▼
┌──────────────────────────────────────┐
│       1. Hardened Walker             │
│  - Traversal & symlink boundary guard│
│  - Skip binary and oversized files   │
│  - Prune VCS and vendor directories  │
└──────────────────┬───────────────────┘
                   │
                   ▼
┌──────────────────────────────────────┐
│       2. Safe Config Loader          │
│  - Isolates untrusted repo configs   │
│  - Locks security rules and AI paths │
└──────────────────┬───────────────────┘
                   │
                   ▼
┌──────────────────────────────────────┐
│       3. Security Audit Engine       │
│  ├── Secrets Scanner (Regex/Entropy) │
│  ├── SAST Scanner (Python AST/Semantic)
│  ├── Mobile Scanner (Android/iOS)    │
│  ├── SCA Scanner (Lockfile Parsing)  │
│  └── Misconfig Scanner (Heuristics)  │
└──────────────────┬───────────────────┘
                   │
                   ▼
┌──────────────────────────────────────┐
│       4. Normalizer & Reporter       │
│  - Deduplicates findings             │
│  - Masks sensitive credentials       │
│  - Outputs Table, JSON, SARIF, or MD │
└──────────────────┬───────────────────┘
                   │
                   ▼
┌──────────────────────────────────────┐
│       5. Remediation Engine          │
│  - Interactive [y/N] diff preview    │
│  - AST syntax pre-validation         │
│  - .ai_security_engineer.bak safety backups      │
│  - Atomic write & permission restore │
└──────────────────────────────────────┘
```

1. **Hardened Walker:** Safely collects files in the target directory while ignoring `.git`, `node_modules`, and `.venv`. Files larger than 5 MB, binary files, and symlinks pointing outside the repository root are safely skipped.
2. **Safe Configuration Loader:** Checks for configuration. Untrusted `.ai_security_engineer.yaml` files inside the scanned repository are ignored by default so malicious projects cannot suppress rules or redirect endpoints.
3. **Audit Engine:** Runs the Secret, SAST, Mobile, SCA, and Misconfiguration scanners against the collected files.
4. **Normalizer & Reporter:** Deduplicates findings, masks sensitive tokens, and outputs results in your chosen format.
5. **Remediation Engine:** When requested, presents unified diffs for auto-fixable issues, asks for approval, creates backups, pre-validates syntax, and atomically applies verified fixes.

---

## Requirements

* **Python:** Python 3.11, 3.12, or 3.13.
* **Operating System:** Linux, macOS, or Windows.
* **Dependencies:** `click`, `rich`, `packaging`, and `pyyaml` (automatically installed).
* **Optional:** Git (for environment health checks in `ai-security-engineer doctor`).

---

## Installation

### From Source (All Platforms)

Clone the repository and install AI Security Engineer:

```bash
# Clone the repository
git clone https://github.com/Aayu126/Ai_Security_Engineer.git
cd Ai_Security_Engineer

# Create and activate a virtual environment
# On Linux/macOS:
python3 -m venv .venv
source .venv/bin/activate

# On Windows (PowerShell):
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# On Windows (Command Prompt - cmd.exe):
python -m venv .venv
.venv\Scripts\activate.bat

# Tip: If PowerShell execution policy restricts running scripts, unblock for current process:
# Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process

# Install AI Security Engineer
pip install .
```

### For Development

To install AI Security Engineer in editable mode with development and testing dependencies:

```bash
pip install -e ".[dev]"
```

Verify that the installation succeeded:

```bash
ai-security-engineer --version
```

---

## Quick Start

Run these commands to start auditing right away:

```bash
# Audit the current directory
ai-security-engineer scan

# Audit a specific folder
ai-security-engineer scan path/to/project

# View the full catalog of registered security rules
ai-security-engineer rules

# Run diagnostic health checks on your installation
ai-security-engineer doctor

# Detect languages, frameworks, and lockfiles
ai-security-engineer detect

# Preview automated fixes without changing any files
ai-security-engineer fix --dry-run
```

---

## 🛡️ Complete Built-in Security Rule Catalog (44 Rules)

AI Security Engineer provides 44 built-in security auditing rules across 5 critical domains, all fully implemented and registered in the engine (verified via automated test suite):

<details>
<summary><strong>👉 Click to expand the full 44-rule catalog table</strong></summary>

| Rule ID | Category | Severity | Title | CWE |
| :--- | :--- | :--- | :--- | :--- |
| **`SEC-001`** | `SECRETS` | CRITICAL | AWS Access Key ID Exposed | CWE-798 |
| **`SEC-002`** | `SECRETS` | CRITICAL | AWS Secret Access Key Exposed | CWE-798 |
| **`SEC-003`** | `SECRETS` | CRITICAL | GitHub Personal Access Token | CWE-798 |
| **`SEC-004`** | `SECRETS` | HIGH | Slack Token or Webhook URL | CWE-798 |
| **`SEC-005`** | `SECRETS` | CRITICAL | Private Cryptographic Key (RSA/OpenSSH/PKCS8) | CWE-798 |
| **`SEC-006`** | `SECRETS` | CRITICAL | OpenAI API Key Exposed | CWE-798 |
| **`SEC-007`** | `SECRETS` | MEDIUM | JSON Web Token (JWT) in Source Code | CWE-798 |
| **`SEC-008`** | `SECRETS` | HIGH | Generic High-Entropy API Key / Secret | CWE-798 |
| **`SEC-009`** | `SECRETS` | CRITICAL | Database URI or Supabase Service Role Key | CWE-798 |
| **`SAST-001`** | `SAST` | HIGH | Command Injection via `subprocess(shell=True)` | CWE-78 |
| **`SAST-002`** | `SAST` | HIGH | Command Injection via `os.system()` / `os.popen()` | CWE-78 |
| **`SAST-003`** | `SAST` | CRITICAL | Insecure Deserialization via `pickle.loads()` | CWE-502 |
| **`SAST-004`** | `SAST` | HIGH | Insecure YAML Deserialization via `yaml.load()` | CWE-502 |
| **`SAST-005`** | `SAST` | HIGH | Dangerous Dynamic Code Execution via `eval()` / `exec()` | CWE-95 |
| **`SAST-006`** | `SAST` | MEDIUM | Weak Cryptographic Hash Function (`md5`, `sha1`) | CWE-328 |
| **`SAST-007`** | `SAST` | MEDIUM | Debug Mode Enabled in Web Framework (`app.run(debug=True)`) | CWE-489 |
| **`SAST-008`** | `SAST` | HIGH | Disabled SSL/TLS Certificate Verification (`verify=False`) | CWE-295 |
| **`SAST-009`** | `SAST` | HIGH | Missing API Rate Limiting on Sensitive Route | CWE-770 |
| **`SAST-010`** | `SAST` | HIGH | Missing File Upload Size Limit (DoS / Storage Exhaustion) | CWE-400 |
| **`SAST-011`** | `SAST` | HIGH | Broken Object Level Authorization (BOLA / IDOR) | CWE-639 |
| **`SAST-012`** | `SAST` | MEDIUM | Verbose Error or Traceback Leakage in Response | CWE-209 |
| **`SAST-013`** | `SAST` | MEDIUM | Insecure Session Cookie Flags (Missing HttpOnly/Secure/SameSite) | CWE-1004 |
| **`SAST-014`** | `SAST` | CRITICAL | SQL Injection via Unparameterized Query Execution | CWE-89 |
| **`SAST-015`** | `SAST` | HIGH | Path Traversal Risk in File Operation (Unsanitized User Path) | CWE-22 |
| **`SAST-016`** | `SAST` | HIGH | Cross-Site Scripting (XSS) via Unsafe HTML / Template Rendering | CWE-79 |
| **`MOB-001`** | `MISCONFIG` | HIGH | Insecure Android Manifest (Debuggable / Backup / Cleartext) | CWE-215 |
| **`MOB-002`** | `MISCONFIG` | HIGH | Exported Android Component Lacking Permission Verification | CWE-926 |
| **`MOB-003`** | `MISCONFIG` | HIGH | Insecure iOS App Transport Security (ATS) Bypass | CWE-319 |
| **`MOB-004`** | `SAST` | HIGH | Insecure Mobile WebView File Access / Scripting Permissions | CWE-749 |
| **`MISC-001`** | `MISCONFIG` | MEDIUM | Dockerfile Running Container as Root (Missing USER) | CWE-250 |
| **`MISC-002`** | `MISCONFIG` | LOW | Cleartext HTTP URL in Configuration | CWE-319 |
| **`MISC-003`** | `MISCONFIG` | HIGH | Session Replay Tracking Sensitive Inputs (DPDP PII Leak Risk) | CWE-359 |
| **`MISC-004`** | `MISCONFIG` | HIGH | Missing Minor Age Verification Gate in Registration Model | CWE-284 |
| **`MISC-005`** | `MISCONFIG` | HIGH | Insecure Wildcard CORS Configuration with Credentials Allowed | CWE-942 |
| **`MISC-006`** | `MISCONFIG` | MEDIUM | Disabled or Missing Baseline Web Security Headers | CWE-693 |
| **`SCA-CVE-2023-32681`** | `SCA` | HIGH | requests: Sensitive Header Leak on HTTP Redirect | CWE-1395 |
| **`SCA-CVE-2023-45803`** | `SCA` | HIGH | urllib3: Cookie and Auth Header Leak on Cross-Host Redirects | CWE-1395 |
| **`SCA-CVE-2023-30861`** | `SCA` | HIGH | flask: Session Cookie Tampering Risk | CWE-1395 |
| **`SCA-CVE-2024-22195`** | `SCA` | MEDIUM | jinja2: Server-Side Template Injection (SSTI) / XSS | CWE-1395 |
| **`SCA-CVE-2023-49083`** | `SCA` | HIGH | cryptography: NULL Pointer Dereference in PKCS7 Parsing | CWE-1395 |
| **`SCA-CVE-2021-23337`** | `SCA` | HIGH | lodash: Command Injection / Prototype Pollution | CWE-1395 |
| **`SCA-CVE-2024-39338`** | `SCA` | HIGH | axios: Server-Side Request Forgery (SSRF) | CWE-1395 |
| **`SCA-CVE-2022-23529`** | `SCA` | CRITICAL | jsonwebtoken: Remote Code Execution in `verify()` | CWE-1395 |
| **`SCA-UNSUPPORTED-MANIFEST`** | `SCA` | INFO | Unsupported Dependency Manifest Format Notification | CWE-1395 |

</details>

---

## CLI Commands and Examples

### 1. `ai-security-engineer scan`

Audits a local directory or file for security findings.

```bash
# Audit with default settings (table output, report LOW severity and above)
ai-security-engineer scan

# Report only HIGH and CRITICAL severity issues
ai-security-engineer scan . --severity HIGH

# Export a SARIF 2.1.0 report for GitHub Code Scanning
ai-security-engineer scan . --format sarif --output results.sarif

# Export a structured JSON report
ai-security-engineer scan . --format json --output report.json

# Export a human-readable Markdown report
ai-security-engineer scan . --format markdown --output report.md

# Enforce a CI quality gate: exit with code 1 if HIGH or CRITICAL issues exist
ai-security-engineer scan . --fail-on HIGH

# Audit and interactively prompt to apply verified code fixes
ai-security-engineer scan . --fix

# Load a trusted custom configuration file
ai-security-engineer scan . --config my-trusted-config.yaml
```

**Options for `scan`:**

* `-s, --severity [CRITICAL|HIGH|MEDIUM|LOW|INFO]`: Minimum severity threshold to report (default: `LOW`).
* `-f, --format [table|json|sarif|markdown]`: Report format (default: `table`).
* `-o, --output FILE`: File path to write the report output.
* `--fail-on [CRITICAL|HIGH|MEDIUM|LOW|NONE]`: Exit with code 1 if issues at or above this severity are found (default: `HIGH`).
* `-c, --config FILE`: Path to a trusted `.ai_security_engineer.yaml` configuration file.
* `--allow-repo-config`: Allow loading repository-level configuration (security controls remain locked).
* `--fix`: Interactively prompt to apply verified remediations.

---

### 2. `ai-security-engineer detect`

Analyzes and displays detected programming languages, dependency lockfiles, Docker usage, and CI/CD workflows:

```bash
ai-security-engineer detect
ai-security-engineer detect path/to/project
```

---

### 3. `ai-security-engineer rules`

Lists all 44 registered security rules, their categories, default severities, titles, and CWE classifications:

```bash
ai-security-engineer rules
```

---

### 4. `ai-security-engineer doctor`

Runs an automated diagnostic health check on your environment, verifying Python runtime version, Git binary availability, scanner components, advisory database records, and filesystem read/write permissions:

```bash
ai-security-engineer doctor
```

---

### 5. `ai-security-engineer explain`

Provides a clear, educational explanation of a specific rule ID, describing the risk, potential impact, and recommended remediation:

```bash
# View deterministic explanation for command injection
ai-security-engineer explain SAST-001

# View deterministic explanation for hardcoded AWS keys
ai-security-engineer explain SEC-001

# Optionally request extended advice from a local loopback model (if running)
ai-security-engineer explain SAST-001 --ai
```

---

### 6. `ai-security-engineer fix`

Previews and applies verified, rule-based code fixes with safety guarantees:

```bash
# Preview proposed diffs without modifying files
ai-security-engineer fix --dry-run

# Interactively review each proposed fix with [y/N] prompts
ai-security-engineer fix

# Apply all validated fixes non-interactively (useful for CI/CD)
ai-security-engineer fix --yes
```

---

## Example Scan Output

<p align="center">
  <img src="assets/ai-security-engineer-demo.svg" alt="AI Security Engineer Terminal Audit Demo" width="100%">
</p>

Below is an example of the terminal output generated when auditing a vulnerable project:

```text
Scan Target: /workspace/sample-app
Duration: 0.124s | Files Scanned: 6

┌─ 🔴  CRITICAL  Arbitrary Code Execution via Insecure Deserialization (pickle) ─┐
│ 📍 Location:   vulnerable_repo/app.py:20                                    │
│ ⚠️ Issue:      pickle deserialization allows arbitrary code execution if    │
│                serialized data is untrusted.                                │
│ 🔍 Code:       pickle.loads(serialized_data)                                │
│ 💡 How to Fix: Replace pickle with json.loads() or a hardened schema        │
│                validator.                                                   │
│ 🏷️ Details:    Rule: SAST-003 • Category: SAST • Confidence: HIGH • CWE:    │
│                CWE-502                                                      │
└─────────────────────────────────────────────────────────────────────────────┘
┌── 🔴  CRITICAL  SQL Injection via Unparameterized Query Execution (SafeLine) ─┐
│ 📍 Location:   vulnerable_repo/db.py:34                                     │
│ ⚠️ Issue:      Dynamic string formatting in SQL query execution enables     │
│                arbitrary SQL injection and database takeover.               │
│ 🔍 Code:       cursor.execute(f"SELECT * FROM users WHERE id = '{uid}'")    │
│ 💡 How to Fix: Use parameterized queries: cursor.execute("... id = %s",     │
│                (uid,))                                                      │
│ 🏷️ Details:    Rule: SAST-014 • Category: SAST • Confidence: HIGH • CWE:    │
│                CWE-89                                                       │
└─────────────────────────────────────────────────────────────────────────────┘
┌──────── 🔴  CRITICAL  Database URI or Supabase Service Role Key Exposed ────┐
│ 📍 Location:   vulnerable_repo/.env:3                                       │
│ ⚠️ Issue:      Identified hardcoded database URI or admin bypass service    │
│                role key. (Masked: sbp_********************990a)             │
│ 🔍 Code:       SUPABASE_SERVICE_ROLE_KEY=sbp_********************990a       │
│ 💡 How to Fix: Revoke key immediately and load secrets from environment     │
│                variables.                                                   │
│ 🏷️ Details:    Rule: SEC-009 • Category: SECRETS • Confidence: HIGH • CWE:  │
│                CWE-798                                                      │
└─────────────────────────────────────────────────────────────────────────────┘
┌─────────── 🟠  HIGH  Command Injection via subprocess shell=True ───────────┐
│ 📍 Location:   vulnerable_repo/app.py:14                                    │
│ ⚠️ Issue:      Invocation of subprocess.run with shell=True enables command │
│                injection when untrusted input is passed.                    │
│ 🔍 Code:       subprocess.run(f"echo {command_input}", shell=True)          │
│ 💡 How to Fix: Change shell=True to shell=False and split commands into     │
│                argument arrays.                                             │
│ 🏷️ Details:    Rule: SAST-001 • Category: SAST • Confidence: HIGH • CWE:    │
│                CWE-78                                                       │
└─────────────────────────────────────────────────────────────────────────────┘
┌── 🟠  HIGH  Exported Android Component Lacking Permissions (MobSF-inspired) ──┐
│ 📍 Location:   android/app/src/main/AndroidManifest.xml:18                  │
│ ⚠️ Issue:      Exported Android component has android:exported="true"       │
│                without declaring an enforcing android:permission guard.     │
│ 🔍 Code:       <activity android:name=".SecretActivity" android:exported="true">│
│ 💡 How to Fix: Set android:exported="false" or add an enforcing permission. │
│ 🏷️ Details:    Rule: MOB-002 • Category: MISCONFIG • Confidence: HIGH •     │
│                CWE: CWE-926                                                 │
└─────────────────────────────────────────────────────────────────────────────┘
┌─ 🟠  HIGH  Session Replay Tracking Sensitive Inputs (DPDP PII Leak Risk) ───┐
│ 📍 Location:   vulnerable_repo/static/tracker.js:8                          │
│ ⚠️ Issue:      Session replay analytics (Hotjar/FullStory/Clarity) tracking │
│                unmasked input fields, risking keystroke/PII leakage.        │
│ 🔍 Code:       clarity("set", "user_input", form_value);                    │
│ 💡 How to Fix: Apply data-recording-mask attributes to all sensitive inputs.│
│ 🏷️ Details:    Rule: MISC-003 • Category: MISCONFIG • Confidence: HIGH •    │
│                CWE: CWE-359                                                 │
└─────────────────────────────────────────────────────────────────────────────┘
┌─ 🟠  HIGH  Vulnerable Dependency: requests (2.28.1) - CVE-2023-32681 (SCA) ─┐
│ 📍 Location:   vulnerable_repo/requirements.txt:1                           │
│ ⚠️ Issue:      Sensitive Header Leak in Requests via HTTP Redirect          │
│ 🔍 Code:       requests 2.28.1                                              │
│ 💡 How to Fix: Upgrade package 'requests' to safe version '2.31.0' or newer. │
│ 🏷️ Details:    Rule: SCA-CVE-2023-32681 • Category: SCA • Confidence: HIGH  │
└─────────────────────────────────────────────────────────────────────────────┘
┌─ 🟡  MEDIUM  Insecure Session Cookie Flags Missing HttpOnly/Secure (OWASP) ─┐
│ 📍 Location:   vulnerable_repo/auth.py:42                                   │
│ ⚠️ Issue:      set_cookie() called without httponly=True, secure=True, or   │
│                SameSite attribute, allowing XSS session hijacking.          │
│ 🔍 Code:       response.set_cookie("session_id", session_token)             │
│ 💡 How to Fix: Add httponly=True, secure=True, and samesite="Lax".          │
│ 🏷️ Details:    Rule: SAST-013 • Category: SAST • Confidence: HIGH • CWE:    │
│                CWE-1004                                                     │
└─────────────────────────────────────────────────────────────────────────────┘
┌───────────── 🟡  MEDIUM  Dockerfile Running Container as Root ──────────────┐
│ 📍 Location:   vulnerable_repo/Dockerfile:1                                 │
│ ⚠️ Issue:      Dockerfile does not specify a non-root USER instruction. The │
│                container will run with root privileges.                     │
│ 🔍 Code:       FROM python:3.11-slim                                        │
│ 🏷️ Details:    Rule: MISC-001 • Category: MISCONFIG • Confidence: MEDIUM    │
└─────────────────────────────────────────────────────────────────────────────┘

  📊 Security Audit Summary  
┌────────────────┬──────────┐
│ Severity Level │ Findings │
├────────────────┼──────────┤
│ 🔴  CRITICAL   │        3 │
│ 🟠  HIGH       │        4 │
│ 🟡  MEDIUM     │        2 │
│ Total Findings │        9 │
└────────────────┴──────────┘

┌──────────────────────────────── Action Plan ────────────────────────────────┐
│ 💡 Quick Next Steps:                                                        │
│   • ai-security-engineer fix : Interactively preview and apply automated    │
│     fixes.                                                                  │
│   • ai-security-engineer explain <RULE_ID> : Get a simple, step-by-step     │
│     explanation for any rule.                                               │
│   • ai-security-engineer scan . --format markdown -o report.md : Export a   │
│     report for your team.                                                   │
└─────────────────────────────────────────────────────────────────────────────┘

┌────────────────────────────── Deployment Gate ──────────────────────────────┐
│ ❌ Security Quality Gate Failed                                             │
│                                                                             │
│ Found 7 finding(s) with severity at or above HIGH.                          │
│ Please resolve these security issues before deploying your application to   │
│ production.                                                                 │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Supported Reports and Output Formats

AI Security Engineer supports four output formats:

* **Terminal Table (`--format table`):** Colored terminal cards displaying finding location, confidence, severity, CWE tag, and masked code snippet. Untrusted text is escaped against terminal markup injection.
* **JSON (`--format json`):** Machine-readable format containing full scan statistics, tool version, and structured finding dictionaries.
* **SARIF (`--format sarif`):** Standard OASIS Static Analysis Results Interchange Format (SARIF 2.1.0). Fully compatible with GitHub Code Scanning alerts.
* **Markdown (`--format markdown`):** Formatted summary tables and finding details. Code snippets use dynamically expanding fences (` ```` `) to prevent breakout formatting issues.

### GitHub Code Scanning Integration

To upload AI Security Engineer results directly to GitHub Security Alerts:

```yaml
name: Security Audit

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"

      - name: Install AI Security Engineer
        run: pip install ai-security-engineer

      - name: Run Security Audit
        run: ai-security-engineer scan . --format sarif --output ai-security-engineer-results.sarif --fail-on HIGH

      - name: Upload to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ai-security-engineer-results.sarif
          category: ai-security-engineer-scanner
```

### Git Pre-Commit Hook Integration

Block secrets and high-severity code vulnerabilities automatically before each `git commit`:

```yaml
# Add to your repository's .pre-commit-config.yaml
repos:
  - repo: https://github.com/Aayu126/Ai_Security_Engineer
    rev: v0.1.0
    hooks:
      - id: ai-security-engineer
```

---

## Optional Local AI Explanation Feature

AI Security Engineer operates **100% offline** by default without any AI requirement, network connection, or external service.

If you have a local large language model service running on your machine (such as a local Ollama server running `llama3.2` on port 11434), you can optionally pass the `--ai` flag to `ai-security-engineer explain` for extended advice:

```bash
ai-security-engineer explain SAST-001 --ai
```

### Security & Privacy Protections for AI Requests

When the `--ai` flag is enabled:

* **Strict loopback isolation:** AI Security Engineer only connects to local loopback addresses (`127.0.0.1` or `::1`). External cloud endpoints are rejected.
* **DNS rebinding defense:** Hostnames are resolved and connection sockets are pinned to the verified loopback IP address.
* **Ambient proxy bypass:** System environment proxies (`HTTP_PROXY`, `ALL_PROXY`) are explicitly bypassed to prevent local prompts from being routed through external network proxies.
* **No redirects:** HTTP redirects are blocked using a strict redirect rejection handler.
* **Pre-prompt secret redaction:** All detected secrets and credentials are automatically masked *before* prompt generation.
* **Prompt injection containment:** Untrusted code snippets are wrapped in strict delimiters so malicious code comments cannot hijack the explanation request.
* **Safe fallback:** If the local model is offline or unreachable, AI Security Engineer falls back instantly to its built-in deterministic explanations without raising errors.

---

## Security and Privacy Principles

1. **Zero Telemetry:** AI Security Engineer contains no analytics, phone-home mechanisms, or tracking beacons. Audits run purely on your local machine.
2. **Untrusted Code Safety:** AI Security Engineer analyzes source code statically. It never runs package install hooks, build files, or shell commands from scanned code.
3. **Secret Redaction:** Discovered secrets are masked immediately upon detection. Plaintext credentials are never saved in reports, output on the terminal, or transmitted across local sockets.
4. **Approval for File Changes:** Auto-fix commands never modify code silently. They require interactive confirmation (`[y/N]`), validate syntax with `ast.parse()`, create local backups, and preserve file permissions.
5. **Path Boundary Containment:** Filesystem operations are constrained to the target directory. Symlinks resolving outside the repository root are safely skipped.

---

## Current Limitations

AI Security Engineer adheres to transparent disclosure of what it can and cannot detect:

* **AST Language Scope:** Abstract Syntax Tree scanning in v0.1.0 is implemented for Python. Non-Python files are inspected for secrets, cleartext HTTP, and Docker configurations, but not AST-level logic.
* **Curated Offline SCA:** The embedded dependency vulnerability database contains 8 high-impact advisories for common libraries (`requests`, `urllib3`, `flask`, `jinja2`, `cryptography`, `lodash`, `axios`, `jsonwebtoken`). It is designed as an offline demonstration subset and does not replace live vulnerability databases (such as NVD or OSV). Dependencies not in this set are not guaranteed secure.
* **Manifest Coverage:** Dependency scanning currently supports Python `requirements.txt` and Node.js `package-lock.json`. Other lockfiles (`poetry.lock`, `Cargo.lock`, `go.mod`) are detected and reported as unsupported.
* **Static Analysis Scope:** Static analysis cannot detect runtime-only business logic flaws, complex multi-step authorization bypasses, or unknown zero-day vulnerabilities in third-party libraries.
* **Auto-Fix Coverage:** Automated remediation is available for 5 specific patterns. Other findings require manual code changes.
* **Windows Symlinks:** On Windows, creating symlinks for testing requires Developer Mode or administrator privileges. In unprivileged environments, symlink creation tests are skipped cleanly.

For a full breakdown of coverage across 30 application security domains, read the [Supported Checks Matrix](docs/SUPPORTED_CHECKS.md).

---

## Roadmap

Planned enhancements for future releases:

* **Additional Dependency Parsers:** Native support for `poetry.lock`, `Pipfile.lock`, `Cargo.lock`, and `go.mod`.
* **Extended Python SAST:** Detection of unparameterized SQL queries (SQL injection taint analysis) and server-side template injection (SSTI).
* **Cross-Language AST Scanning:** Static syntax analysis for JavaScript and TypeScript code.
* **Extended Remediation Recipes:** Auto-fix recipes for weak cryptographic algorithms and container configuration improvements.
* **Advisory Database Updates:** Expanded offline advisory catalogs with periodic updates.

---

## Contributing

Contributions are welcome! Please read our [Contributing Guide](CONTRIBUTING.md) for information on:

* Setting up your local development environment.
* Running tests and code checks.
* Adding new SAST, Secret, or Misconfiguration rules.
* Code of conduct and pull request requirements.

---

## Security Vulnerability Reporting

If you find a security vulnerability in AI Security Engineer itself, please do not open a public issue. Follow our responsible disclosure process in [SECURITY.md](SECURITY.md) and report it via [GitHub Private Vulnerability Reporting](https://github.com/Aayu126/Ai_Security_Engineer/security/advisories/new).

---

## 📈 Star History

[![Star History Chart](https://api.star-history.com/svg?repos=Aayu126/Ai_Security_Engineer&type=Date)](https://star-history.com/#Aayu126/Ai_Security_Engineer&Date)

---

## License

AI Security Engineer is licensed under the [Apache License, Version 2.0](LICENSE).
