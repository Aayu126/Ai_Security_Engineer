# AI Security Engineer

<p align="center">
  <img src="assets/ai-security-engineer-banner.svg" alt="AI Security Engineer — Build Fast. Secure Smarter." width="100%">
</p>

<p align="center">
  <strong>Build Fast. Secure Smarter.</strong><br>
  <em>Open-Source, Local-First Application Security Auditing CLI</em>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-blue?style=flat-square" alt="Version 0.1.0">
  <img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&amp;logoColor=white&amp;style=flat-square" alt="Python Version">
  <img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg?logo=apache&amp;logoColor=white&amp;style=flat-square" alt="License">
  <img src="https://img.shields.io/badge/Scanning-100%25%20Local%20%2F%20Zero%20Telemetry-brightgreen?logo=shield&amp;logoColor=white&amp;style=flat-square" alt="Local Scanning">
  <img src="https://img.shields.io/badge/Tests-269%20passed%20(Windows)-brightgreen?style=flat-square" alt="Tests: 269 passed">
  <img src="https://img.shields.io/badge/pre--commit-hooks%20included-brightgreen?logo=pre-commit&amp;logoColor=white&amp;style=flat-square" alt="pre-commit">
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

> **CLI Command Aliases:**
> * `ai-security-engineer`: Primary CLI command.
> * `aisec`: Official shorthand alias (e.g. `aisec scan .`).
> * `kavachly`: Legacy compatibility alias retained from early development (deprecated; may be removed in a future major release).
>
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

### Operational Privacy & Network Clarification

* **Local-First Scanning Engine:** All scanning commands (`ai-security-engineer scan`, `doctor`, `rules`, `detect`, `fix`) execute locally and offline. Scanned source code, configurations, credentials, and scan reports are processed purely in local memory and are never sent to external servers or cloud services. The tool contains zero telemetry or tracking mechanisms.
* **Installation Requires Internet:** Installing AI Security Engineer (e.g. via `pip install git+...`, `pip install .`, or `uvx`) requires standard internet access to download package dependencies from PyPI and GitHub unless packages are already cached locally.
* **Optional AI Explanations:** The optional `ai-security-engineer explain --ai` command connects exclusively to a locally running Ollama daemon on loopback port 11434 (`http://127.0.0.1:11434`). It does not send data to cloud LLM providers. When Ollama is offline or `--ai` is omitted, the CLI provides built-in deterministic offline explanations.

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

### The Problem

Modern software development moves rapidly, but traditional application security testing tools introduce severe organizational and architectural friction:

* **Cloud Privacy & Code Leakage:** Mainstream SAST, secrets, and SCA scanners mandate transmitting proprietary codebase files, environment configurations, and dependency trees to third-party cloud servers. For security-sensitive teams, financial institutions, defense contractors, and developers under strict data residency laws, uploading intellectual property creates unacceptable compliance risk.
* **Dangerous Execution of Untrusted Code:** Many dependency audit tools invoke package managers (`pip install`, `npm audit`, `setup.py`), unintentionally executing arbitrary scripts from third-party or untrusted repositories during the scan itself.
* **Noisy Alerts & Low Explainability:** Security scanners frequently dump hundreds of unranked warnings without context, remediation diffs, or guidance on how to fix them safely.
* **Risky Automated Modifications:** Automated remediation bots often rewrite code silently without syntax validation, creating syntax errors, broken builds, or regressions in production.

### The Solution

AI Security Engineer re-engineers application security auditing from first principles:

* **100% Local-First & Zero Telemetry:** Audits run entirely offline on your local CPU. Not a single line of code, secret key, or diagnostic event ever leaves your machine.
* **Untrusted-Safe Static Analysis:** Code is treated strictly as untrusted data. AI Security Engineer never executes build scripts, ignores untrusted repository configs by default, restricts file traversal with boundary guards, and skips binary or oversized files.
* **Pure AST Parsing & Mathematical Range Overlap:** Python code is inspected using pure `ast` syntax trees (no execution), secrets are verified with Shannon entropy, and dependencies are evaluated against curated CVE records using mathematical version interval algebra.
* **Approval-Gated Remediation:** Automated fixes require human confirmation (`[y/N]`), display syntax-highlighted unified diffs, create automatic snapshot backups (`.ai_security_engineer.bak`), validate syntax with `ast.parse()`, and restore original file permissions.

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
* **Dependency Checking (SCA - Offline Reference Engine):** Evaluates dependency manifests (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock` for Python; `package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` for Node.js) against an embedded offline database of **8 curated high-impact advisories** (Requests, Urllib3, Flask, Jinja2, Cryptography, Lodash, Axios, JSONWebToken). Flags exact vulnerable versions, unpinned packages, and version ranges that overlap with known vulnerable versions. Explicitly reports unsupported manifests (e.g. `Cargo.lock`, `go.mod`).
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
| **Dependency Checking (SCA)** | Implemented | Static manifest parsing against offline advisory records | **Curated Offline Reference DB Only (8 Advisories):** Evaluates Python manifests (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`) and Node.js manifests (`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) against 8 curated advisories (Requests CVE-2023-32681, Urllib3 CVE-2023-45803, Flask CVE-2023-30861, Jinja2 CVE-2024-22195, Cryptography CVE-2023-49083, Lodash CVE-2021-23337, Axios CVE-2024-39338, JSONWebToken CVE-2022-23529). **Does NOT connect to live CVE feeds (NVD/OSV/Snyk) and does NOT provide exhaustive ecosystem intelligence.** Unflagged packages are not guaranteed safe. Unsupported lockfiles (such as `Cargo.lock`, `go.mod`) are explicitly reported as unsupported (`SCA-UNSUPPORTED-MANIFEST`). |
| **Security Misconfiguration & Privacy** | Implemented | Static pattern heuristics | Detects missing `USER` declarations in Dockerfiles, cleartext `http://` URLs, unmasked session replay analytics (DPDP Act), missing minor age consent gates, wildcard CORS with credentials, and disabled baseline HTTP headers. |
| **Technology Detection** | Implemented | File extension and manifest presence heuristics | Identifies programming languages, dependency lockfiles, Docker containers, mobile frameworks, and CI/CD workflows. |
| **Automated Remediation** | Implemented | Rule-based code rewrite recipes with AST pre-validation | Automated fixes available for 5 specific patterns (`subprocess shell=False`, `yaml.safe_load`, `hashlib.sha256`, `debug=False`, `verify=True`). Other findings require manual code changes. |
| **Reporting & Export** | Implemented | Terminal tables, JSON, SARIF 2.1.0, Markdown | Full schema compliance. Markdown output uses dynamic code fence lengths to prevent breakout injection. |
| **Local AI Explanations** | Implemented | Optional local loopback LLM with offline fallback | Connects strictly to a local loopback service on port 11434. Uses deterministic offline text when AI is disabled or unreachable. External cloud APIs are rejected. |

---

## How AI Security Engineer Works

AI Security Engineer processes target directories through a hardened, zero-execution 7-stage pipeline:

```mermaid
flowchart TD
    CLI["1. CLI (Click Entrypoint: scan / fix / explain / doctor / rules / detect)"]
    CLI --> Config["Safe Config Loader (Untrusted YAML Isolation)"]
    CLI --> Engine["2. Audit Engine (Orchestration & Dispatch)"]
    
    subgraph FilesystemLayer ["Filesystem Isolation Layer"]
        Engine --> Walker["3. Hardened Filesystem Walker"]
        Walker --> TraversalGuard["Boundary Guard (is_relative_to anti-traversal)"]
        Walker --> SymlinkDefense["Symlink Containment (follow_symlinks=False default)"]
        Walker --> BinaryFilter["Binary & Size Filter (Null-byte check, <= 5MB)"]
        Walker --> IgnoredPruner["VCS & Cache Pruner (.git, node_modules, .venv)"]
    end

    subgraph SecurityScanners ["4. Local Security Scanners (44 Registered Rules)"]
        Walker --> Secrets["Secrets Scanner (SEC-001..009: Regex, Shannon Entropy > 4.2)"]
        Walker --> SAST["Python SAST Scanner (SAST-001..016: Pure AST Parsing, SQLi, XSS, BOLA, Traversal)"]
        Walker --> Mobile["Mobile Scanner (MOB-001..004: AndroidManifest, iOS Info.plist, WebViews)"]
        Walker --> Misconfig["Misconfiguration Scanner (MISC-001..006: Docker Root, Cleartext HTTP, CORS, Headers, DPDP)"]
        Walker --> SCA["SCA Scanner (SCA-CVE-* & Manifests: Offline Reference DB, Multi-Branch Interval Algebra)"]
    end

    Secrets --> Aggregator["5. Findings Aggregation (Deduplication, Ranking & Masking)"]
    SAST --> Aggregator
    Mobile --> Aggregator
    Misconfig --> Aggregator
    SCA --> Aggregator

    subgraph ReportingPipelines ["6. Reporting Pipelines"]
        Aggregator --> RichRep["Rich Terminal Report (Tables, Panels, Highlights)"]
        Aggregator --> JSONRep["Structured JSON Report"]
        Aggregator --> SARIFRep["SARIF 2.1.0 Report (GitHub Code Scanning)"]
        Aggregator --> MDRep["Injection-Safe Markdown Report"]
    end

    subgraph OptionalAIEngine ["Optional Local AI Explainer (100% Offline by Default)"]
        CLI -.-> Explainer["AI Explainer (explain --ai)"]
        Explainer --> Fallback["Deterministic Offline Text (Default)"]
        Explainer --> LoopbackCheck["Loopback Pinning & Proxy Bypass (ProxyHandler({}))"]
        LoopbackCheck --> LocalOllama["Local Ollama Daemon (http://127.0.0.1:11434)"]
    end

    subgraph RemediationPipeline ["7. User-Approved Remediation Engine"]
        Aggregator --> RemEngine["Remediation Engine (fix / scan --fix)"]
        RemEngine --> DiffPreview["Syntax-Highlighted Unified Diff Preview"]
        DiffPreview --> Prompt{"Human Approval Gate [y/N]"}
        Prompt -- Approved --> SyntaxCheck["AST Syntax Pre-Validation"]
        SyntaxCheck --> Backup[".ai_security_engineer.bak Snapshot"]
        Backup --> AtomicWrite["Atomic File Replacement & Permission Restore"]
        AtomicWrite -- Failure --> Rollback["Instant Rollback from .bak"]
        Prompt -- Rejected --> Abort["Leave Target Files Untouched"]
    end
```

### 7-Stage Architectural Pipeline

1. **CLI Dispatch:** Click CLI processes options, sets verbosity, enforces argument constraints (`--fail-on`, `--severity`), and isolates target paths using double-dash delimiters (`--`) to prevent argument injection.
2. **Safe Configuration Loader:** Checks for configuration. Untrusted `.ai_security_engineer.yaml` files inside the scanned repository are ignored by default. Even when `--allow-repo-config` is explicitly set, security-critical attributes (`ignored_paths`, custom rules, endpoints) remain strictly locked.
3. **Hardened Filesystem Walker:** Safely collects files in the target directory while ignoring `.git`, `node_modules`, and `.venv`. Files larger than 5 MB, binary files, and symlinks pointing outside the repository root are safely skipped.
4. **Local Security Scanners:** Concurrently runs the Secret, SAST, Mobile, SCA, and Misconfiguration scanners against the filtered file set without dynamic code execution.
5. **Findings Aggregation & Redaction:** Deduplicates overlapping findings across scanners, computes confidence and severity rankings, and immediately masks all sensitive credential tokens.
6. **Multi-Pipeline Reporting:** Formats verified findings into terminal tables, structured JSON, OASIS SARIF 2.1.0, or injection-safe Markdown.
7. **User-Approved Remediation Engine:** When `--fix` is passed, computes unified diffs, prompts for explicit human approval (`[y/N]`), creates `.ai_security_engineer.bak` snapshot backups, validates AST syntax pre-patch, and writes verified code atomically.

---

## Supported Manifest & Lockfile Formats

AI Security Engineer statically parses dependencies directly from disk without invoking external package managers (`pip`, `npm`, `yarn`, `pnpm`) or network services:

| Ecosystem | Manifest / Lockfile | Parser Strategy | Vulnerability Check / Advisory Scope |
| :--- | :--- | :--- | :--- |
| **Python** | `requirements.txt` | Static specification parser supporting environment markers, version specifiers, and comments | Evaluated against offline CVE advisories |
| **Python** | `pyproject.toml` | Standard PEP 621 `[project.dependencies]` and Poetry `[tool.poetry.dependencies]` static parser | Evaluated against offline CVE advisories |
| **Python** | `Pipfile` & `Pipfile.lock` | Static TOML / JSON parser for `[packages]` and lockfile hashes | Evaluated against offline CVE advisories |
| **Python** | `poetry.lock` | Static TOML parser extracting pinned versions from `[[package]]` tables | Evaluated against offline CVE advisories |
| **Node.js** | `package.json` | JSON parser for direct `dependencies` and `devDependencies` (supports semver ranges) | Evaluated against offline CVE advisories |
| **Node.js** | `package-lock.json` | Supports npm lockfile format v1, v2, and v3 (`dependencies` & `packages` trees) | Pinned versions evaluated against offline CVE advisories |
| **Node.js** | `yarn.lock` | Static line parser supporting Yarn v1 and v2 lockfile formats | Evaluated against offline CVE advisories |
| **Node.js** | `pnpm-lock.yaml` | Static YAML parser resolving pnpm package trees | Evaluated against offline CVE advisories |
| **Mobile** | `AndroidManifest.xml` | XML namespace-aware parser for permissions, flags, and exported components | MOB-001 & MOB-002 rules |
| **Mobile** | `Info.plist` | XML property list parser for App Transport Security and URL schemes | MOB-003 rule |
| **Containers** | `Dockerfile` | Static parser detecting root `USER` execution and base images | MISC-001 rule |
| **Go / Rust** | `go.mod`, `Cargo.lock` | Detected during discovery; alerts user of unsupported manifest format | Flagged as `SCA-UNSUPPORTED-MANIFEST` (Info) |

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

AI Security Engineer provides **44 built-in security auditing rules** across 5 critical domains, all fully implemented and registered in the engine (verified via the automated test suite):

| Domain / Category | Rule Count | Rule IDs | Primary Threat Focus & Standards |
| :--- | :---: | :--- | :--- |
| **Secrets Detection** | **9** | `SEC-001` – `SEC-009` | AWS keys, GitHub PATs, Slack webhooks, OpenAI, PEM keys, JWTs, Shannon entropy, DB URIs |
| **Python SAST** | **16** | `SAST-001` – `SAST-016` | Command injection, deserialization, eval, SQL injection, XSS, BOLA/IDOR, path traversal, weak crypto |
| **Mobile Security** | **4** | `MOB-001` – `MOB-004` | AndroidManifest flags, exported components, iOS ATS bypass, insecure WebViews |
| **Misconfiguration & Privacy** | **6** | `MISC-001` – `MISC-006` | Dockerfile root, cleartext HTTP, session replay DPDP leak, minor age consent, CORS, headers |
| **Software Composition Analysis** | **9** | `SCA-CVE-*` (8) + `SCA-UNSUPPORTED` (1) | Curated high-impact offline advisories (Requests, Urllib3, Flask, Jinja2, etc.) + Unsupported lockfiles |
| **Total Registered Rules** | **44** | — | **100% offline, zero-network security analysis** |

<details open>
<summary><strong>👉 View Complete Categorized 44-Rule Specification</strong></summary>

### 1. Secrets Detection (9 Rules)
| Rule ID | Severity | Title | CWE | Detection Heuristic & Validation |
| :--- | :--- | :--- | :--- | :--- |
| **`SEC-001`** | CRITICAL | AWS Access Key ID Exposed | CWE-798 | Matches `AKIA[0-9A-Z]{16}` credential format |
| **`SEC-002`** | CRITICAL | AWS Secret Access Key Exposed | CWE-798 | 40-character base64 secret assignments |
| **`SEC-003`** | CRITICAL | GitHub Personal Access Token | CWE-798 | Matches classic `ghp_` and fine-grained `github_pat_` tokens |
| **`SEC-004`** | HIGH | Slack Token or Webhook URL | CWE-798 | Matches Slack bot tokens (`xoxb-`, `xoxp-`) and incoming webhook URLs |
| **`SEC-005`** | CRITICAL | Private Cryptographic Key | CWE-798 | Detects multiline PEM headers (RSA, OPENSSH, EC, DSA, PRIVATE KEY) |
| **`SEC-006`** | CRITICAL | OpenAI API Key Exposed | CWE-798 | Matches project and service tokens (`sk-`, `sk-proj-`) |
| **`SEC-007`** | MEDIUM | JSON Web Token (JWT) in Source Code | CWE-798 | Matches 3-part base64url encoded tokens (`ey...`) with valid headers |
| **`SEC-008`** | HIGH | Generic High-Entropy API Key / Secret | CWE-798 | Shannon entropy analysis (>4.2 bits/char) on variable assignments |
| **`SEC-009`** | CRITICAL | Exposed Database URI or Supabase Key | CWE-798 | Unmasked PostgreSQL, MongoDB, MySQL, Redis URIs and Supabase `service_role` keys |

### 2. Python Static Analysis (SAST) (16 Rules)
| Rule ID | Severity | Title | CWE | Detection Heuristic & Validation |
| :--- | :--- | :--- | :--- | :--- |
| **`SAST-001`** | HIGH | Command Injection via `subprocess(shell=True)` | CWE-78 | AST visitor detects `shell=True` in `subprocess.run()`, `Popen()`, `call()` |
| **`SAST-002`** | HIGH | Command Injection Risk via `os.system` | CWE-78 | AST visitor detects untrusted shell invocations in `os.system`, `os.popen` |
| **`SAST-003`** | CRITICAL | Insecure Deserialization via `pickle.loads()` | CWE-502 | AST visitor flags unpickling untrusted payload bytes |
| **`SAST-004`** | HIGH | Insecure YAML Deserialization via `yaml.load()` | CWE-502 | AST visitor flags missing `SafeLoader` / `yaml.safe_load` |
| **`SAST-005`** | HIGH | Dangerous Dynamic Code Execution (`eval`/`exec`) | CWE-95 | AST visitor flags arbitrary string interpretation |
| **`SAST-006`** | MEDIUM | Weak Cryptographic Hash Function (`md5`, `sha1`) | CWE-328 | AST visitor flags collision-prone digest algorithms |
| **`SAST-007`** | MEDIUM | Debug Mode Enabled in Web Framework | CWE-489 | AST visitor flags `debug=True` in Flask/Django/FastAPI run commands |
| **`SAST-008`** | HIGH | Disabled SSL/TLS Certificate Verification | CWE-295 | AST visitor flags `verify=False` in HTTP client calls |
| **`SAST-009`** | HIGH | Missing API Rate Limiting on Sensitive Route | CWE-770 | AST visitor flags login/checkout routes lacking limiter decorators |
| **`SAST-010`** | HIGH | Missing File Upload Size Limit | CWE-400 | AST visitor flags multipart file receivers lacking max-content constraints |
| **`SAST-011`** | HIGH | Broken Object Level Authorization (BOLA/IDOR) | CWE-639 | AST visitor flags route-parameter DB lookups without user ownership checks |
| **`SAST-012`** | MEDIUM | Verbose Error or Traceback Leakage in Response | CWE-209 | AST visitor flags `traceback.format_exc()` returned directly in responses |
| **`SAST-013`** | MEDIUM | Insecure Session Cookie Flags | CWE-1004 | AST visitor flags `set_cookie()` missing `HttpOnly`, `Secure`, or `SameSite` |
| **`SAST-014`** | CRITICAL | SQL Injection via Unparameterized Query Execution | CWE-89 | AST visitor flags raw string formatting (`f"..."`, `%`, `.format()`) in DB queries |
| **`SAST-015`** | HIGH | Path Traversal Risk in File Operation | CWE-22 | AST visitor flags unsanitized user inputs in `open()`/`os.path.join()` |
| **`SAST-016`** | HIGH | Cross-Site Scripting (XSS) via Unsafe HTML | CWE-79 | AST visitor flags unescaped variables in raw `Response()` or template strings |

### 3. Mobile Application Security (4 Rules)
| Rule ID | Severity | Title | CWE | Detection Heuristic & Validation |
| :--- | :--- | :--- | :--- | :--- |
| **`MOB-001`** | HIGH | Insecure Android Manifest Configuration | CWE-215 | Flags `android:debuggable="true"`, `allowBackup="true"`, cleartext traffic |
| **`MOB-002`** | HIGH | Exported Android Component Lacking Permissions | CWE-926 | Flags exported activities/services/receivers without enforcing permissions |
| **`MOB-003`** | HIGH | Insecure iOS App Transport Security (ATS) Bypass | CWE-319 | Flags `NSAllowsArbitraryLoads = true` or broad domain exceptions in `Info.plist` |
| **`MOB-004`** | HIGH | Insecure Mobile WebView Permissions | CWE-749 | Flags `setAllowFileAccess(true)`, `setAllowUniversalAccessFromFileURLs`, or bridge exports |

### 4. Security Misconfiguration & Privacy Compliance (6 Rules)
| Rule ID | Severity | Title | CWE | Detection Heuristic & Validation |
| :--- | :--- | :--- | :--- | :--- |
| **`MISC-001`** | MEDIUM | Dockerfile Running Container as Root | CWE-250 | Flags Dockerfiles missing a non-root `USER` declaration |
| **`MISC-002`** | LOW | Cleartext HTTP URL in Configuration | CWE-319 | Flags non-loopback `http://` URLs in code and environment files |
| **`MISC-003`** | HIGH | Session Replay Tracking Sensitive Inputs (DPDP) | CWE-359 | Flags Hotjar/Clarity/FullStory recording without input masking |
| **`MISC-004`** | HIGH | Missing Minor Age Verification Gate | CWE-284 | Flags registration models lacking age verification gates (DPDP Act 2023) |
| **`MISC-005`** | HIGH | Insecure Wildcard CORS with Credentials Allowed | CWE-942 | Flags `Access-Control-Allow-Origin: *` paired with credentials allowed |
| **`MISC-006`** | MEDIUM | Disabled or Missing Baseline Web Security Headers | CWE-693 | Flags missing `CSP`, `X-Frame-Options`, `X-Content-Type-Options` |

### 5. Software Composition Analysis (SCA) (9 Rules)
| Rule ID | Severity | Title | Affected Ecosystem | Curated Advisory & Safe Version |
| :--- | :--- | :--- | :--- | :--- |
| **`SCA-CVE-2023-32681`** | HIGH | requests: Sensitive Header Leak on HTTP Redirect | PyPI (`requests`) | Vulnerable `<2.31.0` • Patched: `>=2.31.0` |
| **`SCA-CVE-2023-45803`** | HIGH | urllib3: Cookie and Auth Header Leak on Cross-Host Redirects | PyPI (`urllib3`) | Vulnerable `<1.26.18 \| >=2.0.0,<2.0.7` • Patched: `1.26.18, 2.0.7` |
| **`SCA-CVE-2023-30861`** | HIGH | flask: Session Cookie Tampering Risk | PyPI (`flask`) | Vulnerable `<2.2.5 \| >=2.3.0,<2.3.3` • Patched: `2.2.5, 2.3.3` |
| **`SCA-CVE-2024-22195`** | MEDIUM | jinja2: Server-Side Template Injection (SSTI) / XSS | PyPI (`jinja2`) | Vulnerable `<3.1.3` • Patched: `>=3.1.3` |
| **`SCA-CVE-2023-49083`** | HIGH | cryptography: NULL Pointer Dereference in PKCS7 | PyPI (`cryptography`) | Vulnerable `<41.0.6` • Patched: `>=41.0.6` |
| **`SCA-CVE-2021-23337`** | HIGH | lodash: Command Injection / Prototype Pollution | npm (`lodash`) | Vulnerable `<4.17.21` • Patched: `>=4.17.21` |
| **`SCA-CVE-2024-39338`** | HIGH | axios: Server-Side Request Forgery (SSRF) | npm (`axios`) | Vulnerable `<1.7.4` • Patched: `>=1.7.4` |
| **`SCA-CVE-2022-23529`** | CRITICAL | jsonwebtoken: Remote Code Execution in `verify()` | npm (`jsonwebtoken`) | Vulnerable `<=8.5.1` • Patched: `>=9.0.0` |
| **`SCA-UNSUPPORTED-MANIFEST`** | INFO | Unsupported Dependency Manifest Format Notification | Go / Rust / Other | Informs user that format (`Cargo.lock`, `go.mod`) is not yet supported |

> **⚠️ Scope Disclaimer:** The offline SCA database contains a curated reference subset of 8 advisories. It does **not** connect to live vulnerability feeds (NVD, OSV, Snyk) and does not represent an exhaustive security check for all packages. Passing dependencies are not guaranteed CVE-free.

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

AI Security Engineer supports four standardized output formats:

* **Terminal Table (`--format table`):** Colored terminal cards displaying finding location, confidence, severity, CWE tag, masked code snippet, and actionable fix advice. Untrusted text is escaped against terminal markup injection.
* **JSON (`--format json`):** Machine-readable format containing full scan statistics, tool version, and structured finding dictionaries.
* **SARIF (`--format sarif`):** Standard OASIS Static Analysis Results Interchange Format (SARIF 2.1.0). Fully compatible with GitHub Code Scanning alerts.
* **Markdown (`--format markdown`):** Formatted summary tables and finding details. Code snippets use dynamically expanding fences to prevent breakout formatting issues.

### Concrete Report Format Examples

<details>
<summary><strong>📄 View Sample JSON Report Output (<code>--format json</code>)</strong></summary>

```json
{
  "version": "0.1.0",
  "tool": "AI Security Engineer",
  "timestamp": "2026-11-29T05:19:42.800460+00:00",
  "target": "/workspace/sample-project",
  "stats": {
    "files_scanned": 4,
    "files_skipped": 0,
    "duration_seconds": 0.18,
    "total_findings": 3,
    "severity_counts": {
      "CRITICAL": 1,
      "HIGH": 2,
      "MEDIUM": 0,
      "LOW": 0,
      "INFO": 0
    }
  },
  "findings": [
    {
      "rule_id": "SAST-003",
      "title": "Arbitrary Code Execution via Insecure Deserialization (pickle)",
      "description": "pickle deserialization allows arbitrary code execution if serialized data is untrusted.",
      "severity": "CRITICAL",
      "confidence": "HIGH",
      "category": "SAST",
      "location": {
        "file_path": "app.py",
        "line_start": 20,
        "line_end": 20,
        "snippet": "pickle.loads(serialized_data)"
      },
      "cwe": "CWE-502",
      "remediation": {
        "recipe_id": "RECIPE-PICKLE-JSON",
        "description": "Replace pickle with json.loads() or a hardened schema validator.",
        "can_auto_fix": false
      },
      "masked_value": "",
      "id": "eff1c981c303eda0"
    },
    {
      "rule_id": "SEC-001",
      "title": "AWS Access Key ID Exposed",
      "description": "Identified hardcoded AWS Access Key ID. (Masked: AKIA************MPLE)",
      "severity": "CRITICAL",
      "confidence": "HIGH",
      "category": "SECRETS",
      "location": {
        "file_path": ".env",
        "line_start": 2,
        "line_end": 2,
        "snippet": "AWS_KEY=AKIA************MPLE"
      },
      "cwe": "CWE-798",
      "masked_value": "AKIA************MPLE",
      "id": "235084e8a2693beb"
    }
  ]
}
```

</details>

<details>
<summary><strong>🛡️ View Sample SARIF 2.1.0 Output (<code>--format sarif</code>)</strong></summary>

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "AI Security Engineer",
          "version": "0.1.0",
          "informationUri": "https://github.com/Aayu126/Ai_Security_Engineer",
          "rules": [
            {
              "id": "SAST-001",
              "name": "Command Injection via subprocess shell=True",
              "shortDescription": { "text": "Command Injection via subprocess shell=True" },
              "defaultConfiguration": { "level": "error" },
              "properties": { "tags": ["SAST"], "precision": "high", "cwe": "CWE-78" }
            }
          ]
        }
      },
      "results": [
        {
          "ruleId": "SAST-001",
          "level": "error",
          "message": {
            "text": "Command Injection via subprocess shell=True: Invocation of subprocess.run with shell=True enables command injection when untrusted input is passed."
          },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "app.py" },
                "region": {
                  "startLine": 14,
                  "endLine": 14,
                  "snippet": { "text": "subprocess.run(f\"echo {command_input}\", shell=True)" }
                }
              }
            }
          ]
        }
      ]
    }
  ]
}
```

</details>

<details>
<summary><strong>📝 View Sample Markdown Report Output (<code>--format markdown</code>)</strong></summary>

````markdown
# 🛡️ AI Security Engineer Security Audit Report

- **Target:** `/workspace/sample-project`
- **Timestamp:** 2026-11-29T05:20:04.889450+00:00
- **Duration:** 0.173s
- **Files Scanned:** 4 | **Total Findings:** 2

## Summary

| Severity | Count |
| :--- | :--- |
| **CRITICAL** | 1 |
| **HIGH** | 1 |

## Detailed Findings

### 1. [CRITICAL] Arbitrary Code Execution via Insecure Deserialization (pickle) (`SAST-003`)
- **File:** `app.py:20` | **Category:** `SAST` | **Confidence:** `HIGH` | **CWE:** `CWE-502`
- **Description:** pickle deserialization allows arbitrary code execution if serialized data is untrusted.

```
pickle.loads(serialized_data)
```
- **Remediation:** Replace pickle with json.loads() or a hardened schema validator.

### 2. [HIGH] Command Injection via subprocess shell=True (`SAST-001`)
- **File:** `app.py:14` | **Category:** `SAST` | **Confidence:** `HIGH` | **CWE:** `CWE-78`
- **Description:** Invocation of subprocess.run with shell=True enables command injection when untrusted input is passed.

```
subprocess.run(f"echo {command_input}", shell=True)
```
- **Remediation:** Change shell=True to shell=False and split commands into argument arrays.
````

</details>

---

## Automated Remediation & Safety Backups

AI Security Engineer provides deterministic, verified code repairs through `ai-security-engineer fix` or `scan . --fix`:

```bash
# Preview proposed diffs without touching source files
ai-security-engineer fix --dry-run

# Interactively review each proposed fix with [y/N] prompts
ai-security-engineer fix
```

### Safety Guarantees During Remediation:

* **Explicit Approval Gate:** Fixes are never applied silently. Each finding presents a syntax-highlighted unified diff and asks for explicit confirmation (`[y/N]`).
* **Automatic Snapshot Backups (`.ai_security_engineer.bak`):** Before modifying any target file, a local snapshot backup is automatically saved in the same directory (e.g. `app.py.ai_security_engineer.bak`).
  > **Note on Repeated Runs:** Repeated remediation runs on the same file overwrite an existing `.ai_security_engineer.bak` snapshot, preserving the state immediately preceding the latest patch.
* **AST Syntax Pre-Validation:** Prior to writing changes to disk, the patched code is compiled with `ast.parse()`. If a recipe introduces a syntax error, the fix aborts immediately with zero modifications.
* **Atomic File Replacement & Rollback:** Patches are written to temporary files and renamed atomically. If any error occurs during write or permission sync, the original file is restored immediately from backup.

---

## Automated Test Suite Status & Quality Verification

AI Security Engineer enforces strict verification across unit, integration, and security regression suites:

```text
======================= 269 passed, 3 skipped in 8.78s ========================
```

| Metric | Verification Result |
| :--- | :--- |
| **Test Environment** | **Windows 11 AMD64 (Python 3.13.7, pytest 9.2.0)** |
| **Total Test Items** | **272 collected test cases** |
| **Passed Tests** | **269 passed on reported Windows run** |
| **Failed Tests** | **0 failed** |
| **Skipped Tests** | **3 skipped** *(Transparently qualified below)* |
| **Rule Matrix** | **All 44 registered security rules verified against test fixtures** |

### Verified Test Run & Skipped Symlink Tests (Windows Non-Admin)

The 3 skipped tests (`test_symlink_escape_defense`, `test_walker_symlink_outside_root_skipped`, `test_remediation_symlink_target_rejected`) evaluate filesystem symlink containment and boundary traversal defense (CWE-59).

Under Microsoft Windows, creating filesystem symbolic links is privileged by security policy (`SeCreateSymbolicLinkPrivilege`) and requires Windows Developer Mode or elevated Administrator privileges. When executing in a standard non-privileged Windows user environment, these 3 tests detect the privilege barrier and skip cleanly.

### Synthetic Benchmark Scope & Detection Boundaries

The test suite validates detection logic for all 44 security rules using curated synthetic test fixtures. These fixtures establish that each rule's parsing and heuristic visitor triggers as designed under expected conditions. They do not represent measured real-world precision, recall, or false-positive rates across arbitrary production repositories.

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
        uses: github/codeql-action/upload-sarif@v4
        if: success() && hashFiles('ai-security-engineer-results.sarif') != ''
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

* **Detection Benchmark Scope:** 100% pass rate across the project's curated synthetic benchmark fixtures for all 44 registered security rules. These fixtures validate baseline detection behavior and do not represent guaranteed real-world precision or recall.
* **AST Language Scope:** Abstract Syntax Tree scanning in v0.1.0 is implemented for Python. Non-Python files are inspected for secrets, cleartext HTTP, and Docker configurations, but not AST-level logic.
* **Curated Offline SCA:** The embedded dependency vulnerability database contains 8 high-impact advisories for common libraries (`requests`, `urllib3`, `flask`, `jinja2`, `cryptography`, `lodash`, `axios`, `jsonwebtoken`). It is designed as an offline demonstration subset and does not replace live vulnerability databases (such as NVD or OSV). Dependencies not in this set are not guaranteed secure.
* **Manifest Coverage:** Dependency scanning supports Python (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`) and Node.js (`package.json`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`). Other ecosystem manifests (`Cargo.lock`, `go.mod`) are detected and reported as unsupported.
* **Static Analysis Scope:** Static analysis cannot detect runtime-only business logic flaws, complex multi-step authorization bypasses, or unknown zero-day vulnerabilities in third-party libraries.
* **Auto-Fix Coverage & Backup Overwrite:** Automated remediation is available for 5 specific patterns. Other findings require manual code changes. Automated remediation creates safety snapshot backups with the `.ai_security_engineer.bak` extension before applying verified patches; repeated remediation runs on the same file will overwrite an existing `.ai_security_engineer.bak` file, preserving only the state immediately preceding the latest patch.
* **Windows Symlinks:** On Windows, creating symlinks for testing requires Developer Mode or administrator privileges. In unprivileged environments, symlink creation tests are skipped cleanly.
* **CLI Aliases & Legacy Compatibility:** `ai-security-engineer` is the primary CLI command and `aisec` is the official shorthand. The `kavachly` command is maintained purely as a legacy compatibility alias from early project development and may be removed in a future major release.

For a full breakdown of coverage across 30 application security domains, read the [Supported Checks Matrix](docs/SUPPORTED_CHECKS.md).

---

## Roadmap

Planned enhancements for future releases:

* **Additional Ecosystem Parsers:** Native support for Rust `Cargo.lock` and Go `go.mod`.
* **Expanded Taint Tracking:** Inter-procedural taint flow analysis across multi-file Python packages.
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
