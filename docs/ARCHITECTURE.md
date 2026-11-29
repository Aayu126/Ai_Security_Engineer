# 🏛️ AI Security Engineer Architecture Guide

This document describes the internal architecture, component design, and data flow of the AI Security Engineer application security auditing CLI.

---

## 1. High-Level Architecture Diagram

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

---

## 2. Core Modules Breakdown

### `ai_security_engineer.filesystem`

* **`HardenedWalker`:** Crawls directories while enforcing path containment (`is_relative_to(scan_root)`). Defends against symlink breakout attacks (CWE-59).
* **`detector`:** Fast byte sniffing to detect binary headers and null bytes (`b'\x00'`) in the first 8KB of files, skipping non-text entries immediately.

### `ai_security_engineer.scanners.secrets`

* **`SecretsScanner`:** Scans files line-by-line for credentials.
* **`entropy`:** Calculates Shannon entropy to distinguish real randomized keys from natural language text.
* **`masker`:** Automatically redacts secrets (e.g. `AKIA************ABCD`) to prevent sensitive credential leakage in terminal logs, JSON reports, or CI artifacts.
* **Supported Patterns (`SEC-001` - `SEC-009`):** AWS keys, GitHub tokens, Slack webhooks, multiline PEM private keys, OpenAI keys, JWT tokens, high-entropy generic secrets, and database connection strings (PostgreSQL/MongoDB/MySQL/Redis) + Supabase service role keys.

### `ai_security_engineer.scanners.sast`

* **`PythonASTSecurityVisitor`:** Pure Python `ast.NodeVisitor` inspecting syntax trees without execution:
  * `SAST-001`: `subprocess` calls with `shell=True` (CWE-78).
  * `SAST-002`: `os.system()` and `os.popen()` (CWE-78).
  * `SAST-003`: `pickle.loads()` deserialization (CWE-502).
  * `SAST-004`: `yaml.load()` without `SafeLoader` (CWE-502).
  * `SAST-005`: `eval()` and `exec()` dynamic execution (CWE-95).
  * `SAST-006`: Weak hashes (`hashlib.md5()`, `hashlib.sha1()`) (CWE-328).
  * `SAST-007`: Web framework debug mode enabled in production (CWE-489).
  * `SAST-008`: Disabled SSL certificate verification `verify=False` (CWE-295).
  * `SAST-009`: Missing API rate limiting on authentication/payment endpoints (CWE-770).
  * `SAST-010`: Unbounded file upload endpoints lacking size limits (CWE-400).
  * `SAST-011`: Broken Object Level Authorization (BOLA/IDOR) in queries (CWE-639).
  * `SAST-012`: Verbose error traceback leakage in API responses (CWE-209).
  * `SAST-013`: Insecure cookie flags missing `HttpOnly`, `Secure`, or `SameSite` (CWE-1004).
  * `SAST-014`: SafeLine-inspired raw SQL injection in cursor/session queries (CWE-89).
  * `SAST-015`: Path traversal in file operations (`os.path.join`, `open`) (CWE-22).
  * `SAST-016`: Reflected XSS in raw HTML responses and template string rendering (CWE-79).

### `ai_security_engineer.scanners.mobile`

* **`MobileScanner`:** Inspired by MobSF, statically parses mobile manifests and configurations:
  * `MOB-001`: `AndroidManifest.xml` with `debuggable="true"`, `allowBackup="true"`, or cleartext HTTP (CWE-215).
  * `MOB-002`: Exported Android components (`activity`, `service`, `receiver`) without permissions (CWE-926).
  * `MOB-003`: iOS `Info.plist` App Transport Security (ATS) cleartext bypass (`NSAllowsArbitraryLoads = true`) (CWE-319).
  * `MOB-004`: Insecure plaintext SQLite databases and mobile WebView local file access (CWE-749).

### `ai_security_engineer.scanners.misconfig`

* **`GenericPatternScanner`:** Audits configuration, deployment, and privacy controls:
  * `MISC-001`: Dockerfile running containers as root (missing `USER` declaration) (CWE-250).
  * `MISC-002`: Plaintext HTTP URLs in configuration files (CWE-319).
  * `MISC-003`: Session replay analytics (Hotjar/Clarity) capturing unmasked sensitive inputs (CWE-359).
  * `MISC-004`: User registration models lacking minor age verification gates under DPDP Act 2023 (CWE-284).
  * `MISC-005`: Insecure wildcard CORS `Access-Control-Allow-Origin: *` with credentials enabled (CWE-942).
  * `MISC-006`: Missing baseline web security headers (`X-Frame-Options`, `CSP`, `X-Content-Type-Options`) (CWE-693).

### `ai_security_engineer.scanners.sca`

* **`LockfileParser` & Manifest Parsers:** Static, zero-execution parsers for Python (`requirements.txt`, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`) and Node.js (`package.json`, `package-lock.json` v1/v2/v3, `yarn.lock` v1/v2, `pnpm-lock.yaml`). Never invokes `pip`, `npm`, `yarn`, `pnpm`, or external package managers.
* **`AdvisoryDatabase`:** Offline, air-gapped advisory database evaluating dependencies using mathematical version-range overlap logic (supporting multi-branch affected release intervals such as urllib3 and flask). Reports unsupported manifests (`Cargo.lock`, `go.mod`) as informational notices (`SCA-UNSUPPORTED-MANIFEST`).

### `ai_security_engineer.remediation`

* **`RecipeRegistry`:** Deterministic code replacement recipes.
* **`DiffViewer`:** Computes unified diffs and formats them with Rich syntax highlighting.
* **`BackupManager`:** Creates `.ai_security_engineer.bak` snapshot backups prior to file modifications.
* **`RemediationEngine`:** Manages the interactive `[y/N]` approval loop, enforces strict target root containment (`file_path.is_relative_to(target_root)`), guards against symlink breakout attacks, verifies syntax with `ast.parse()`, and writes patched content atomically.
