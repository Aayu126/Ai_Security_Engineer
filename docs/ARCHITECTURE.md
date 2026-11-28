# 🏛️ AI Security Engineer Architecture Guide

This document describes the internal architecture, component design, and data flow of the AI Security Engineer application security auditing CLI.

---

## 1. High-Level Architecture Diagram

```mermaid
flowchart TD
    CLI[Click CLI Entry Point] --> Config[Safe Config Loader]
    CLI --> Walker[Hardened Walker]

    subgraph FilesystemIsolation[Hardened Filesystem Layer]
        Walker --> TraversalGuard[Anti-Traversal Boundary Guard]
        Walker --> BinaryFilter[Binary / Size Heuristic]
        Walker --> IgnoreRules[VCS & Vendor Pruner]
    end

    FilesystemIsolation --> Dispatcher[Audit Engine]

    subgraph SecurityScanners[5 Specialized Local-First Security Scanners]
        Dispatcher --> Secrets[Secrets Scanner: Entropy + Curated Signatures]
        Dispatcher --> SAST[Python AST Visitor: 16 Code & Semantic Rules]
        Dispatcher --> Mobile[Mobile Scanner: Android Manifest, iOS Plist & Storage]
        Dispatcher --> SCA[Static Lockfile Parser & Offline Advisory DB]
        Dispatcher --> Misconfig[Misconfig Scanner: Docker, CORS, Headers & DPDP]
    end

    SecurityScanners --> Normalizer[Finding Aggregator & Deduplicator]

    subgraph OutputLayer[Multi-Format Reporting & Remediation]
        Normalizer --> RichRep[Rich Terminal Formatter]
        Normalizer --> SARIF[SARIF 2.1.0 Exporter]
        Normalizer --> JSONRep[JSON Exporter]
        Normalizer --> MarkdownRep[Markdown Exporter]
        Normalizer --> RemEngine[Approval-Based Remediation Engine]
    end

    RemEngine --> DiffPreview[Syntax Unified Diff]
    DiffPreview --> Prompt{User Approval [y/N]}
    Prompt -- Approved --> AtomicWriter[Atomic Patcher + .bak Backup]
    Prompt -- Denied --> Skip[Keep Original]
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

* **`LockfileParser`:** Static parser for `requirements.txt` and `package-lock.json`. Never invokes `pip`, `npm`, or other package managers.
* **`AdvisoryDatabase`:** Offline advisory database checking known CVEs and recommending patched versions.

### `ai_security_engineer.remediation`

* **`RecipeRegistry`:** Deterministic code replacement recipes.
* **`DiffViewer`:** Computes unified diffs and formats them with Rich syntax highlighting.
* **`BackupManager`:** Creates `.ai_security_engineer.bak` snapshot backups prior to file modifications.
* **`RemediationEngine`:** Manages the interactive `[y/N]` approval loop, enforces strict target root containment (`file_path.is_relative_to(target_root)`), guards against symlink breakout attacks, verifies syntax with `ast.parse()`, and writes patched content atomically.
