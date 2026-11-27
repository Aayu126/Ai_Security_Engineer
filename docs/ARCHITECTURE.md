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

    subgraph SecurityScanners[Local-First Security Scanners]
        Dispatcher --> Secrets[Secrets Scanner: Entropy + Curated Signatures]
        Dispatcher --> SAST[Python AST Visitor & Generic Pattern Engine]
        Dispatcher --> SCA[Static Lockfile Parser & Offline Advisory DB]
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

### `ai_security_engineer.scanners.sast`

* **`PythonASTSecurityVisitor`:** Pure Python `ast.NodeVisitor` inspecting syntax trees without execution:
  * Detects `subprocess` calls with `shell=True` (CWE-78).
  * Detects `os.system()` and `os.popen()` (CWE-78).
  * Detects `pickle.loads()` deserialization (CWE-502).
  * Detects `yaml.load()` without `SafeLoader` (CWE-502).
  * Detects `eval()` and `exec()` (CWE-95).
  * Detects weak hashes (`hashlib.md5()`, `hashlib.sha1()`) (CWE-328).
  * Detects web framework debug mode enabled in production (CWE-489).
  * Detects disabled SSL certificate verification `verify=False` (CWE-295).

### `ai_security_engineer.scanners.sca`

* **`LockfileParser`:** Static parser for `requirements.txt` and `package-lock.json`. Never invokes `pip`, `npm`, or other package managers.
* **`AdvisoryDatabase`:** Offline advisory database checking known CVEs and recommending patched versions.

### `ai_security_engineer.remediation`

* **`RecipeRegistry`:** Deterministic code replacement recipes.
* **`DiffViewer`:** Computes unified diffs and formats them with Rich syntax highlighting.
* **`BackupManager`:** Creates `.ai_security_engineer.bak` snapshot backups prior to file modifications.
* **`RemediationEngine`:** Manages the interactive `[y/N]` approval loop, enforces strict target root containment (`file_path.is_relative_to(target_root)`), guards against symlink breakout attacks, verifies syntax with `ast.parse()`, and writes patched content atomically.
