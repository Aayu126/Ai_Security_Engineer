# 🛡️ AI Security Engineer Threat Model & Defensive Architecture

## 1. System Scope & Objective

**AI Security Engineer** is an open-source, local-first application security auditing CLI. Developers and automated pipelines run AI Security Engineer directly against third-party, untrusted, or potentially hostile repositories. Because the tool runs with developer filesystem privileges and executes inside sensitive CI/CD pipelines, **AI Security Engineer itself is a high-value attack surface.**

This document provides a comprehensive STRIDE threat matrix analyzing how malicious repositories, crafted inputs, or adversarial files could attempt to compromise AI Security Engineer, alongside the exact technical defenses built into the engine.

---

## 2. STRIDE Threat Matrix & Technical Defenses

| Threat Category | Attack Vector & Scenario | Impact | Built-in Defense & Remediation Reference |
| :--- | :--- | :--- | :--- |
| **Spoofing (S)** | An attacker places a malicious `.ai_security_engineer.yaml` in a scanned repository to suppress rules or redirect AI endpoints. | Security checks bypassed; findings suppressed; AI requests exfiltrated. | **KAV-SEC-02:** Scanned repository configs are never automatically loaded. Repository configs require explicit `--allow-repo-config`, and critical security controls (disabled rules, severity thresholds, AI endpoints) remain permanently locked. |
| **Tampering (T)** | 1. Traversal in file paths (`../../etc/shadow`).<br>2. Symlinks pointing outside scan root.<br>3. TOCTOU modification of symlinks between check and write. | Unauthorized file overwrite or sensitive host file corruption during remediation. | **KAV-SEC-03 / KAV-SEC-10:** Strict path canonicalization (`Path.resolve()`), `is_relative_to(scan_root)` validation, symlink skip warnings, and immediate pre-write re-validation preventing TOCTOU breakouts. |
| **Tampering (T)** | Corrupted or truncated files caused by write interruptions during remediation. | Codebase corruption, partial file writes, broken builds. | **KAV-SEC-12:** Atomic writes via temporary files and `os.replace()`, automatic cleanup of dangling temp files on failure, syntax pre-validation via `ast.parse()`, and `.ai_security_engineer.bak` snapshot backups. |
| **Tampering (T)** | Loss of executable or restrictive file permissions after remediation replaces file. | Scripts lose execute bits (`+x`); private files become world-readable. | **KAV-SEC-12:** Original permission mode (`stat.S_IMODE`) is recorded and restored to both temporary and replaced files via `os.chmod()`. |
| **Repudiation (R)** | Malicious repository injects formatting tags to disguise or falsify audit findings. | Operator misinterprets findings; critical issues are hidden from terminal or markdown reports. | **KAV-SEC-04 / KAV-SEC-13:** Rich terminal markup tags in untrusted dynamic text are escaped via `rich.markup.escape()`. Markdown reports use dynamic fence lengths (` ```` `) to prevent backtick breakout injection. |
| **Information Disclosure (I)** | 1. Hardcoded credentials printed in terminal, CI logs, or JSON/SARIF reports.<br>2. Secrets leaked in outgoing local AI prompts. | Exposure of active credentials, tokens, or private keys. | **KAV-SEC-06:** Deterministic masking (`AKIA************`) across all output formats. Multiline PEM private keys have entire bodies scrubbed (`[REDACTED PRIVATE KEY]`) prior to AI prompt assembly. |
| **Information Disclosure (I)** | SSRF / Cloud Metadata theft: Scanned code or config redirects local AI client to AWS IMDS (`169.254.169.254`). | Exfiltration of cloud IAM instance credentials. | **KAV-SEC-05:** DNS resolution check verifies all IPs are strictly loopback (`ip.is_loopback`). Cloud metadata IPs and private LANs are rejected. Loopback host pinning (`127.0.0.1`) prevents DNS rebinding. Redirects are blocked via `NoRedirectHandler`. |
| **Denial of Service (D)** | 1. Regex catastrophic backtracking (ReDoS).<br>2. Directory recursion loops via circular symlinks.<br>3. Oversized files (multi-gigabyte binaries).<br>4. Stuck subprocess in `ai-security-engineer doctor`. | Auditor CLI hangs indefinitely; workstation or CI runner crashes due to OOM. | Non-backtracking linear regex patterns with Shannon entropy pre-filtering. `HardenedWalker` enforces a 5MB size limit, skips binary files via null-byte/control character ratios, caps recursion depth at 35, and enforces a 3.0-second timeout on Git subprocesses. |
| **Elevation of Privilege (E)** | 1. Running package managers (`npm`, `pip`) on untrusted repos triggers build lifecycle scripts (`setup.py`, `preinstall`).<br>2. Command injection in GitHub Action. | Remote Code Execution (RCE) on the auditor workstation or CI runner. | **Zero Code Execution:** AI Security Engineer never invokes build systems or shells. Lockfiles are parsed statically as plain JSON/text.<br>**KAV-SEC-01:** GitHub Action eliminates `eval`, maps inputs strictly via environment variables, and executes via array arguments. |

---

## 3. Remediation Safety Architecture

AI Security Engineer's remediation workflow enforces a 6-stage gate:

```
[Finding Detected]
       │
       ▼
1. Is Auto-Fixable? ──────► No ──► Display manual guidance
       │ Yes
       ▼
2. Path Containment Check (Must resolve inside scan_root, no symlink escapes)
       │ Pass
       ▼
3. Interactive Confirmation (Display syntax-colored diff, prompt [y/N])
       │ Confirmed
       ▼
4. Pre-Write Syntax Validation (ast.parse verifies no syntax corruption)
       │ Pass
       ▼
5. Safety Snapshot (.ai_security_engineer.bak created on disk)
       │ Success
       ▼
6. Atomic Replace & Permission Restore (tempfile + chmod + os.replace)
       │
       ├─► Success: Fix committed safely
       └─► Error: Clean up tempfile + restore from .ai_security_engineer.bak
```

---

## 4. Software Composition Analysis (SCA) Limitations & Integrity

- **Offline Demonstration Database:** AI Security Engineer v0.1.0 bundles an offline database of 8 curated high-profile vulnerability advisories (covering `requests`, `urllib3`, `flask`, `jinja2`, `cryptography`, `lodash`, `axios`, and `jsonwebtoken`).
- **No False Safety Guarantee:** AI Security Engineer **never** claims a dependency is safe simply because it is not in the curated 8-entry database.
- **Range & Unpinned Awareness:** Declared version ranges (e.g. `>=2.28.0,<2.31.0`) that overlap with known vulnerable ranges are flagged with `Confidence.MEDIUM`. Unpinned dependencies (`*`) are flagged with `Confidence.LOW`.
- **Unsupported Manifests:** Manifests such as `poetry.lock`, `Pipfile`, `yarn.lock`, `pnpm-lock.yaml`, `Cargo.lock`, `go.mod`, etc. are explicitly reported as `SCA-UNSUPPORTED-MANIFEST` with `Severity.INFO` so developers are informed that those ecosystems were not evaluated.
