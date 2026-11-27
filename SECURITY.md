# 🔒 Security Policy for AI Security Engineer

AI Security Engineer is designed to audit untrusted repositories safely. We consider vulnerabilities in AI Security Engineer itself—especially issues allowing arbitrary command execution, path traversal, secret leakage, or denial of service—to be critical bugs.

---

## 1. Supported Versions

| Version | Supported | Notes |
| :--- | :--- | :--- |
| **0.1.x** | ✅ Active | Current production development branch |
| < 0.1.0 | ❌ End of Life | Experimental prototype builds |

---

## 2. Threat Profile & Core Defenses

When you audit third-party or untrusted source code, AI Security Engineer enforces the following defenses:

1. **Zero Execution of Untrusted Code:**
   AI Security Engineer never executes `setup.py`, `pip install`, `npm install`, or external package manager build scripts. All analysis is performed via static AST parsing and text/JSON parsing.
2. **Untrusted Configuration Isolation (KAV-SEC-02, NEW-04):**
   AI Security Engineer **never** automatically loads `.ai_security_engineer.yaml` from a scanned repository. Repositories cannot disable security rules, lower severity thresholds, alter AI endpoints, or suppress scanning of directories via `ignored_paths`. Repository configurations require explicit developer approval (`--allow-repo-config`), and critical security controls remain permanently locked.
3. **Path Traversal & Anti-Symlink Containment (KAV-SEC-03, KAV-SEC-10):**
   All file paths are canonicalized (`Path.resolve()`) and validated with `is_relative_to(scan_root)`. Symlinks escaping the repository root are ignored with explicit warnings.
4. **Approval-Based Remediation & Permission Preservation (KAV-SEC-12):**
   Automated fixes are never applied silently. The CLI displays visual unified diffs, requires interactive approval (`[y/N]`), creates `.ai_security_engineer.bak` backups, pre-validates syntax, writes atomically via `os.replace`, and preserves original POSIX file permissions.
5. **Secret Redaction Across All Outputs (KAV-SEC-06):**
   Secrets matching curated signatures are masked (`AKIA************`) in terminal output, Markdown reports, JSON, SARIF, and outgoing local AI prompts.
6. **AI SSRF, Proxy, & DNS Rebinding Defenses (KAV-SEC-05, NEW-02):**
   When optional local AI explanations are enabled, the endpoint is restricted strictly to local loopback addresses (`127.0.0.1` / `::1`). Requests are pinned to the verified loopback IP to eliminate DNS rebinding, ambient proxy interception (`HTTP_PROXY`, `ALL_PROXY`) is disabled via `ProxyHandler({})`, cloud metadata (`169.254.169.254`, `fd00:ec2::254`) is rejected, sensitive ports are blocked, and HTTP redirects are strictly disallowed via `NoRedirectHandler`.
7. **Report & CLI Injection Immunity (KAV-SEC-01, KAV-SEC-04, KAV-SEC-09, KAV-SEC-13, NEW-01):**
   Terminal output escapes Rich markup tags (`rich.markup.escape()`). Markdown reports dynamically expand code fence lengths (` ```` `) to prevent breakout injection from untrusted code snippets. SARIF outputs omit invalid null integer properties. The GitHub Action enforces strict input allowlists and isolates target arguments behind the standard `--` option delimiter.

---

## 3. Reporting a Security Vulnerability

If you discover a security vulnerability in AI Security Engineer:

1. **Do not open a public GitHub issue.**
2. Submit a confidential report through GitHub Private Vulnerability Reporting:
   [GitHub Private Vulnerability Reporting](https://github.com/Aayu126/Ai_Security_Engineer/security/advisories/new)
   Please submit confidential reports through this advisory link (note: availability depends on Private Vulnerability Reporting being enabled in repository settings).
3. Include:

   * Detailed description of the vulnerability.
   * Minimal reproduction repository or proof-of-concept.
   * Operating system and Python version.
   * Potential impact on the auditor's machine.

### Response Timelines

* **Initial Acknowledgement:** Within 24 hours.
* **Triage & Severity Assessment:** Within 48 hours.
* **Patch & Release:** Within 5 business days for Critical/High vulnerabilities.
