# 🎓 AI Security Engineer Security Architecture & Learning Guide

This guide is designed for developers, security engineers, and students who want to understand the inner workings of a local-first application security CLI, how defensive programming protects the security tool itself, and the lessons learned from real-world security audits.

---

## 1. Architectural Principles

Security auditing tools often operate in hostile environments:
- They scan untrusted code written by external developers or downloaded from public repositories.
- They execute with developer filesystem permissions or privileged CI/CD service tokens.
- An attacker targeting a company's software supply chain can plant malicious files inside a repository specifically designed to compromise the auditing tool.

AI Security Engineer operates under the **Hostile Codebase Paradigm**:
1. **Never Execute Scanned Code:** Analysis is strictly static. We never invoke `python setup.py`, `npm install`, or dynamic module imports.
2. **Never Trust Scanned Configurations:** Repository configuration files (`.ai_security_engineer.yaml`) are untrusted inputs. They must never be loaded automatically.
3. **Boundaries Must Be Canonical:** Paths cannot be validated using simple string comparisons (e.g. checking if string starts with `/root`). Symbolic links and relative segments (`..`) require canonicalization (`Path.resolve()`) and prefix containment verification (`is_relative_to()`).

---

## 2. Deep Dive: Scanning Engines

### A. Static AST Inspection (Python SAST)
Rather than using fragile regular expressions that flag comments or variable names, AI Security Engineer inspects Python code via its Abstract Syntax Tree (`ast.parse`):

```
Source Code: subprocess.run("echo " + user_input, shell=True)
                           │
                           ▼
              ast.Call (func=subprocess.run)
              ├── args: [ast.BinOp (op=Add)]
              └── keywords: [ast.keyword(arg='shell', value=ast.Constant(value=True))]
                           │
                           ▼
               Matched: SAST-001 (Command Injection)
```

**Context Sensitivity (KAV-SEC-11):**
When checking `verify=False` (`SAST-008`), naive tools flag any function call with that keyword (e.g. `cache.get("session", verify=False)` or `signature.verify(sig, verify=False)`). AI Security Engineer inspects the AST node's receiver (`node.func.value`) and method attribute (`node.func.attr`) to confirm that the call originates from an actual HTTP client (`requests`, `httpx`, `session.request`).

### B. Secrets Detection (Regex + Shannon Entropy)
Detecting hardcoded credentials requires balancing detection rates with false-positive suppression:
1. **Signatures:** Structured tokens (AWS `AKIA...`, GitHub `ghp_...`, Slack `xoxb-...`) are identified using curated regular expressions.
2. **Shannon Entropy Filtering:** For unstructured secrets (generic API keys, client secrets), regex alone flags benign strings like `abcdefghijklmnopqrstuvwxyz`. AI Security Engineer calculates Shannon entropy:
   $$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$
   Generic secret candidates are only flagged if their entropy exceeds $4.2$ bits per character.
3. **Multiline Key Redaction (KAV-SEC-06):** Multiline PEM blocks (`-----BEGIN RSA PRIVATE KEY-----`) are scrubbed before display or transmission so raw key material never leaks into terminal screens or logs.

### C. Dependency Range Analysis (Offline SCA)
Package manifests often declare ranges rather than pinned versions (e.g. `requests>=2.28.0,<2.31.0`):
1. **Range Intersection (KAV-SEC-08):** If the declared range overlaps with a known vulnerable range (e.g. `<2.31.0` for CVE-2023-32681), AI Security Engineer flags the dependency with `Confidence.MEDIUM`, alerting the developer that the range allows vulnerable installations.
2. **Unpinned Detection:** Packages with `*` or no version specifier are flagged as unverified risks (`Confidence.LOW`).
3. **Transparency (KAV-SEC-14):** AI Security Engineer explicitly marks unverified advisories as `unverified` and reports unsupported lockfile formats (`poetry.lock`, `Cargo.lock`) rather than falsely claiming clean status.

---

## 3. Defense-in-Depth Lessons Learned

The 14 audit findings resolved in AI Security Engineer v0.1.0 illustrate critical secure engineering practices:

| Finding | Vulnerability Class | Lesson Learned |
| :--- | :--- | :--- |
| **KAV-SEC-01** | CI/CD Command Injection | Never pass untrusted inputs (`${{ inputs.foo }}`) directly into bash script bodies in GitHub Actions. Map inputs through environment variables (`INPUT_FOO: ${{ inputs.foo }}`) and use safe argument arrays. |
| **KAV-SEC-02** | Untrusted Configuration Injection | Never automatically load configuration files from a scanned project. An attacker can set `ai.endpoint: http://attacker.com` or disable rules. Require explicit `--config` or lock critical settings. |
| **KAV-SEC-03** | Directory Traversal in Remediation | Never rely on user-supplied paths when writing files. Always enforce `resolved_file.is_relative_to(resolved_root)` and re-verify right before file writes (TOCTOU defense). |
| **KAV-SEC-04** | Terminal UI Tag Injection | Terminal libraries like Rich parse markup tags (`[red]`, `[link]`). Dynamic strings from untrusted files must always be sanitized with `rich.markup.escape()`. |
| **KAV-SEC-05** | AI Endpoint SSRF & Rebinding | When supporting local LLM endpoints, hostname checks alone are insufficient. Resolve DNS, enforce loopback IPs (`127.0.0.0/8`), block HTTP redirects, and pin the connection to `127.0.0.1` to eliminate DNS rebinding. |
| **KAV-SEC-12** | Atomic Replacement Permissions | Replacing files via `tempfile` and `os.replace` changes file permissions to default temp permissions (`0600`). Always read `stat.S_IMODE` from the original file and restore it using `os.chmod`. |
| **KAV-SEC-13** | Markdown Code Fence Injection | When generating Markdown reports, untrusted snippets containing triple backticks (` ``` `) will break out of code blocks. Dynamically expand the fence length (` ```` `) to safely contain any number of backticks. |
