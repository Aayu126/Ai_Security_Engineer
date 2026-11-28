# 📋 AI Security Engineer Supported Security Checks & Limitations Matrix

This document provides a transparent, honest breakdown of AI Security Engineer v0.1.0's security audit coverage across 31 application security domains.

AI Security Engineer adheres to strict truth-in-advertising: **we do not claim full automated detection for domains that require runtime context, dynamic fuzzing, or manual architectural review.**

---

## 1. Status Legend

| Status | Meaning |
| :--- | :--- |
| **Implemented** | Actively scanned using dedicated AST visitors, regex pattern engines, XML/plist parsers, or static analyzers with automated test coverage. |
| **Partially Implemented** | Basic or curated subset covered (e.g. offline curated advisories, specific language AST rules). Does not provide 100% coverage. |
| **Manual Review Required** | Static heuristics can highlight suspicious locations, but true verification requires human architectural analysis. |
| **Planned** | Targeted for inclusion in upcoming minor releases (v0.2.x+). |
| **Not Supported** | Out of scope for static AST / pattern analysis (requires dynamic fuzzing, runtime instrumentation, or complex multi-service business logic context). |

---

## 2. Comprehensive Security Categories Matrix (44 Built-in Rules)

| # | Vulnerability Category | Status in v0.1.0 | Rule IDs / Heuristics | Real-World Limitations |
| :- | :--- | :--- | :--- | :--- |
| 1 | **Hardcoded Secrets & API Keys** | **Implemented** | `SEC-001` to `SEC-009` | Curated for high-impact providers (AWS, GitHub, Slack, OpenAI, PEM keys, JWTs, PostgreSQL/MongoDB URIs, Supabase service_role keys). Low-entropy custom secrets may not be caught. |
| 2 | **Command Injection** | **Implemented** | `SAST-001`, `SAST-002` | Catches Python `subprocess(shell=True)`, `os.system()`, `os.popen()`. Other languages (Go/Rust/Node) planned for v0.2. |
| 3 | **Insecure Deserialization** | **Implemented** | `SAST-003`, `SAST-004` | Covers Python `pickle.loads()` and PyYAML unsafe `yaml.load()`. |
| 4 | **Dangerous Code Execution** | **Implemented** | `SAST-005` | Catches dynamic `eval()` and `exec()` in Python AST. |
| 5 | **Weak Cryptographic Hashes** | **Implemented** | `SAST-006` | Flags `hashlib.md5()` and `hashlib.sha1()` (ignores when `used_for_security=False`). |
| 6 | **Disabled SSL/TLS Verification** | **Implemented** | `SAST-008` | AST-aware matching for HTTP clients (`requests`, `httpx`, `session.request`) with `verify=False`. Excludes non-network functions. |
| 7 | **Container Running as Root** | **Implemented** | `MISC-001` | Detects Dockerfiles missing non-root `USER` declaration. |
| 8 | **Cleartext HTTP Transmission** | **Implemented** | `MISC-002` | Identifies `http://` URLs in code and configs (`.py`, `.yaml`, `.env`, `.toml`). Excludes `localhost` and schema URIs. |
| 9 | **Software Composition Analysis (SCA)** | **Partially Implemented** | `SCA-CVE-*` (8 entries) | **Curated offline subset only:** 8 high-profile advisories (requests, urllib3, flask, jinja2, cryptography, lodash, axios, jsonwebtoken). Does NOT replace live CVE feeds (NVD/OSV). Unflagged dependencies are NOT proven safe. |
| 10 | **SQL Injection** | **Implemented** | `SAST-014` | Static AST taint tracking for unparameterized SQL queries in DB-API and ORMs (SafeLine-inspired). |
| 11 | **Cross-Site Scripting (XSS)** | **Implemented** | `SAST-016` | Static detection of unescaped HTML string interpolation in web responses (SafeLine-inspired). |
| 12 | **Path Traversal in App Code** | **Implemented** | `SAST-015` | Static taint analysis of user input into filesystem operations (SafeLine-inspired). |
| 13 | **Server-Side Request Forgery (SSRF)** | **Partially Implemented** | `SCA-CVE-2024-39338` (Axios) | Covers known library CVEs and internal URL construction. Dynamic outbound requests require manual review. |
| 14 | **Sensitive Configuration in Repos** | **Implemented** | `SEC-001`–`SEC-009`, `MISC-002` | Scans `.env`, `.yaml`, `.json` for secrets and unencrypted URLs. |
| 15 | **Web Framework Debug Mode** | **Implemented** | `SAST-007` | Flags `app.run(debug=True)` in Flask and related frameworks. |
| 16 | **Insecure File Permissions** | **Partially Implemented** | Recipe validation | Enforced within AI Security Engineer's own remediation; static audit for user code `os.chmod(..., 0o777)` planned. |
| 17 | **Insecure CORS Configuration** | **Implemented** | `MISC-005` | Static detection of `Access-Control-Allow-Origin: *` with credentials enabled in framework middlewares (OWASP ZAP-inspired). |
| 18 | **Missing Security Headers** | **Implemented** | `MISC-006` | Detection of missing CSP, HSTS, X-Frame-Options in web configurations (OWASP ZAP-inspired). |
| 19 | **Broken Authentication** | **Manual Review Required** | Heuristic hints | Weak password hashing (`hashlib.md5`) is flagged, but authentication flows require human review. |
| 20 | **Insecure Direct Object References (BOLA/IDOR)** | **Implemented** | `SAST-011` | Flags endpoints fetching database records by ID parameter without ownership verification against authenticated user session. Complex multi-tenant business logic requires manual review. |
| 21 | **Security Misconfiguration & Privacy** | **Implemented** | `MISC-001`–`MISC-006` | Container root execution, cleartext HTTP, unmasked session replay PII tracking (`MISC-003` - DPDP), missing minor age consent gates (`MISC-004` - DPDP §9), wildcard CORS with credentials, and disabled baseline security headers. |
| 22 | **Cross-Site Request Forgery (CSRF)** | **Implemented** | `SAST-013` | Audits session cookie flags for missing `SameSite=Strict/Lax`, `HttpOnly`, and `Secure` attributes. |
| 23 | **XML External Entity (XXE)** | **Planned** | Planned for v0.2 | Detection of insecure XML parsers (`lxml`, `xml.etree` with external entity resolution enabled). |
| 24 | **Broken Access Control** | **Manual Review Required** | N/A | Static tools cannot determine whether a user role should have access to an administrative endpoint. |
| 25 | **Insufficient Logging & Monitoring** | **Manual Review Required** | N/A | Requires human evaluation of operational alerting and compliance requirements. |
| 26 | **Cryptographic Failures** | **Partially Implemented** | `SAST-006` | MD5/SHA1 flagged. ECB mode detection and static IV reuse planned. |
| 27 | **Software & Data Integrity** | **Planned** | Planned for v0.2.0 | Cryptographic package integrity verification (npm sha512 / wheel hashes) and signature checking. |
| 28 | **Server-Side Template Injection** | **Partially Implemented** | `SCA-CVE-2024-22195` (Jinja2) | Covered via curated offline SCA dependency advisory only. Dedicated AST visitor for `render_template_string` planned for v0.2.0. |
| 29 | **Business Logic Vulnerabilities** | **Not Supported** | N/A | Flaws in financial calculation, discount stacking, or transaction workflows cannot be detected statically. |
| 30 | **Race Conditions (TOCTOU in App)** | **Not Supported** | N/A | Requires runtime thread scheduling or concolic execution engines. (Note: AI Security Engineer's *own* remediation has TOCTOU protection). |
| 31 | **Mobile Security (Android & iOS)** | **Implemented** | `MOB-001`–`MOB-004` | Inspired by MobSF: Audits AndroidManifest.xml (debuggable, allowBackup, cleartext, exported components), iOS Info.plist (NSAllowsArbitraryLoads), and mobile WebViews. |

---

## 3. Supported Dependency Manifest Formats

| Format | Ecosystem | Parsing Engine | Advisory Matching Status |
| :--- | :--- | :--- | :--- |
| `requirements.txt` | Python / pip | Static regex & specifier parser | ✅ Active (Ranges, unpinned, exact) |
| `package-lock.json` (v2/v3) | Node.js / npm | Static JSON parser | ✅ Active (Exact version matching) |
| `poetry.lock` | Python / Poetry | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
| `Pipfile` / `Pipfile.lock` | Python / Pipenv | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
| `yarn.lock` | Node.js / Yarn | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
| `pnpm-lock.yaml` | Node.js / pnpm | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
| `Cargo.lock` / `Cargo.toml` | Rust / Cargo | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
| `go.mod` / `go.sum` | Go Modules | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
| `pom.xml` / `build.gradle` | Java / Maven & Gradle | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
| `Gemfile.lock` | Ruby / Bundler | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
| `composer.lock` | PHP / Composer | Detected | ℹ️ Reported as `SCA-UNSUPPORTED-MANIFEST` |
