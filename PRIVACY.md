# 🛡️ AI Security Engineer Privacy & Data Protection Guarantee

AI Security Engineer was created with a fundamental commitment: **your code, credentials, and scan results belong exclusively to you.**

---

## 1. Zero Telemetry Policy

- **No Analytics:** AI Security Engineer contains zero telemetry, zero analytics trackers, and zero crash-reporting pings.
- **No Phone-Homes:** Running `ai-security-engineer scan`, `ai-security-engineer doctor`, or `ai-security-engineer detect` initiates zero outbound internet connections.
- **Local-First Operation:** All scanning engines (Secrets, SAST, SCA, Tech Detection, and Remediation) execute 100% locally using bundled offline algorithms and static advisory records.

---

## 2. Handling of Sensitive Secrets

When AI Security Engineer scans source code and discovers hardcoded credentials (such as AWS keys, GitHub tokens, Slack webhooks, or private keys):

1. **Deterministic Masking:** The raw secret value is masked (`AKIA************`) immediately upon detection.
2. **Plaintext Protection:** Raw secrets are **never** displayed on the terminal, stored in plaintext report artifacts, or preserved in `.ai_security_engineer.bak` logs.
3. **Multiline Key Sanitization:** Multiline PEM private keys (`-----BEGIN ... PRIVATE KEY-----`) have their entire body redacted (`[REDACTED PRIVATE KEY]`) prior to snippet assembly.

---

## 3. Optional Local AI Explanations & Network Isolation

AI Security Engineer provides an optional vulnerability explanation feature powered by local large language models (e.g. Ollama):

1. **Explicit Consent Required:** AI assistance is completely disabled by default. It is activated **only** when the user explicitly passes the `--ai` flag.
2. **Local Loopback Only:** AI Security Engineer refuses connections to external cloud APIs or third-party inference endpoints. It only connects to local loopback sockets (`127.0.0.1` or `::1`).
3. **Secret Redaction Prior to Inference:** Before any code snippet or vulnerability summary is sent to the local model, it is scrubbed for all known secret patterns. Raw credentials never enter the LLM context.
4. **SSRF, Proxy Interception, & DNS Rebinding Elimination:**
   - Hostname resolution validates that all returned IP addresses are strictly loopback (`ip.is_loopback`).
   - Ambient system proxies (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are disabled via `ProxyHandler({})` to prevent traffic interception.
   - Cloud metadata services (`169.254.169.254`, `fd00:ec2::254`) and private LANs are blocked.
   - HTTP redirects are blocked via `NoRedirectHandler`.
   - The connection is pinned directly to `127.0.0.1` (or `[::1]`) at request time to prevent DNS rebinding attacks.
5. **Offline Fallback:** If the local model is offline, unreachable, or times out, AI Security Engineer falls back instantly to deterministic, offline explanation templates.

---

## 4. Remediation & Backup Privacy

When using `ai-security-engineer fix`:
- Before modifying any file, an exact copy is written to `.ai_security_engineer.bak` inside the same directory.
- Backups remain purely local on your disk.
- You can inspect or delete `.ai_security_engineer.bak` files at any time.
