"""
Privacy-first, optional AI explanation generator for security findings.

Guarantees:
1. Works 100% offline without any API key or external service by default.
2. Sanitizes and masks secrets before any prompt formatting.
3. Defends against indirect prompt injection by isolating untrusted code in strict delimiters.
4. Uses local-first Ollama endpoint (http://localhost:11434) when enabled.
5. Fails safe: gracefully falls back to deterministic explanations on connection error or timeout.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
import socket
from typing import Optional, Set
import urllib.error
import urllib.parse
import urllib.request

from ai_security_engineer.core.models import Finding
from ai_security_engineer.scanners.secrets.masker import mask_secret
from ai_security_engineer.scanners.secrets.patterns import SECRET_PATTERNS

DETERMINISTIC_EXPLANATIONS = {
    "SAST-001": (
        "Command Injection (CWE-78): Passing 'shell=True' invokes the system command interpreter (/bin/sh or cmd.exe). "
        "If any part of the command string includes untrusted user input, an attacker can append command delimiters "
        "(e.g., ';', '&', '|') to execute arbitrary shell commands with the privileges of the Python process. "
        "Fix: Pass arguments as a structured list with shell=False."
    ),
    "SAST-002": (
        "Command Injection Risk (CWE-78): 'os.system()' and 'os.popen()' delegate command strings directly to the shell. "
        "There is no argument isolation, making it easy for input containing shell metacharacters to execute unauthorized commands. "
        "Fix: Use 'subprocess.run([binary, arg1, arg2], shell=False, check=True)' instead."
    ),
    "SAST-003": (
        "Insecure Deserialization (CWE-502): Python's 'pickle' module is inherently unsafe for untrusted input. "
        "The pickle stream can define a '__reduce__' method that instructs Python to execute arbitrary callables "
        "upon unpickling. "
        "Fix: Use structured serialization formats like JSON, Protobuf, or MsgPack."
    ),
    "SAST-004": (
        "Insecure YAML Loading (CWE-502): The default 'yaml.load()' in PyYAML allows arbitrary Python object deserialization "
        "via tags like '!!python/object/apply'. Attackers can craft payloads that trigger arbitrary code execution. "
        "Fix: Always use 'yaml.safe_load(f)' or pass 'Loader=yaml.SafeLoader'."
    ),
    "SAST-005": (
        "Dangerous Code Execution (CWE-95): 'eval()' and 'exec()' dynamically parse and execute Python code strings at runtime. "
        "If any untrusted input reaches these functions, it provides attackers full arbitrary Python code execution. "
        "Fix: Use 'ast.literal_eval()' for evaluating literal structures safely, or redesign using explicit dispatch tables."
    ),
    "SAST-006": (
        "Weak Cryptographic Hash (CWE-328): MD5 and SHA-1 have known collision vulnerabilities where two distinct inputs "
        "produce the same hash digest. They should never be used for password hashing, digital signatures, or integrity checks. "
        "Fix: Use 'hashlib.sha256()' or modern password hashing algorithms like Argon2 or bcrypt."
    ),
    "SAST-007": (
        "Debug Mode in Web Application (CWE-489): Enabling debug mode in frameworks like Flask or Django exposes interactive "
        "debug consoles and detailed stack traces revealing internal file paths and environment variables. "
        "The Werkzeug interactive debugger allows arbitrary code execution via its PIN prompt. "
        "Fix: Ensure debug=False in production environments."
    ),
    "SAST-008": (
        "Disabled SSL Verification (CWE-295): Setting 'verify=False' disables TLS certificate validation. "
        "This allows any active network attacker (e.g. on public Wi-Fi or compromised router) to intercept and tamper with "
        "all HTTP requests and responses via Man-in-the-Middle (MitM) attacks. "
        "Fix: Remove 'verify=False' and ensure valid CA certificates are configured."
    ),
    "SAST-009": (
        "Missing API Rate Limiting (CWE-770): Sensitive routes handling authentication, payments, or state mutations "
        "without rate limiting leave the application vulnerable to credential stuffing, automated bots, and Denial-of-Service. "
        "Fix: Decorate sensitive endpoints with '@limiter.limit(\"5/minute\")' or configure API gateway rate limiting."
    ),
    "SAST-010": (
        "Missing File Upload Size Limit (CWE-400): File upload endpoints that do not enforce a maximum payload limit "
        "allow attackers to upload huge multi-gigabyte files, exhausting server memory, disk storage, and causing crashes. "
        "Fix: Enforce strict file size checks before reading buffers or set 'MAX_CONTENT_LENGTH' in framework configuration."
    ),
    "SAST-011": (
        "Broken Object Level Authorization / IDOR (CWE-639): Querying records by ID without checking whether the "
        "authenticated user owns or is authorized to view that object allows attackers to manipulate IDs in URLs and "
        "access other users' sensitive private data. "
        "Fix: Validate that the requested resource belongs to 'current_user.id' or enforce strict ownership filters."
    ),
    "SAST-012": (
        "Verbose Error or Traceback Leakage (CWE-209): Returning raw exception messages ('str(e)') or stack traces "
        "to API clients exposes database schema details, file system paths, SQL queries, and internal architecture. "
        "Fix: Log exceptions to internal private logging systems and return clean, generic sanitized error messages to users."
    ),
    "SEC-001": (
        "Hardcoded AWS Access Key (CWE-798): Hardcoded credentials in source code can easily be committed to version control, "
        "leaked in logs, or inspected by unauthorized team members. Attackers scanning public repositories can steal "
        "the key within seconds. "
        "Fix: Store credentials in environment variables or use IAM Roles and AWS Secrets Manager."
    ),
    "SEC-009": (
        "Exposed Database URI or Supabase Service Role Key (CWE-798): Hardcoding database connection URIs or Supabase "
        "'service_role' admin keys gives anyone with code access complete control to bypass Row Level Security and "
        "read or delete all customer data, triggering catastrophic data breaches and heavy regulatory fines. "
        "Fix: Store database credentials and service_role secrets in secure backend environment variables only."
    ),
    "MISC-001": (
        "Container Running as Root (CWE-250): When a container runs without a 'USER' instruction, processes execute as "
        "root inside the container. If a container breakout vulnerability occurs, the attacker immediately gains root "
        "access to the host. "
        "Fix: Add 'USER appuser' with a non-privileged UID before the ENTRYPOINT/CMD instruction."
    ),
    "MISC-002": (
        "Cleartext HTTP Transmission (CWE-319): Unencrypted HTTP links allow network adversaries to eavesdrop on "
        "transmitted credentials, cookies, and data or inject malicious responses via MitM attacks. "
        "Fix: Replace 'http://' with encrypted 'https://' URLs."
    ),
    "MISC-003": (
        "Session Replay PII Recording Risk (CWE-359): Session replay tools (Hotjar, PostHog, Clarity) record user interactions. "
        "Without strict input masking, passwords, OTPs, and sensitive personal data are transmitted to analytics servers, "
        "violating privacy laws like the DPDP Act 2023 with severe financial penalties. "
        "Fix: Configure 'maskAllInputs: true' or add privacy masking attributes to sensitive form inputs."
    ),
    "MISC-004": (
        "Missing Minor Age Verification Gate (CWE-284): Under the Digital Personal Data Protection (DPDP) Act 2023 "
        "Section 9, platforms onboarding users under 18 must verify age and obtain verifiable parental consent. "
        "Registering users without an age gate exposes startups to regulatory fines up to ₹200 Crores. "
        "Fix: Add age verification and parental consent gates to user registration flows."
    ),
    "MOB-001": (
        "Insecure Android Manifest Configuration (CWE-215, CWE-319): Enabling 'android:debuggable=\"true\"' allows ADB debugger "
        "attachment and live memory extraction. 'android:allowBackup=\"true\"' permits full extraction of private databases and "
        "shared preferences via 'adb backup'. Cleartext traffic permits network interception. "
        "Fix: Set android:debuggable=\"false\", restrict android:allowBackup=\"false\", and enforce HTTPS."
    ),
    "MOB-002": (
        "Exported Android Component Without Permissions (CWE-926): Activities, services, or receivers exported to external "
        "applications without permission checks enable Intent Injection and unauthorized functionality execution by malicious apps. "
        "Fix: Set android:exported=\"false\" for internal components, or declare signature-level permissions."
    ),
    "MOB-003": (
        "iOS App Transport Security Bypass (CWE-319): Setting 'NSAllowsArbitraryLoads: true' in Info.plist completely disables "
        "Apple's App Transport Security (ATS) baseline encryption, allowing unencrypted HTTP connections that expose data to MITM attacks. "
        "Fix: Remove NSAllowsArbitraryLoads and use HTTPS for all network endpoints."
    ),
    "MOB-004": (
        "Insecure Mobile WebView File Access (CWE-749): Enabling universal or file-based access permissions in WebViews "
        "allows malicious web pages loaded in the view to read private local app storage and exfiltrate user files. "
        "Fix: Disable setAllowUniversalAccessFromFileURLs and setAllowFileAccess."
    ),
    "SAST-013": (
        "Insecure Session Cookie Flags (CWE-1004, CWE-614, CWE-1275): Cookies without 'httponly=True' can be read by JavaScript "
        "during XSS attacks. Cookies without 'secure=True' are transmitted over cleartext HTTP. Missing 'samesite' exposes users to CSRF. "
        "Fix: Always configure 'httponly=True, secure=True, samesite=\"Lax\"' in response.set_cookie()."
    ),
    "SAST-014": (
        "SQL Injection (CWE-89): Concatenating or interpolating variables directly into SQL queries allows attackers to inject "
        "arbitrary SQL syntax, bypass authentication, and exfiltrate or delete entire databases. "
        "Fix: Always use parameterized queries (e.g. cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,)))."
    ),
    "SAST-015": (
        "Path Traversal (CWE-22): Passing unvalidated user paths directly to filesystem operations allows attackers to use "
        "dot-dot-slash ('../') sequences to escape the web root and read or overwrite arbitrary operating system files. "
        "Fix: Resolve the path with Path(target).resolve() and verify it starts with the authorized base directory."
    ),
    "SAST-016": (
        "Cross-Site Scripting / XSS (CWE-79): Passing unescaped dynamic strings into HTML rendering sinks like render_template_string "
        "or Markup allows attackers to inject malicious HTML and JavaScript that runs in victims' browsers. "
        "Fix: Use static template files with Jinja auto-escaping or sanitize strings with html.escape()."
    ),
    "MISC-005": (
        "Insecure Wildcard CORS with Credentials (CWE-942): Allowing wildcard origin ('*') while simultaneously allowing "
        "credentials enables arbitrary third-party websites visited by your users to make authenticated cross-origin requests and read private responses. "
        "Fix: Explicitly whitelist specific trusted frontend domains rather than using wildcard '*'."
    ),
    "MISC-006": (
        "Missing Web Defense-in-Depth Security Headers (CWE-693): Disabling HSTS, nosniff, or anti-clickjacking headers leaves "
        "users vulnerable to SSL stripping, MIME sniffing attacks, and UI redress / clickjacking. "
        "Fix: Enable SECURE_HSTS_SECONDS > 0, SECURE_CONTENT_TYPE_NOSNIFF = True, and X-Frame-Options: DENY in settings."
    ),
}


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    Disable HTTP redirects to prevent redirect-based SSRF attacks (KAV-SEC-05).
    """
    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(req.full_url, code, "HTTP redirects are blocked for AI security.", headers, fp)
    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class AIExplainer:
    """
    Manages deterministic and optional local LLM-assisted explanations.
    """

    @classmethod
    def redact_secrets_from_text(cls, text: str) -> str:
        """
        Scan and mask credentials or secret tokens found in text (KAV-SEC-06).
        Also redacts multiline private keys and sensitive PEM blocks.
        """
        if not text:
            return ""
        sanitized = text

        # 1. Redact multiline PEM private key blocks (RSA, EC, DSA, OPENSSH, PGP, PKCS#8)
        pem_key_pattern = re.compile(
            r"-----BEGIN (?:[A-Z0-9_\- ]+)?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9_\- ]+)?PRIVATE KEY-----",
            re.MULTILINE,
        )
        sanitized = pem_key_pattern.sub("[REDACTED PRIVATE KEY]", sanitized)

        # 2. Redact standard single-line secrets and tokens via pattern catalog
        for pattern_def in SECRET_PATTERNS:
            matches = pattern_def.pattern.findall(sanitized)
            for match in matches:
                secret_str = match if isinstance(match, str) else match[0]
                masked = mask_secret(secret_str)
                sanitized = sanitized.replace(secret_str, masked)
        return sanitized

    @classmethod
    def sanitize_context(cls, snippet: str, max_chars: int = 500) -> str:
        """
        Sanitize, mask secrets, and truncate source snippet to prevent prompt injection,
        secret leakage, and token overflow.
        """
        if not snippet:
            return ""
        # 1. Redact any embedded secrets from the code snippet
        redacted = cls.redact_secrets_from_text(snippet)
        # 2. Truncate
        truncated = redacted[:max_chars]
        # 3. Neutralize markdown and prompt delimiters
        sanitized = truncated.replace("```", "'''").replace("'''", "'")
        return sanitized

    @classmethod
    def validate_endpoint(cls, endpoint: str) -> str:
        """
        Strictly validate that the endpoint is an authorized local loopback service (KAV-SEC-05).
        Guarantees protection against SSRF, cloud metadata exfiltration, and LAN probing.
        """
        parsed = urllib.parse.urlparse(endpoint)

        # 1. Credentials in URL check
        if parsed.username or parsed.password:
            raise ValueError("Endpoint URL cannot contain embedded user credentials.")

        # 2. Protocol scheme validation
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ValueError(f"Invalid URL scheme '{parsed.scheme}'. Only local HTTP/HTTPS is permitted for Ollama.")

        hostname = parsed.hostname
        if not hostname:
            raise ValueError("Invalid endpoint: missing hostname.")

        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)

        # 3. Block well-known infrastructure and service ports
        BLOCKED_PORTS = {20, 21, 22, 23, 25, 53, 69, 110, 143, 3306, 5432, 6379, 11211, 27017}
        if port in BLOCKED_PORTS:
            raise ValueError(f"Endpoint port {port} is a restricted service port.")

        # 4. DNS resolution & IP validation
        try:
            addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
        except socket.gaierror as e:
            raise ValueError(f"Could not resolve hostname '{hostname}': {e}")

        if not addr_info:
            raise ValueError(f"No IP addresses resolved for hostname '{hostname}'.")

        for family, socktype, proto, canonname, sockaddr in addr_info:
            ip_str = sockaddr[0]
            try:
                ip = ipaddress.ip_address(ip_str)
            except ValueError:
                raise ValueError(f"Invalid IP address resolved: {ip_str}")

            # Reject cloud metadata and link-local addresses
            if ip.is_link_local or str(ip).startswith("169.254.") or str(ip).startswith("fd00:ec2::"):
                raise ValueError(f"SSRF Protection: Link-local or cloud metadata address '{ip_str}' is forbidden.")

            # Enforce loopback strictly (127.0.0.0/8 or ::1)
            if not ip.is_loopback:
                raise ValueError(
                    f"SSRF Protection: Endpoint resolved to non-loopback IP '{ip_str}'. "
                    f"Only local loopback addresses (127.0.0.0/8 or ::1) are permitted for Ollama."
                )

        return f"{parsed.scheme.lower()}://{hostname}:{port}"

    @classmethod
    def explain(
        cls,
        finding: Finding,
        enable_ai: bool = False,
        endpoint: str = "http://localhost:11434",
        model: str = "llama3.2",
        timeout: float = 3.0,
    ) -> str:
        """
        Generate explanation for a finding.
        Falls back to curated deterministic explanation if AI is disabled or unreachable.
        """
        deterministic_text = DETERMINISTIC_EXPLANATIONS.get(
            finding.rule_id,
            f"Vulnerability: {finding.title} ({finding.cwe}). {finding.description}"
        )

        if not enable_ai:
            return deterministic_text

        # 1. SSRF & Endpoint Validation
        try:
            validated_base = cls.validate_endpoint(endpoint)
        except ValueError:
            # Block request immediately and fall back safely to deterministic offline text
            return deterministic_text

        # 2. Secret Redaction across all prompt components (KAV-SEC-06)
        sanitized_snippet = cls.sanitize_context(finding.location.snippet)
        safe_title = cls.redact_secrets_from_text(finding.title)
        safe_desc = cls.redact_secrets_from_text(finding.description)

        prompt = (
            f"You are a defensive application security auditor. Explain this vulnerability in 2-3 concise paragraphs, "
            f"its real-world security impact, and the recommended remediation:\n\n"
            f"Rule ID: {finding.rule_id}\n"
            f"Title: {safe_title}\n"
            f"CWE: {finding.cwe}\n"
            f"Code snippet:\n```\n{sanitized_snippet}\n```\n"
        )

        try:
            req_data = json.dumps({
                "model": model,
                "prompt": prompt,
                "stream": False,
            }).encode("utf-8")

            url = f"{validated_base.rstrip('/')}/api/generate"
            # Loopback Pinning: mitigate DNS rebinding by connecting directly to resolved loopback IP
            parsed_val = urllib.parse.urlparse(validated_base)
            pinned_ip = "127.0.0.1" if parsed_val.hostname not in {"::1", "[::1]"} else "[::1]"
            pinned_url = f"{parsed_val.scheme}://{pinned_ip}:{parsed_val.port or 11434}/api/generate"

            headers = {
                "Content-Type": "application/json",
                "Host": f"{parsed_val.hostname}:{parsed_val.port or 11434}",
            }
            req = urllib.request.Request(
                pinned_url,
                data=req_data,
                headers=headers,
                method="POST",
            )
            # NEW-02: Use ProxyHandler({}) to bypass ambient HTTP_PROXY/HTTPS_PROXY/ALL_PROXY,
            # and NoRedirectHandler to eliminate redirect-based SSRF
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirectHandler)
            with opener.open(req, timeout=timeout) as resp:
                if resp.status == 200:
                    result = json.loads(resp.read().decode("utf-8"))
                    response_text = result.get("response", "").strip()
                    if response_text:
                        return response_text
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
            # Graceful fallback: local LLM offline or unreachable
            pass

        return deterministic_text
