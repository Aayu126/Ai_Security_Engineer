"""
Curated high-accuracy regular expression patterns for credential and secret detection.
"""

from dataclasses import dataclass
import re
from typing import List, Pattern

from ai_security_engineer.core.models import Confidence, Severity


@dataclass
class SecretPattern:
    rule_id: str
    title: str
    description: str
    pattern: Pattern
    severity: Severity
    confidence: Confidence
    min_entropy: float = 0.0


# Curated secret signatures
SECRET_PATTERNS: List[SecretPattern] = [
    SecretPattern(
        rule_id="SEC-001",
        title="AWS Access Key ID Exposed",
        description="Identified hardcoded AWS Access Key ID (AKIA format).",
        pattern=re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        rule_id="SEC-002",
        title="AWS Secret Access Key Exposed",
        description="Identified prospective AWS 40-character secret key.",
        pattern=re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        min_entropy=4.0,
    ),
    SecretPattern(
        rule_id="SEC-003",
        title="GitHub Personal Access Token",
        description="Identified exposed GitHub authentication token.",
        pattern=re.compile(r"\b(ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82})\b"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        rule_id="SEC-004",
        title="Slack Token or Webhook URL",
        description="Identified exposed Slack bot token or incoming webhook URL.",
        pattern=re.compile(r"\b(xoxb-[0-9]{11,13}-[0-9]{11,13}-[a-zA-Z0-9]{24}|https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9a-zA-Z]+)\b"),
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        rule_id="SEC-005",
        title="Private Cryptographic Key",
        description="Found embedded private encryption or authentication key.",
        pattern=re.compile(r"-----BEGIN (?:(?:RSA|OPENSSH|DSA|EC|PGP|ENCRYPTED)\s+)?PRIVATE KEY-----"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        rule_id="SEC-006",
        title="OpenAI API Key",
        description="Found hardcoded OpenAI API authentication secret key.",
        pattern=re.compile(r"\b(sk-[a-zA-Z0-9]{32,64}|sk-proj-[a-zA-Z0-9_-]{80,120})\b"),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
    ),
    SecretPattern(
        rule_id="SEC-007",
        title="JSON Web Token (JWT)",
        description="Exposed JWT token found in source code or configuration.",
        pattern=re.compile(r"\b(eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b"),
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        min_entropy=3.8,
    ),
    SecretPattern(
        rule_id="SEC-008",
        title="Generic High-Entropy API Key / Secret",
        description="Found generic high-entropy secret assignment.",
        pattern=re.compile(r"(?i)(?:api_key|secret_key|auth_token|client_secret)\s*[:=]\s*['\"]([a-zA-Z0-9_\-]{24,})['\"]"),
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        min_entropy=4.2,
    ),
    SecretPattern(
        rule_id="SEC-009",
        title="Exposed Database Connection URI or Supabase Service Role Key",
        description="Found hardcoded database connection URI with credentials or Supabase service_role admin secret key.",
        pattern=re.compile(
            r"(\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis)://[^\s:'\"]+:[^\s@'\"]+@[^\s/'\"]+/[^\s'\"?#]+"
            r"|\bsbp_[a-zA-Z0-9]{32,48}\b"
            r"|(?:supabase_service_role|service_role_key|supabase_service_key)\s*[:=]\s*['\"][a-zA-Z0-9_\-\.]{30,}['\"])",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        min_entropy=0.0,
    ),
]

# Multi-word explicit placeholder tokens and template phrases that should never appear in authentic credentials
EXPLICIT_PLACEHOLDER_PHRASES = {
    "your-key-here",
    "your_api_key_here",
    "your_secret_key_here",
    "your-api-key-here",
    "your-secret-key-here",
    "your_token_here",
    "your-token-here",
    "your_password_here",
    "your-password-here",
    "insert-key-here",
    "insert_key_here",
    "insert_token_here",
    "insert-token-here",
    "dummy_secret",
    "dummy_key",
    "dummy_secret_key",
    "example_key",
    "sample_key",
    "fake-key",
    "fake_key",
    "xxxx-xxxx",
    "<key>",
    "<token>",
    "<password>",
    "<api_key>",
    "<secret>",
}

# Standalone dummy/placeholder tokens that indicate synthetic values ONLY when the
# extracted credential value itself is this placeholder. They must NOT suppress
# findings when occurring as a component of a real secret or connection URI
# (e.g. password 'changeme' in a live database URI must be detected).
STANDALONE_PLACEHOLDER_VALUES = {
    "changeme",
    "placeholder",
    "env_var",
    "dummy",
    "example",
    "sample",
    "todo",
    "xxxx",
    "xxxxxx",
}

# Retained for backward-compatibility with existing references
FALSE_POSITIVE_HINTS = EXPLICIT_PLACEHOLDER_PHRASES | STANDALONE_PLACEHOLDER_VALUES


def is_false_positive(secret: str) -> bool:
    """
    Filter out synthetic placeholder or dummy secret patterns without suppressing real credentials.
    
    1. Does not suppress a finding merely because a word like 'changeme' or 'example'
       occurs as a substring of a larger credential or connection URI.
    2. Suppresses explicit template phrases (e.g. 'your_api_key_here', 'dummy_secret').
    3. Suppresses standalone placeholders when the extracted value itself is the placeholder.
    4. Suppresses low-entropy repeated character sets.
    """
    lower_val = secret.lower()
    clean_val = lower_val.strip("\"'<>{}[]() \t\r\n")

    # 1. Exact match against standalone placeholder tokens
    if clean_val in STANDALONE_PLACEHOLDER_VALUES:
        return True

    # 2. Check for explicit multi-word placeholder phrases
    for phrase in EXPLICIT_PLACEHOLDER_PHRASES:
        if phrase in lower_val:
            return True

    # 3. Filter repeated single characters or pairs (e.g. XXXXXXXXXXXX or 000000000000 or abababababab)
    clean = re.sub(r"[-_:\s/.]", "", secret)
    if len(clean) > 0 and len(set(clean)) <= 2:
        return True

    return False
