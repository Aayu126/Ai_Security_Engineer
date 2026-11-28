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

FALSE_POSITIVE_HINTS = {
    "your-key-here", "<key>", "fake-key", "placeholder", "env_var",
}


def is_false_positive(secret: str) -> bool:
    """Filter out common placeholder or dummy secret patterns."""
    lower_val = secret.lower()
    for hint in FALSE_POSITIVE_HINTS:
        if hint in lower_val:
            return True
    # Filter repeated single characters (e.g. XXXXXXXXXXXX or 000000000000)
    if len(set(secret.replace("-", "").replace("_", ""))) <= 2:
        return True
    return False
