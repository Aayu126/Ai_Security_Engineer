"""
Generic static pattern rules for multi-language files, Dockerfiles, and configuration security.
"""

from __future__ import annotations

import re
from typing import List

from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    RemediationRecipe,
    Severity,
)

GENERIC_RULES = [
    {
        "rule_id": "MISC-001",
        "title": "Dockerfile Running Container as Root",
        "description": "Dockerfile does not specify a non-root USER instruction, defaulting to root inside the container.",
        "pattern": re.compile(r"^FROM\s+"),
        "negative_pattern": re.compile(r"^USER\s+"),
        "severity": Severity.MEDIUM,
        "confidence": Confidence.MEDIUM,
        "category": Category.MISCONFIG,
        "cwe": "CWE-250",
        "applies_to": {"dockerfile"},
    },
    {
        "rule_id": "MISC-002",
        "title": "Cleartext HTTP URL in Configuration",
        "description": "Insecure HTTP URL found in configuration or code. Sensitive data can be intercepted.",
        "pattern": re.compile(r"http://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|schemas?\.[\w\.]+))[\w\.\-]+"),
        "severity": Severity.LOW,
        "confidence": Confidence.MEDIUM,
        "category": Category.MISCONFIG,
        "cwe": "CWE-319",
        "applies_to": {"config", "code"},
    },
    {
        "rule_id": "MISC-003",
        "title": "Session Replay Tool Recording Sensitive Inputs (PII Leakage Risk)",
        "description": "Session replay script (Hotjar/PostHog/Clarity) included without strict input and keystroke masking, exposing passwords and personal data in violation of DPDP Act.",
        "pattern": re.compile(r"(?i)(?:https?://(?:static\.hotjar\.com|clarity\.ms/tag|app\.posthog\.com|cdn\.heapanalytics\.com)|posthog\.init\([^)]*(?:mask_all_text\s*:\s*false|mask_all_element_attributes\s*:\s*false))"),
        "severity": Severity.HIGH,
        "confidence": Confidence.HIGH,
        "category": Category.MISCONFIG,
        "cwe": "CWE-359",
        "applies_to": {"config", "code", "template"},
    },
    {
        "rule_id": "MISC-005",
        "title": "Insecure Wildcard CORS Configuration with Credentials Allowed",
        "description": "CORS configuration pairs wildcard origin ('*') with credentials allowed, exposing sensitive authenticated user data to arbitrary third-party origins.",
        "pattern": re.compile(r"(?is)(?:allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\].*?allow_credentials\s*=\s*True|allow_credentials\s*=\s*True.*?allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|Access-Control-Allow-Origin:\s*\*.*?Access-Control-Allow-Credentials:\s*true)"),
        "severity": Severity.HIGH,
        "confidence": Confidence.HIGH,
        "category": Category.MISCONFIG,
        "cwe": "CWE-942",
        "applies_to": {"config", "code"},
    },
    {
        "rule_id": "MISC-006",
        "title": "Disabled or Missing Baseline Web Security Headers (HSTS/nosniff/X-Frame)",
        "description": "Web framework configuration explicitly disables HSTS, nosniff, or anti-clickjacking protection.",
        "pattern": re.compile(r"(?i)(?:SECURE_HSTS_SECONDS\s*=\s*0|SECURE_CONTENT_TYPE_NOSNIFF\s*=\s*False|SECURE_BROWSER_XSS_FILTER\s*=\s*False|X_FRAME_OPTIONS\s*=\s*['\"]ALLOWALL['\"])"),
        "severity": Severity.MEDIUM,
        "confidence": Confidence.HIGH,
        "category": Category.MISCONFIG,
        "cwe": "CWE-693",
        "applies_to": {"config", "code"},
    },
]
