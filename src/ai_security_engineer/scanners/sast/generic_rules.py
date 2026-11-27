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
]
