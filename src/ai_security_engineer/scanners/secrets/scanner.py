"""
High-performance, local-first secrets and credential scanner.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from ai_security_engineer.config import AISecurityEngineerConfig
from ai_security_engineer.core.engine import RuleDefinition
from ai_security_engineer.core.models import Category, Finding, Location
from ai_security_engineer.scanners.base import BaseScanner
from ai_security_engineer.scanners.secrets.entropy import calculate_shannon_entropy
from ai_security_engineer.scanners.secrets.masker import mask_secret
from ai_security_engineer.scanners.secrets.patterns import SECRET_PATTERNS, is_false_positive


class SecretsScanner(BaseScanner):
    """
    Scans files for hardcoded secrets, tokens, and private keys.
    """

    @property
    def name(self) -> str:
        return "Secrets Scanner"

    @property
    def category(self) -> Category:
        return Category.SECRETS

    def get_rules(self) -> List[RuleDefinition]:
        return [
            RuleDefinition(
                rule_id=p.rule_id,
                category=Category.SECRETS,
                severity=p.severity,
                title=p.title,
                description=p.description,
                cwe="CWE-798",
            )
            for p in SECRET_PATTERNS
        ]

    def scan_file(self, file_path: Path, target_root: Path) -> List[Finding]:
        findings: List[Finding] = []

        # Avoid scanning lockfiles for generic secrets to avoid false positives on hashes
        if file_path.name in {"package-lock.json", "poetry.lock", "Cargo.lock"}:
            return findings

        try:
            rel_path = file_path.relative_to(target_root)
        except ValueError:
            rel_path = file_path

        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except (OSError, PermissionError):
            return findings

        for line_num, line in enumerate(lines, start=1):
            stripped_line = line.strip()
            if not stripped_line:
                continue

            for pattern_def in SECRET_PATTERNS:
                matches = pattern_def.pattern.findall(line)
                for match in matches:
                    secret_str = match if isinstance(match, str) else match[0]

                    if is_false_positive(secret_str):
                        continue

                    if pattern_def.min_entropy > 0.0:
                        entropy = calculate_shannon_entropy(secret_str)
                        if entropy < pattern_def.min_entropy:
                            continue

                    masked = mask_secret(secret_str)
                    snippet = stripped_line.replace(secret_str, masked)

                    finding = Finding(
                        rule_id=pattern_def.rule_id,
                        title=pattern_def.title,
                        description=f"{pattern_def.description} (Masked: {masked})",
                        severity=pattern_def.severity,
                        confidence=pattern_def.confidence,
                        category=Category.SECRETS,
                        location=Location(
                            file_path=str(rel_path).replace("\\", "/"),
                            line_start=line_num,
                            snippet=snippet,
                        ),
                        cwe="CWE-798",
                        masked_value=masked,
                    )
                    findings.append(finding)

        return findings
