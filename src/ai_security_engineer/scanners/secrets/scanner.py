"""
High-performance, local-first secrets and credential scanner.
"""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from ai_security_engineer.config import AISecurityEngineerConfig
from ai_security_engineer.core.engine import RuleDefinition
from ai_security_engineer.core.models import Category, Finding, Location
from ai_security_engineer.filesystem.secure_file import safe_open
from ai_security_engineer.scanners.base import BaseScanner
from ai_security_engineer.scanners.secrets.entropy import calculate_shannon_entropy
from ai_security_engineer.scanners.secrets.masker import mask_secret
from ai_security_engineer.scanners.secrets.patterns import SECRET_PATTERNS, is_false_positive

# Chunk size and overlap bounds for scanning giant / minified lines without ReDoS.
# The maximum length of any secret pattern supported by this scanner is bounded by
# JWT tokens (SEC-007) and connection URIs (SEC-009), which in practice do not
# exceed 2,500 characters. An overlap of 5,000 characters is double the maximum
# pattern span, guaranteeing that any secret crossing a chunk boundary is fully
# contained in at least one chunk without truncation.
CHUNK_SIZE = 50_000
CHUNK_OVERLAP = 5_000


def _generate_line_chunks(line: str, chunk_size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP):
    """
    Yields overlapping chunks of a giant line to prevent ReDoS while ensuring
    secrets spanning chunk boundaries are not missed.
    """
    total_len = len(line)
    if total_len <= chunk_size:
        yield line
        return

    step = chunk_size - overlap
    start = 0
    while start < total_len:
        end = min(start + chunk_size, total_len)
        yield line[start:end]
        if end >= total_len:
            break
        start += step


def _extract_snippet(line: str, secret_str: str, masked_str: str, max_context: int = 60) -> str:
    """
    Extract a concise, masked snippet for reports without blowing up on giant lines.
    """
    stripped_line = line.strip()
    if len(stripped_line) <= 200:
        return stripped_line.replace(secret_str, masked_str)

    idx = line.find(secret_str)
    if idx == -1:
        return masked_str

    start = max(0, idx - max_context)
    end = min(len(line), idx + len(secret_str) + max_context)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(line) else ""
    snippet_window = line[start:end].replace(secret_str, masked_str)
    return f"{prefix}{snippet_window}{suffix}".strip()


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
            with safe_open(file_path, "r", trusted_root=target_root, encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
        except (OSError, PermissionError):
            return findings

        for line_num, line in enumerate(lines, start=1):
            stripped_line = line.strip()
            if not stripped_line:
                continue

            # Track detected (rule_id, secret_str) for the current line to deduplicate
            # findings that appear in overlapping chunks.
            line_seen_findings = set()

            for chunk in _generate_line_chunks(line):
                for pattern_def in SECRET_PATTERNS:
                    matches = pattern_def.pattern.findall(chunk)
                    for match in matches:
                        secret_str = match if isinstance(match, str) else match[0]

                        dedup_key = (pattern_def.rule_id, secret_str)
                        if dedup_key in line_seen_findings:
                            continue

                        if is_false_positive(secret_str):
                            continue

                        if pattern_def.min_entropy > 0.0:
                            entropy = calculate_shannon_entropy(secret_str)
                            if entropy < pattern_def.min_entropy:
                                continue

                        line_seen_findings.add(dedup_key)

                        masked = mask_secret(secret_str)
                        snippet = _extract_snippet(line, secret_str, masked)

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
