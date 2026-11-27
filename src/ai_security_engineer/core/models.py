"""
Core domain models and schema definitions for AI Security Engineer.
"""

from __future__ import annotations

import enum
import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any, Dict, List, Optional


class Severity(str, enum.Enum):
    """Vulnerability severity levels matching CVSS / SARIF standards."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """Numerical rank for sorting (higher = more severe)."""
        ranks = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return ranks.get(self, 0)

    def __lt__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.rank < other.rank
        return NotImplemented

    def __le__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.rank <= other.rank
        return NotImplemented

    def __gt__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.rank > other.rank
        return NotImplemented

    def __ge__(self, other: Any) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented


class Confidence(str, enum.Enum):
    """Confidence level of finding detection."""
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Category(str, enum.Enum):
    """Audit category."""
    SECRETS = "SECRETS"
    SAST = "SAST"
    SCA = "SCA"
    MISCONFIG = "MISCONFIG"


@dataclass
class Location:
    """Precise source code location of a finding."""
    file_path: str
    line_start: int
    line_end: int = 0
    col_start: int = 0
    col_end: int = 0
    snippet: str = ""

    def __post_init__(self) -> None:
        if self.line_end <= 0:
            self.line_end = self.line_start


@dataclass
class RemediationRecipe:
    """Approval-based remediation proposal."""
    recipe_id: str
    title: str
    description: str
    replacement_code: str = ""
    target_line_start: int = 0
    target_line_end: int = 0
    can_auto_fix: bool = True


@dataclass
class Finding:
    """Normalized security finding produced by any scanner."""
    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    category: Category
    location: Location
    cwe: str = ""
    remediation: Optional[RemediationRecipe] = None
    masked_value: str = ""
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            # Deterministic fingerprint based on rule, file path, line start, and title
            key = f"{self.rule_id}:{self.location.file_path}:{self.location.line_start}:{self.title}"
            self.id = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to standard dictionary representation."""
        data = asdict(self)
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        data["category"] = self.category.value
        return data


@dataclass
class ScanStats:
    """Aggregate statistics for an audit run."""
    files_scanned: int = 0
    files_skipped: int = 0
    duration_seconds: float = 0.0
    total_findings: int = 0
    severity_counts: Dict[str, int] = field(default_factory=lambda: {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.INFO.value: 0,
    })


@dataclass
class ScanResult:
    """Complete results of an application security audit."""
    target: str
    findings: List[Finding] = field(default_factory=list)
    stats: ScanStats = field(default_factory=ScanStats)
    errors: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def update_stats(self, duration_seconds: float, files_scanned: int, files_skipped: int) -> None:
        """Calculate and update summary stats."""
        self.stats.files_scanned = files_scanned
        self.stats.files_skipped = files_skipped
        self.stats.duration_seconds = round(duration_seconds, 3)
        self.stats.total_findings = len(self.findings)

        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        self.stats.severity_counts = counts

    def to_dict(self) -> Dict[str, Any]:
        """Serialize full scan results to dictionary."""
        return {
            "version": "0.1.0",
            "tool": "AI Security Engineer",
            "timestamp": self.timestamp,
            "target": self.target,
            "stats": asdict(self.stats),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }

    def to_sarif(self) -> Dict[str, Any]:
        """Convert scan result to standard SARIF 2.1.0 format for CI/CD tools."""
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        severity_level_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "none",
        }

        for finding in self.findings:
            if finding.rule_id not in rules_map:
                rules_map[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "defaultConfiguration": {
                        "level": severity_level_map.get(finding.severity, "warning")
                    },
                    "properties": {
                        "tags": [finding.category.value],
                        "precision": finding.confidence.value.lower(),
                    }
                }
                if finding.cwe:
                    rules_map[finding.rule_id]["properties"]["cwe"] = finding.cwe

            region: Dict[str, Any] = {
                "startLine": max(1, finding.location.line_start),
            }
            if finding.location.line_end and finding.location.line_end >= finding.location.line_start:
                region["endLine"] = max(1, finding.location.line_end)
            if finding.location.col_start > 0:
                region["startColumn"] = finding.location.col_start
            if finding.location.col_end and finding.location.col_end > 0:
                region["endColumn"] = finding.location.col_end
            if finding.location.snippet:
                region["snippet"] = {"text": finding.location.snippet}

            results.append({
                "ruleId": finding.rule_id,
                "level": severity_level_map.get(finding.severity, "warning"),
                "message": {"text": f"{finding.title}: {finding.description}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": finding.location.file_path.replace("\\", "/")
                        },
                        "region": region,
                    }
                }]
            })

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "AI Security Engineer",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/Aayu126/Ai_Security_Engineer",
                        "rules": list(rules_map.values())
                    }
                },
                "results": results
            }]
        }

    def to_markdown(self) -> str:
        """Export scan findings to a GitHub Flavored Markdown report."""
        lines = [
            "# 🛡️ AI Security Engineer Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Timestamp:** {self.timestamp}",
            f"- **Duration:** {self.stats.duration_seconds}s",
            f"- **Files Scanned:** {self.stats.files_scanned}",
            f"- **Total Findings:** {self.stats.total_findings}",
            "",
            "## Summary",
            "",
            "| Severity | Count |",
            "| :--- | :--- |",
        ]

        for sev in Severity:
            count = self.stats.severity_counts.get(sev.value, 0)
            lines.append(f"| **{sev.value}** | {count} |")

        lines.extend(["", "## Detailed Findings", ""])

        if not self.findings:
            lines.append("✔ **No vulnerabilities or leaked secrets detected.**")
            return "\n".join(lines)

        for idx, f in enumerate(self.findings, start=1):
            lines.append(f"### {idx}. [{f.severity.value}] {f.title} (`{f.rule_id}`)")
            lines.append(f"- **File:** `{f.location.file_path}:{f.location.line_start}`")
            lines.append(f"- **Category:** `{f.category.value}` | **Confidence:** `{f.confidence.value}`")
            if f.cwe:
                lines.append(f"- **CWE:** `{f.cwe}`")
            lines.append(f"- **Description:** {f.description}")
            if f.location.snippet:
                # KAV-SEC-13: Dynamic code fence length prevents markdown breakout injection
                backtick_matches = re.findall(r"`+", f.location.snippet)
                max_backticks = max([len(m) for m in backtick_matches], default=0)
                fence = "`" * max(3, max_backticks + 1)
                lines.append("")
                lines.append(fence)
                lines.append(f.location.snippet)
                lines.append(fence)
            if f.remediation:
                lines.append(f"- **Remediation:** {f.remediation.description}")
            lines.append("")

        return "\n".join(lines)
