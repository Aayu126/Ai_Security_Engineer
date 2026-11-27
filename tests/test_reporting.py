"""
Tests for finding normalization, deduplication, and multi-format reporting.
"""

from pathlib import Path
from ai_security_engineer.core.engine import AuditEngine
from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    ScanResult,
    Severity,
)


def test_finding_deduplication():
    engine = AuditEngine()
    result = ScanResult(target="tests")

    f1 = Finding(
        rule_id="SAST-001",
        title="Duplicate Finding",
        description="Description 1",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="app.py", line_start=10),
    )
    f2 = Finding(
        rule_id="SAST-001",
        title="Duplicate Finding",
        description="Description 2",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="app.py", line_start=10),
    )

    result.findings = [f1, f2]
    # Simulate engine deduplication pass
    seen_ids = set()
    deduped = []
    for f in result.findings:
        if f.id not in seen_ids:
            seen_ids.add(f.id)
            deduped.append(f)

    assert len(deduped) == 1
    assert deduped[0].id == f1.id


def test_markdown_report_generation():
    result = ScanResult(target="test_repo")
    finding = Finding(
        rule_id="SEC-001",
        title="AWS Key Exposed",
        description="Found hardcoded key",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.SECRETS,
        location=Location(file_path="src/aws.py", line_start=5, snippet="AWS_KEY=AKIA..."),
        cwe="CWE-798",
    )
    result.findings.append(finding)
    result.update_stats(duration_seconds=0.12, files_scanned=5, files_skipped=0)

    md = result.to_markdown()
    assert "# 🛡️ AI Security Engineer Security Audit Report" in md
    assert "[CRITICAL] AWS Key Exposed" in md
    assert "src/aws.py:5" in md
    assert "CWE-798" in md
    assert "| **CRITICAL** | 1 |" in md
