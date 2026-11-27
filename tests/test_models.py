"""
Unit tests for core models, severity ranking, and SARIF export.
"""

from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    RemediationRecipe,
    ScanResult,
    Severity,
)


def test_severity_ordering():
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    assert Severity.LOW > Severity.INFO
    assert Severity.CRITICAL.rank == 5
    assert Severity.INFO.rank == 1


def test_finding_deterministic_fingerprint():
    f1 = Finding(
        rule_id="SEC001",
        title="AWS Access Key Exposed",
        description="Found hardcoded AWS key",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.SECRETS,
        location=Location(file_path="src/config.py", line_start=15),
    )
    f2 = Finding(
        rule_id="SEC001",
        title="AWS Access Key Exposed",
        description="Found hardcoded AWS key",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.SECRETS,
        location=Location(file_path="src/config.py", line_start=15),
    )
    # Fingerprint must be consistent and identical
    assert f1.id == f2.id
    assert len(f1.id) == 16


def test_scan_result_stats_and_sarif():
    result = ScanResult(target="tests/fixtures")
    finding = Finding(
        rule_id="SAST001",
        title="Command Injection via shell=True",
        description="subprocess.Popen called with shell=True",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="app.py", line_start=42, snippet="subprocess.run(cmd, shell=True)"),
        cwe="CWE-78",
        remediation=RemediationRecipe(
            recipe_id="RECIPE-SHELL-FALSE",
            title="Set shell=False",
            description="Use argument list without shell=True",
            can_auto_fix=True,
        ),
    )
    result.findings.append(finding)
    result.update_stats(duration_seconds=0.45, files_scanned=10, files_skipped=2)

    assert result.stats.files_scanned == 10
    assert result.stats.files_skipped == 2
    assert result.stats.total_findings == 1
    assert result.stats.severity_counts[Severity.HIGH.value] == 1
    assert result.stats.severity_counts[Severity.CRITICAL.value] == 0

    # SARIF validation
    sarif = result.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "AI Security Engineer"
    assert len(driver["rules"]) == 1
    assert driver["rules"][0]["id"] == "SAST001"
    assert driver["rules"][0]["properties"]["cwe"] == "CWE-78"

    sarif_results = sarif["runs"][0]["results"]
    assert len(sarif_results) == 1
    assert sarif_results[0]["ruleId"] == "SAST001"
    assert sarif_results[0]["level"] == "error"
    assert sarif_results[0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 42
