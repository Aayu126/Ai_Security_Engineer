"""
End-to-end integration tests running complete scan and remediation cycles on fixture repos.
"""

import json
from pathlib import Path
import shutil
from click.testing import CliRunner

from ai_security_engineer.cli import main
from ai_security_engineer.core.models import Category, Severity


def test_e2e_scan_vulnerable_repo():
    fixture_dir = Path(__file__).parent / "fixtures" / "vulnerable_repo"
    runner = CliRunner()

    # 1. Run scan with JSON format output
    result = runner.invoke(main, ["scan", str(fixture_dir), "--format", "json", "--fail-on", "NONE"])
    assert result.exit_code == 0

    data = json.loads(result.output)
    assert data["tool"] == "AI Security Engineer"
    assert data["version"] == "0.1.0"
    assert data["stats"]["files_scanned"] >= 4
    assert data["stats"]["total_findings"] >= 6

    rule_ids = {f["rule_id"] for f in data["findings"]}
    categories = {f["category"] for f in data["findings"]}

    # Verify all categories were flagged
    assert Category.SAST.value in categories
    assert Category.SECRETS.value in categories
    assert Category.SCA.value in categories
    assert Category.MISCONFIG.value in categories

    # Verify specific critical rules
    assert "SAST-001" in rule_ids  # shell=True
    assert "SAST-003" in rule_ids  # pickle
    assert "SAST-004" in rule_ids  # yaml.load
    assert "SEC-001" in rule_ids   # AWS key
    assert "SCA-CVE-2023-32681" in rule_ids  # requests


def test_e2e_sarif_export():
    fixture_dir = Path(__file__).parent / "fixtures" / "vulnerable_repo"
    runner = CliRunner()

    result = runner.invoke(main, ["scan", str(fixture_dir), "--format", "sarif", "--fail-on", "NONE"])
    assert result.exit_code == 0

    sarif = json.loads(result.output)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "AI Security Engineer"
    assert len(sarif["runs"][0]["results"]) >= 6


def test_e2e_approval_remediation(tmp_path: Path):
    fixture_dir = Path(__file__).parent / "fixtures" / "vulnerable_repo"
    # Create isolated copy in tmp_path
    repo_copy = tmp_path / "repo"
    shutil.copytree(fixture_dir, repo_copy)

    app_py = repo_copy / "app.py"
    assert "shell=True" in app_py.read_text(encoding="utf-8")
    assert "yaml.load(" in app_py.read_text(encoding="utf-8")

    runner = CliRunner()
    # Run fix in non-interactive mode
    result = runner.invoke(main, ["fix", str(repo_copy), "--yes"])
    assert result.exit_code == 0
    assert "Remediation complete" in result.output

    # Verify patches were applied safely
    modified_code = app_py.read_text(encoding="utf-8")
    assert "shell=False" in modified_code
    assert "yaml.safe_load(" in modified_code

    # Verify backup snapshot was created
    backup_file = repo_copy / "app.py.ai_security_engineer.bak"
    assert backup_file.is_file()
