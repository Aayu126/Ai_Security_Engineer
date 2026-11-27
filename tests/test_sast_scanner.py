"""
Tests for SAST Scanner: AST-based inspection of Python files and Dockerfiles.
"""

from pathlib import Path
from ai_security_engineer.scanners.sast.scanner import SASTScanner


def test_sast_subprocess_shell_true(tmp_path: Path):
    vuln_file = tmp_path / "vuln.py"
    vuln_file.write_text("""
import subprocess
import os

def run_cmd(user_input):
    # Vulnerable: shell=True
    subprocess.run("echo " + user_input, shell=True)
    # Safe: shell=False
    subprocess.run(["echo", user_input], shell=False)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(file_path=vuln_file, target_root=tmp_path)

    shell_findings = [f for f in findings if f.rule_id == "SAST-001"]
    assert len(shell_findings) == 1
    assert shell_findings[0].location.line_start == 7
    assert shell_findings[0].remediation is not None
    assert shell_findings[0].remediation.can_auto_fix is True


def test_sast_insecure_apis(tmp_path: Path):
    sample = tmp_path / "insecure.py"
    sample.write_text("""
import os
import pickle
import yaml
import hashlib
import requests

os.system("ls -la")
pickle.loads(b"cos\\nsystem\\n(S'echo hi'\\ntR.")
yaml.load("foo: bar")
eval("1 + 1")
hashlib.md5(b"password")
requests.get("https://example.com", verify=False)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(file_path=sample, target_root=tmp_path)

    rule_ids = {f.rule_id for f in findings}
    assert "SAST-002" in rule_ids  # os.system
    assert "SAST-003" in rule_ids  # pickle
    assert "SAST-004" in rule_ids  # yaml.load
    assert "SAST-005" in rule_ids  # eval
    assert "SAST-006" in rule_ids  # hashlib.md5
    assert "SAST-008" in rule_ids  # verify=False


def test_sast_safe_patterns_not_flagged(tmp_path: Path):
    safe_file = tmp_path / "safe.py"
    safe_file.write_text("""
import subprocess
import yaml
import hashlib
import requests

subprocess.run(["ls", "-la"], shell=False)
yaml.safe_load("foo: bar")
hashlib.sha256(b"password")
requests.get("https://example.com", verify=True)
""", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(file_path=safe_file, target_root=tmp_path)
    assert len(findings) == 0


def test_sast_dockerfile_root_detection(tmp_path: Path):
    df = tmp_path / "Dockerfile"
    df.write_text("FROM python:3.11-slim\nWORKDIR /app\nCMD ['python']\n", encoding="utf-8")

    scanner = SASTScanner()
    findings = scanner.scan_file(file_path=df, target_root=tmp_path)

    assert any(f.rule_id == "MISC-001" for f in findings)
