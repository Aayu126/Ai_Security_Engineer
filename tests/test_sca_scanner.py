"""
Tests for SCA Dependency Scanner: lockfile parsing and offline advisory matching.
"""

from pathlib import Path
from ai_security_engineer.scanners.sca.scanner import SCAScanner


def test_sca_requirements_vulnerabilities(tmp_path: Path):
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("""
# Core dependencies
requests==2.28.1
flask==2.2.0
jinja2==3.1.4
""", encoding="utf-8")

    scanner = SCAScanner()
    findings = scanner.scan_file(file_path=req_file, target_root=tmp_path)

    rule_ids = [f.rule_id for f in findings]
    # requests 2.28.1 is vulnerable to CVE-2023-32681 (<2.31.0)
    assert "SCA-CVE-2023-32681" in rule_ids
    # flask 2.2.0 is vulnerable to CVE-2023-30861 (<2.2.5)
    assert "SCA-CVE-2023-30861" in rule_ids
    # jinja2 3.1.4 is patched (>=3.1.3), so must NOT be flagged
    assert not any("jinja2" in f.title.lower() for f in findings)


def test_sca_package_lock_json(tmp_path: Path):
    lock_file = tmp_path / "package-lock.json"
    lock_file.write_text("""{
  "name": "sample-app",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.15"
    },
    "node_modules/axios": {
      "version": "1.8.0"
    }
  }
}""", encoding="utf-8")

    scanner = SCAScanner()
    findings = scanner.scan_file(file_path=lock_file, target_root=tmp_path)

    rule_ids = [f.rule_id for f in findings]
    # lodash 4.17.15 is vulnerable to CVE-2021-23337 (<4.17.21)
    assert "SCA-CVE-2021-23337" in rule_ids
    # axios 1.8.0 is safe (>=1.7.4)
    assert not any("axios" in f.title.lower() for f in findings)
