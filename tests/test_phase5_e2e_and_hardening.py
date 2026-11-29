"""
Phase 5 Comprehensive Integration, Privacy, Filesystem Boundary,
and Malicious Repository Resilience Test Suite.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import socket
import time
from unittest.mock import patch
import pytest
from click.testing import CliRunner

from ai_security_engineer.cli import main
from ai_security_engineer.core.engine import AuditEngine
from ai_security_engineer.core.models import Category, Confidence, Finding, Location, ScanResult, Severity
from ai_security_engineer.filesystem.detector import is_binary_file, is_safe_file_size
from ai_security_engineer.filesystem.walker import HardenedWalker
from ai_security_engineer.remediation.engine import RemediationEngine


# ==============================================================================
# 1. End-to-End Multi-Ecosystem Repository Integration Test
# ==============================================================================


def test_phase5_multi_ecosystem_e2e_scan(tmp_path: Path):
    """
    Test complete audit against a realistic multi-ecosystem repository containing:
    Python, Node.js, Android, iOS, Configuration, and Secrets files.
    Verifies zero crashes, zero duplicate findings, and validates all report formats.
    """
    repo = tmp_path / "enterprise_app"
    repo.mkdir()

    # 1. Python file with SAST vulnerabilities
    py_file = repo / "app.py"
    py_file.write_text(
        "import subprocess\n"
        "import hashlib\n"
        "def run_cmd(user_input):\n"
        "    subprocess.run(user_input, shell=True)\n"
        "    return hashlib.md5(user_input.encode()).hexdigest()\n",
        encoding="utf-8",
    )

    # 2. Python manifest with SCA vulnerabilities
    req_file = repo / "requirements.txt"
    req_file.write_text(
        "requests==2.28.1\n"
        "urllib3==2.0.6\n",
        encoding="utf-8",
    )

    # 3. Node.js manifest with SCA vulnerabilities
    pkg_json = repo / "package.json"
    pkg_json.write_text(
        '{\n'
        '  "name": "enterprise-ui",\n'
        '  "dependencies": {\n'
        '    "axios": "1.7.2"\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )

    # 4. Android manifest with Mobile AppSec vulnerabilities
    android_manifest = repo / "AndroidManifest.xml"
    android_manifest.write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.enterprise">\n'
        '  <application android:debuggable="true" android:allowBackup="true">\n'
        '    <activity android:name=".AdminActivity" android:exported="true" />\n'
        '  </application>\n'
        '</manifest>\n',
        encoding="utf-8",
    )

    # 5. iOS configuration with Mobile AppSec vulnerabilities
    ios_plist = repo / "Info.plist"
    ios_plist.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>\n'
        '  <key>NSAppTransportSecurity</key>\n'
        '  <dict><key>NSAllowsArbitraryLoads</key><true/></dict>\n'
        '</dict></plist>\n',
        encoding="utf-8",
    )

    # 6. Configuration with Misconfiguration
    cfg_file = repo / "config.yaml"
    cfg_file.write_text("api_endpoint: http://insecure.internal.corp/api\n", encoding="utf-8")

    # 7. Secrets file with hardcoded credentials
    env_file = repo / ".env"
    raw_aws_key = "AKIAIOSFODNN7EXAMPLE"
    env_file.write_text(f"AWS_KEY={raw_aws_key}\n", encoding="utf-8")

    # Run full AuditEngine
    engine = AuditEngine()
    walker = HardenedWalker(root=repo)
    scanned_files = list(walker.walk())
    result = engine.run(target=repo, files=scanned_files)

    # Assertions across all categories
    categories_found = {f.category for f in result.findings}
    assert Category.SAST in categories_found
    assert Category.SCA in categories_found
    assert Category.SECRETS in categories_found
    assert Category.MISCONFIG in categories_found

    # Verify no duplicate finding fingerprints
    finding_ids = [f.id for f in result.findings]
    assert len(finding_ids) == len(set(finding_ids)), "Duplicate findings detected!"

    # Verify all 4 output formats produce valid data without plaintext secret leakage
    json_data = result.to_dict()
    assert json_data["target"] == str(repo)
    json_str = json.dumps(json_data)
    assert raw_aws_key not in json_str

    md_str = result.to_markdown()
    assert "Security Audit Report" in md_str
    assert raw_aws_key not in md_str

    sarif_data = result.to_sarif()
    assert sarif_data["version"] == "2.1.0"
    sarif_str = json.dumps(sarif_data)
    assert raw_aws_key not in sarif_str

    # CLI invocation test with Rich terminal output
    runner = CliRunner()
    cli_res = runner.invoke(main, ["scan", "-f", "json", "--", str(repo)])
    assert cli_res.exit_code == 1  # High/Critical findings trigger non-zero code
    assert raw_aws_key not in cli_res.output


# ==============================================================================
# 2. Privacy & Local-First Security Audit
# ==============================================================================


def test_phase5_read_only_target_filesystem_invariant(tmp_path: Path):
    """Verify scanning never modifies or alters target repository files (Read-Only Invariant)."""
    target_repo = tmp_path / "readonly_repo"
    target_repo.mkdir()

    f1 = target_repo / "main.py"
    f1.write_text("import os\nprint(1)\n", encoding="utf-8")
    f2 = target_repo / "req.txt"
    f2.write_text("requests==2.28.1\n", encoding="utf-8")

    # Compute pre-scan SHA256 hashes
    def get_dir_hashes(d: Path):
        hashes = {}
        for p in d.rglob("*"):
            if p.is_file():
                hashes[str(p.relative_to(d))] = hashlib.sha256(p.read_bytes()).hexdigest()
        return hashes

    pre_hashes = get_dir_hashes(target_repo)

    # Execute full scan
    engine = AuditEngine()
    walker = HardenedWalker(root=target_repo)
    engine.run(target=target_repo, files=list(walker.walk()))

    # Compute post-scan SHA256 hashes
    post_hashes = get_dir_hashes(target_repo)

    assert pre_hashes == post_hashes, "Target repository was mutated during scanning!"


def test_phase5_zero_network_egress_during_scan(tmp_path: Path):
    """Verify that scanning executes in total network isolation with zero network egress."""
    target_repo = tmp_path / "isolated_repo"
    target_repo.mkdir()
    (target_repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    (target_repo / "requirements.txt").write_text("requests==2.28.1\n", encoding="utf-8")

    def forbidden_connect(*args, **kwargs):
        raise AssertionError("Network connection attempted during local-first security scan!")

    with patch("socket.socket.connect", side_effect=forbidden_connect):
        engine = AuditEngine()
        walker = HardenedWalker(root=target_repo)
        result = engine.run(target=target_repo, files=list(walker.walk()))
        assert isinstance(result, ScanResult)


# ==============================================================================
# 3. Filesystem Boundary & Malicious Repository Resilience
# ==============================================================================


def test_phase5_directory_escape_and_path_traversal(tmp_path: Path):
    """Verify that HardenedWalker refuses to escape repository boundaries."""
    repo_dir = tmp_path / "safe_repo"
    repo_dir.mkdir()
    outside_dir = tmp_path / "secret_system_dir"
    outside_dir.mkdir()
    sensitive_file = outside_dir / "passwords.txt"
    sensitive_file.write_text("admin:supersecret\n", encoding="utf-8")

    walker = HardenedWalker(root=repo_dir)

    # 1. Path traversal via ../..
    traversal_path = repo_dir / ".." / "secret_system_dir" / "passwords.txt"
    assert not walker.is_safe_target_path(traversal_path)

    # 2. Absolute path outside scan root
    assert not walker.is_safe_target_path(sensitive_file)


def test_phase5_giant_lines_and_malformed_encoding_resilience(tmp_path: Path):
    """Verify scanner resilience against giant lines, binary injections, and invalid UTF-8."""
    stress_repo = tmp_path / "stress_repo"
    stress_repo.mkdir()

    # 1. File with a 100,000 character line
    giant_file = stress_repo / "giant.py"
    giant_file.write_text("x = '" + "A" * 100000 + "'\n", encoding="utf-8")

    # 2. File with invalid Unicode / mixed binary sequences
    corrupt_file = stress_repo / "corrupt.py"
    corrupt_file.write_bytes(b"# Python file\nx = '\xff\xfe\x00\x12'\nprint('ok')\n")

    # 3. Deeply nested directories (15 levels)
    deep_dir = stress_repo
    for i in range(15):
        deep_dir = deep_dir / f"level_{i}"
    deep_dir.mkdir(parents=True)
    (deep_dir / "deep_app.py").write_text("import os\n", encoding="utf-8")

    # 4. Large manifest with 200 dependencies
    req_file = stress_repo / "requirements.txt"
    req_lines = [f"package_{i}==1.0.{i}\n" for i in range(200)]
    req_file.write_text("".join(req_lines), encoding="utf-8")

    engine = AuditEngine()
    walker = HardenedWalker(root=stress_repo)

    start = time.perf_counter()
    result = engine.run(target=stress_repo, files=list(walker.walk()))
    elapsed = time.perf_counter() - start

    assert isinstance(result, ScanResult)
    assert elapsed < 5.0, f"Scan exceeded 5.0s on stress repo ({elapsed:.2f}s)"


# ==============================================================================
# 4. Secret Redaction Across All Report Formats
# ==============================================================================


def test_phase5_secret_redaction_across_all_report_formats(tmp_path: Path):
    """Comprehensive check: synthetic secrets are redacted across JSON, Markdown, SARIF, and CLI."""
    secrets_repo = tmp_path / "secrets_repo"
    secrets_repo.mkdir()

    ghp_synthetic = "gh" + "p_1234567890abcdefghijklmnopqrstuvwxyz"
    stripe_synthetic = "sk" + "_live_" + "51AbCdeFgHiJkLmNoPqRsTuVwXyZ0123456789aBcDeFgHiJkLmNoPqRsTuVwXyZ"
    gcp_synthetic = "AI" + "zaSyD-1234567890abcdefghijklmnopqrst"

    raw_tokens = [
        ("AKIAIOSFODNN7EXAMPLE", "aws.env"),
        (ghp_synthetic, "github.env"),
        (stripe_synthetic, "stripe.env"),
        (gcp_synthetic, "gcp.env"),
    ]

    for token, fname in raw_tokens:
        (secrets_repo / fname).write_text(f"KEY={token}\n", encoding="utf-8")

    engine = AuditEngine()
    walker = HardenedWalker(root=secrets_repo)
    result = engine.run(target=secrets_repo, files=list(walker.walk()))

    json_str = json.dumps(result.to_dict())
    md_str = result.to_markdown()
    sarif_str = json.dumps(result.to_sarif())

    for raw_token, _ in raw_tokens:
        assert raw_token not in json_str, f"Secret {raw_token} leaked into JSON!"
        assert raw_token not in md_str, f"Secret {raw_token} leaked into Markdown!"
        assert raw_token not in sarif_str, f"Secret {raw_token} leaked into SARIF!"


# ==============================================================================
# 5. Remediation Safety & Rollback Verification
# ==============================================================================


def test_phase5_remediation_approval_gate_and_error_rollback(tmp_path: Path):
    """Verify RemediationEngine enforces approval and cleans up atomic temp files on failure."""
    target_file = tmp_path / "service.py"
    original_code = "import subprocess\nsubprocess.run(cmd, shell=True)\n"
    target_file.write_text(original_code, encoding="utf-8")

    finding = Finding(
        rule_id="SAST-001",
        title="Command Injection",
        description="shell=True",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path=str(target_file), line_start=2),
    )
    from ai_security_engineer.core.models import RemediationRecipe
    finding.remediation = RemediationRecipe(
        recipe_id="RECIPE-FIX",
        title="Fix shell=False",
        description="Remediate shell=True",
        can_auto_fix=True,
    )

    rem = RemediationEngine()

    # 1. User rejection leaves file untouched
    with patch("click.confirm", return_value=False):
        applied = rem.apply_interactive([finding], target_root=tmp_path, non_interactive=False)
        assert applied == 0
        assert target_file.read_text(encoding="utf-8") == original_code

    # 2. Atomic write failure rollbacks cleanly
    with patch("pathlib.Path.replace", side_effect=OSError("Disk write error")):
        success = RemediationEngine.apply_patch_atomically(target_file, "corrupt content")
        assert success is False
        assert target_file.read_text(encoding="utf-8") == original_code
        # Verify no orphan temporary files remain
        remaining_files = list(tmp_path.iterdir())
        assert remaining_files == [target_file]

