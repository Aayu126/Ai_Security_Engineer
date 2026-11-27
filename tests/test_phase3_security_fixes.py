"""
Regression tests for Phase 3 Security Fixes:
1. KAV-SEC-11: verify=False detector refinement (positive and negative AST context tests)
2. KAV-SEC-12: Remediation file permission preservation and temp file cleanup on failure
3. KAV-SEC-13: Markdown dynamic code fence injection prevention
4. KAV-SEC-14: Offline advisory database transparency and metadata
5. Additional improvements: Git subprocess timeout, unsupported manifest detection,
   multiline private key redaction, and loopback host pinning.
"""

import ast
import json
import os
from pathlib import Path
import stat
from unittest.mock import MagicMock, patch
import pytest

from ai_security_engineer.ai.explainer import AIExplainer
from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    ScanResult,
    ScanStats,
    Severity,
)
from ai_security_engineer.remediation.engine import RemediationEngine
from ai_security_engineer.scanners.sast.scanner import SASTScanner
from ai_security_engineer.scanners.sca.advisory_db import AdvisoryDatabase
from ai_security_engineer.scanners.sca.scanner import SCAScanner
from ai_security_engineer.scanners.secrets.patterns import SECRET_PATTERNS


# ============================================================================
# KAV-SEC-11: False Positive Reduction in verify=False Detector (SAST-008)
# ============================================================================

def test_kav_sec_11_verify_false_positive_detections(tmp_path: Path):
    """Verify SAST-008 detects disabled TLS verification on actual HTTP client calls."""
    test_file = tmp_path / "http_calls.py"
    test_file.write_text(
        "import requests\n"
        "import httpx\n"
        "\n"
        "# 1. requests.get with verify=False\n"
        "requests.get('https://insecure.internal', verify=False)\n"
        "\n"
        "# 2. requests.post with verify=False\n"
        "requests.post('https://insecure.internal', data={'a': 1}, verify=False)\n"
        "\n"
        "# 3. httpx.Client with verify=False\n"
        "client = httpx.Client(verify=False)\n"
        "\n"
        "# 4. session.request with verify=False\n"
        "session.request('GET', 'https://insecure.internal', verify=False)\n",
        encoding="utf-8",
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(test_file, tmp_path)

    sast_008_findings = [f for f in findings if f.rule_id == "SAST-008"]
    # All 4 genuine HTTP TLS disablements must be caught
    assert len(sast_008_findings) == 4
    for f in sast_008_findings:
        assert f.severity == Severity.HIGH
        assert f.category == Category.SAST


def test_kav_sec_11_verify_false_negative_detections(tmp_path: Path):
    """Verify SAST-008 avoids false positives on unrelated non-network functions and comments."""
    test_file = tmp_path / "safe_calls.py"
    test_file.write_text(
        "# Comment mentioning verify=False should not trigger\n"
        "comment_text = 'Use verify=False for test runs'\n"
        "\n"
        "def custom_validator(data, verify=True):\n"
        "    pass\n"
        "\n"
        "# Unrelated functions passing verify=False\n"
        "custom_validator(my_data, verify=False)\n"
        "cache.get('user_session', verify=False)\n"
        "data_parser.clean(text, verify=False)\n"
        "signature_checker.verify_signature(sig, verify=False)\n",
        encoding="utf-8",
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(test_file, tmp_path)

    sast_008_findings = [f for f in findings if f.rule_id == "SAST-008"]
    # Non-network functions must NOT trigger SAST-008
    assert len(sast_008_findings) == 0


# ============================================================================
# KAV-SEC-12: Remediation File Permission Preservation & Error Safety
# ============================================================================

def test_kav_sec_12_permission_preservation(tmp_path: Path):
    """Verify RemediationEngine preserves existing file mode/permissions during atomic writes."""
    target_file = tmp_path / "script.py"
    target_file.write_text("x = 1\n", encoding="utf-8")

    # Set specific permission bits
    initial_mode = 0o644
    try:
        os.chmod(target_file, initial_mode)
    except OSError:
        pass

    success = RemediationEngine.apply_patch_atomically(target_file, "x = 2\n")
    assert success is True
    assert target_file.read_text(encoding="utf-8") == "x = 2\n"

    # Verify permissions preserved
    current_mode = stat.S_IMODE(target_file.stat().st_mode)
    if os.name != "nt":
        # On POSIX, exact permission mode must match
        assert current_mode == initial_mode
    else:
        # On Windows, file must remain readable and writable
        assert current_mode & stat.S_IREAD
        assert current_mode & stat.S_IWRITE


def test_kav_sec_12_atomic_write_cleans_up_temp_on_failure(tmp_path: Path):
    """Verify that when atomic replacement fails, temporary files are cleanly deleted."""
    target_file = tmp_path / "protected.py"
    target_file.write_text("original = True\n", encoding="utf-8")

    # Simulate replacement failure (e.g. disk full or OS replace failure)
    with patch("pathlib.Path.replace", side_effect=OSError("Disk full simulation")):
        success = RemediationEngine.apply_patch_atomically(target_file, "original = False\n")

    assert success is False
    # Original file must remain intact
    assert target_file.read_text(encoding="utf-8") == "original = True\n"

    # No leftover temporary files in directory
    files_in_dir = list(tmp_path.iterdir())
    assert files_in_dir == [target_file]


# ============================================================================
# KAV-SEC-13: Markdown Code-Fence Injection Defense
# ============================================================================

def test_kav_sec_13_markdown_fence_injection_defense():
    """Verify that malicious code snippets containing backticks cannot break out of markdown fences."""
    malicious_snippet = (
        '```python\n'
        '# Malicious Markdown Breakout Injected Heading\n'
        '<script>alert("xss")</script>\n'
        '```'
    )

    finding = Finding(
        rule_id="SAST-INJECT",
        title="Test Breakout",
        description="Testing code fence escaping",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(
            file_path="src/payload.py",
            line_start=1,
            snippet=malicious_snippet,
        ),
    )

    result = ScanResult(
        target="src",
        findings=[finding],
        stats=ScanStats(total_findings=1, duration_seconds=0.1),
    )

    md = result.to_markdown()

    # The outer fence must use at least 4 backticks (````) so that ``` does not close it
    assert "````" in md

    # The breakout block must be enclosed inside the longer fence
    lines = md.splitlines()
    fence_openings = [l for l in lines if l.startswith("````")]
    assert len(fence_openings) >= 2  # Opening and closing 4+ backtick fences


def test_kav_sec_13_markdown_fence_quadruple_backticks():
    """Verify that even snippets containing 4 backticks are safely wrapped with 5 backticks."""
    quad_snippet = '````\ncode with four backticks\n````'

    finding = Finding(
        rule_id="SAST-QUAD",
        title="Quad Test",
        description="Snippet with 4 backticks",
        severity=Severity.LOW,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="test.py", line_start=1, snippet=quad_snippet),
    )

    result = ScanResult(
        target="test.py",
        findings=[finding],
        stats=ScanStats(total_findings=1, duration_seconds=0.1),
    )

    md = result.to_markdown()
    # Must use 5 backticks fence
    assert "`````" in md


# ============================================================================
# KAV-SEC-14: Advisory Database Transparency & Metadata
# ============================================================================

def test_kav_sec_14_advisory_db_metadata_transparency():
    """Verify AdvisoryDatabase provides clear metadata about its scope and limitations."""
    meta = AdvisoryDatabase.get_metadata()

    assert meta["total_advisories"] == 8
    assert "PyPI" in meta["supported_ecosystems"]
    assert "npm" in meta["supported_ecosystems"]
    assert meta["is_curated_offline_subset"] is True
    assert "disclaimer" in meta
    assert "does NOT provide complete" in meta["disclaimer"]
    assert meta["last_updated"] == "2024-08-01"


# ============================================================================
# Additional Improvements: Unsupported Manifests, Doctor Timeout, & Keys
# ============================================================================

def test_unsupported_manifest_reporting(tmp_path: Path):
    """Verify SCAScanner reports unsupported manifest formats with Severity.INFO."""
    poetry_file = tmp_path / "poetry.lock"
    poetry_file.write_text("[[package]]\nname = 'requests'\nversion = '2.28.0'\n", encoding="utf-8")

    scanner = SCAScanner()
    findings = scanner.scan_file(poetry_file, tmp_path)

    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "SCA-UNSUPPORTED-MANIFEST"
    assert f.severity == Severity.INFO
    assert "Poetry" in f.description
    assert "poetry.lock" in f.title


def test_multiline_private_key_redaction():
    """Verify AIExplainer redacts multiline PEM private keys completely."""
    raw_pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA0m4wz7Qfakefakefakefakefakefakefakefakefakefakefake\n"
        "fakefakefakefakefakefakefakefakefakefakefakefakefakefakefakefakefake\n"
        "-----END RSA PRIVATE KEY-----"
    )

    redacted = AIExplainer.redact_secrets_from_text(raw_pem)

    # Raw key body must be scrubbed
    assert "MIIEowIBAAKCAQEA" not in redacted
    assert "[REDACTED PRIVATE KEY]" in redacted


def test_pkcs8_private_key_regex_match():
    """Verify SEC-005 regex matches unadorned PKCS#8 '-----BEGIN PRIVATE KEY-----'."""
    sec_005 = next(p for p in SECRET_PATTERNS if p.rule_id == "SEC-005")

    pkcs8_header = "-----BEGIN PRIVATE KEY-----"
    assert sec_005.pattern.search(pkcs8_header) is not None

    rsa_header = "-----BEGIN RSA PRIVATE KEY-----"
    assert sec_005.pattern.search(rsa_header) is not None

    openssh_header = "-----BEGIN OPENSSH PRIVATE KEY-----"
    assert sec_005.pattern.search(openssh_header) is not None


def test_loopback_connection_pinning_in_ai_explainer():
    """Verify AIExplainer pins HTTP request URL to 127.0.0.1 and sets Host header."""
    finding = Finding(
        rule_id="SAST-001",
        title="Command Injection",
        description="Test finding",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="app.py", line_start=1),
    )

    captured_req = None

    class MockResponse:
        status = 200

        def read(self):
            return json.dumps({"response": "Explanation"}).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    def mock_open(req, timeout=None):
        nonlocal captured_req
        captured_req = req
        return MockResponse()

    mock_opener = MagicMock()
    mock_opener.open = mock_open

    with patch("urllib.request.build_opener", return_value=mock_opener):
        AIExplainer.explain(
            finding=finding,
            enable_ai=True,
            endpoint="http://localhost:11434",
        )

    assert captured_req is not None
    # Connection URL must be pinned to 127.0.0.1 directly to mitigate DNS rebinding
    assert "127.0.0.1" in captured_req.full_url
    # Host header must preserve the original target hostname
    assert captured_req.get_header("Host") == "localhost:11434"
