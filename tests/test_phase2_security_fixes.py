"""
Regression tests for Phase 2 Security Fixes:
1. KAV-SEC-05: AI Endpoint SSRF defense (strict loopback, DNS resolution, redirect blocking)
2. KAV-SEC-06: AI Secret Redaction (zero secrets forwarded in AI prompts)
3. KAV-SEC-07: MISC-002 cleartext HTTP transmission rule integration
4. KAV-SEC-08: SCA dependency range overlap & unpinned dependency detection (no silent safety)
5. KAV-SEC-09: SARIF 2.1.0 schema compliance (no null integer properties or invalid fields)
6. KAV-SEC-10: Genuine symlink traversal defense test
"""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch
import urllib.error
import pytest

from ai_security_engineer.ai.explainer import AIExplainer, NoRedirectHandler
from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    ScanResult,
    ScanStats,
    Severity,
)
from ai_security_engineer.filesystem.walker import HardenedWalker
from ai_security_engineer.scanners.sast.scanner import SASTScanner
from ai_security_engineer.scanners.sca.advisory_db import AdvisoryDatabase
from ai_security_engineer.scanners.sca.scanner import SCAScanner


# ============================================================================
# KAV-SEC-05: AI Endpoint SSRF Defense
# ============================================================================

def test_kav_sec_05_endpoint_ssrf_rejects_cloud_metadata():
    """Verify endpoint validator strictly blocks AWS/GCP/Azure cloud metadata IPs."""
    with pytest.raises(ValueError, match="(metadata|forbidden)"):
        AIExplainer.validate_endpoint("http://169.254.169.254/latest/meta-data/")

    with pytest.raises(ValueError, match="(metadata|forbidden)"):
        AIExplainer.validate_endpoint("http://[fd00:ec2::254]/latest/meta-data/")


def test_kav_sec_05_endpoint_ssrf_rejects_lan_and_external_ips():
    """Verify endpoint validator blocks private LAN and external IP addresses."""
    # Private RFC 1918 addresses
    with pytest.raises(ValueError, match="loopback"):
        AIExplainer.validate_endpoint("http://192.168.1.1:11434")

    with pytest.raises(ValueError, match="loopback"):
        AIExplainer.validate_endpoint("http://10.0.0.1:11434")

    with pytest.raises(ValueError, match="loopback"):
        AIExplainer.validate_endpoint("http://172.16.0.1:11434")

    # External internet hosts (rejected either by DNS failure or loopback rejection)
    with pytest.raises(ValueError, match="(loopback|Could not resolve|non-loopback)"):
        AIExplainer.validate_endpoint("http://example.com:11434")


def test_kav_sec_05_endpoint_ssrf_rejects_non_http_and_blocked_ports():
    """Verify endpoint validator blocks non-http schemes and sensitive ports."""
    # Dangerous schemes
    with pytest.raises(ValueError, match="scheme"):
        AIExplainer.validate_endpoint("gopher://127.0.0.1:11434")

    with pytest.raises(ValueError, match="scheme"):
        AIExplainer.validate_endpoint("file:///etc/passwd")

    # Blocked system service ports
    with pytest.raises(ValueError, match="port"):
        AIExplainer.validate_endpoint("http://127.0.0.1:22")

    with pytest.raises(ValueError, match="port"):
        AIExplainer.validate_endpoint("http://127.0.0.1:3306")

    # Embedded credentials
    with pytest.raises(ValueError, match="credentials"):
        AIExplainer.validate_endpoint("http://user:pass@127.0.0.1:11434")


def test_kav_sec_05_endpoint_ssrf_accepts_valid_loopback():
    """Verify legitimate local Ollama endpoints are permitted."""
    assert AIExplainer.validate_endpoint("http://127.0.0.1:11434") == "http://127.0.0.1:11434"
    assert AIExplainer.validate_endpoint("http://localhost:11434") == "http://localhost:11434"


def test_kav_sec_05_no_redirect_handler_blocks_redirects():
    """Verify NoRedirectHandler raises HTTPError on redirect responses."""
    handler = NoRedirectHandler()
    req = MagicMock()
    req.full_url = "http://127.0.0.1:11434/api/generate"
    fp = MagicMock()
    hdrs = MagicMock()

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        handler.http_error_302(req, fp, 302, "Found", hdrs)
    assert exc_info.value.code == 302
    assert "redirects are blocked" in str(exc_info.value.reason)


# ============================================================================
# KAV-SEC-06: AI Secret Redaction
# ============================================================================

def test_kav_sec_06_ai_payload_redacts_secrets_before_network_send():
    """Verify that credentials in snippets/titles/descriptions are redacted before AI prompt transmission."""
    finding = Finding(
        rule_id="SEC-001",
        title="AWS Access Key AKIAIOSFODNN7EXAMPLE Found",
        description="Found credential AKIAIOSFODNN7EXAMPLE in config",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.SECRETS,
        location=Location(
            file_path="secrets.env",
            line_start=1,
            line_end=1,
            snippet="AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
        ),
    )

    captured_payload = None

    class MockResponse:
        status = 200

        def read(self):
            return json.dumps({"response": "Safe explanation."}).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    def mock_open(req, timeout=None):
        nonlocal captured_payload
        captured_payload = json.loads(req.data.decode("utf-8"))
        return MockResponse()

    mock_opener = MagicMock()
    mock_opener.open = mock_open

    with patch("urllib.request.build_opener", return_value=mock_opener):
        explanation = AIExplainer.explain(
            finding=finding,
            enable_ai=True,
            endpoint="http://127.0.0.1:11434",
            model="llama3",
        )

    assert explanation == "Safe explanation."
    assert captured_payload is not None
    prompt = captured_payload["prompt"]

    # Raw secret MUST NOT be present anywhere in the transmitted AI prompt
    assert "AKIAIOSFODNN7EXAMPLE" not in prompt

    # Masked pattern MUST be present in prompt
    assert "AKIA************" in prompt


# ============================================================================
# KAV-SEC-07: MISC-002 Cleartext HTTP Detection
# ============================================================================

def test_kav_sec_07_sast_detects_cleartext_http_in_code_and_config(tmp_path: Path):
    """Verify MISC-002 flags unencrypted HTTP URLs in Python, YAML, and ENV files."""
    test_py = tmp_path / "client.py"
    test_py.write_text(
        'API_ENDPOINT = "http://insecure-api.internal.corp/v1/auth"\n'
        'SAFE_URL = "https://secure.example.com"\n'
        'LOCAL_URL = "http://localhost:8080/metrics"\n'
        '# http://commented-out.com\n',
        encoding="utf-8",
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(test_py, tmp_path)

    http_findings = [f for f in findings if f.rule_id == "MISC-002"]
    assert len(http_findings) == 1

    f = http_findings[0]
    assert f.rule_id == "MISC-002"
    assert f.category == Category.MISCONFIG
    assert f.severity == Severity.LOW
    assert f.location.line_start == 1
    assert "insecure-api.internal.corp" in f.location.snippet


def test_kav_sec_07_sast_detects_cleartext_http_in_yaml(tmp_path: Path):
    """Verify MISC-002 flags unencrypted HTTP URLs in YAML deployment files."""
    test_yaml = tmp_path / "service.yaml"
    test_yaml.write_text(
        "apiVersion: v1\n"
        "kind: ConfigMap\n"
        "data:\n"
        "  backend: http://backend.remote-host.com:9000/api\n",
        encoding="utf-8",
    )

    scanner = SASTScanner()
    findings = scanner.scan_file(test_yaml, tmp_path)

    http_findings = [f for f in findings if f.rule_id == "MISC-002"]
    assert len(http_findings) == 1
    assert "backend.remote-host.com" in http_findings[0].location.snippet


# ============================================================================
# KAV-SEC-08: Dependency Range Overlap & Unpinned Dependency Detection
# ============================================================================

def test_kav_sec_08_advisory_db_detects_range_overlap():
    """Verify AdvisoryDatabase flags overlapping version ranges instead of silently ignoring."""
    # Exact vulnerable match
    exact_matches = AdvisoryDatabase.check_dependency("requests", "2.28.1")
    assert len(exact_matches) >= 1
    assert exact_matches[0].match_type == "exact"

    # Range overlap match (e.g. >=2.28.0,<2.31.0 overlaps vulnerable <2.31.0)
    overlap_matches = AdvisoryDatabase.check_dependency("requests", ">=2.28.0,<2.31.0")
    assert len(overlap_matches) >= 1
    assert overlap_matches[0].match_type == "range_overlap"
    assert "allows versions vulnerable to" in overlap_matches[0].description

    # Unpinned dependency
    unpinned_matches = AdvisoryDatabase.check_dependency("requests", "*")
    assert len(unpinned_matches) >= 1
    assert unpinned_matches[0].match_type == "unverified"

    # Pinned safe version
    safe_matches = AdvisoryDatabase.check_dependency("requests", "2.32.3")
    assert len(safe_matches) == 0


def test_kav_sec_08_sca_scanner_warns_on_unpinned_dependencies(tmp_path: Path):
    """Verify SCAScanner creates warning findings for unpinned packages."""
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(
        "requests>=2.28.0,<2.31.0\n"
        "flask\n",
        encoding="utf-8",
    )

    sca = SCAScanner()
    findings = sca.scan_file(req_file, tmp_path)

    # requests must be flagged for range overlap
    req_findings = [f for f in findings if "requests" in f.title]
    assert len(req_findings) >= 1
    assert req_findings[0].confidence == Confidence.MEDIUM
    assert "allows versions vulnerable to" in req_findings[0].description

    # flask must be flagged as unpinned risk with Confidence.LOW
    flask_findings = [f for f in findings if "flask" in f.title.lower()]
    assert len(flask_findings) >= 1
    assert flask_findings[0].confidence == Confidence.LOW
    assert "Unpinned Dependency Risk" in flask_findings[0].title


# ============================================================================
# KAV-SEC-09: SARIF 2.1.0 Schema Compliance
# ============================================================================

def test_kav_sec_09_sarif_omits_null_integers_and_complies_with_schema():
    """Verify SARIF serializer does not emit null endColumn or null snippet."""
    finding = Finding(
        rule_id="TEST-001",
        title="Test Issue",
        description="A test finding with missing col_end and snippet",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(
            file_path="src/app.py",
            line_start=10,
            line_end=10,
            col_start=1,
            col_end=None,  # col_end is None
            snippet=None,   # snippet is None
        ),
    )

    result = ScanResult(
        target="src",
        findings=[finding],
        stats=ScanStats(total_findings=1, duration_seconds=0.1),
    )

    sarif = result.to_sarif()
    serialized = json.dumps(sarif)

    # KAV-SEC-09: Must not contain "endColumn": null or "snippet": null
    assert '"endColumn": null' not in serialized
    assert '"snippet": null' not in serialized

    # Check structure
    res_location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    region = res_location["region"]

    assert "startLine" in region
    assert region["startLine"] == 10
    assert "endColumn" not in region
    assert "snippet" not in region
    assert region["startColumn"] == 1


# ============================================================================
# KAV-SEC-10: Genuine Symlink Defense Verification
# ============================================================================

def test_kav_sec_10_symlink_real_file_skip_and_log(tmp_path: Path):
    """Verify HardenedWalker safely detects and skips genuine symlinks escaping target root."""
    outside_dir = tmp_path / "outside_sensitive"
    outside_dir.mkdir()
    shadow_file = outside_dir / "shadow.txt"
    shadow_file.write_text("root:x:0:0", encoding="utf-8")

    scan_root = tmp_path / "project_root"
    scan_root.mkdir()
    (scan_root / "safe.py").write_text("print('safe')", encoding="utf-8")

    link = scan_root / "symlink_shadow.txt"
    try:
        link.symlink_to(shadow_file)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlinks require elevated privileges on Windows: {exc}")

    # Test with follow_symlinks=False
    walker_safe = HardenedWalker(root=scan_root, follow_symlinks=False)
    discovered = list(walker_safe.walk())
    names = [f.name for f in discovered]

    assert "safe.py" in names
    assert "symlink_shadow.txt" not in names
    assert "shadow.txt" not in names
    assert any("Symlink skipped" in w for w in walker_safe.warnings)
