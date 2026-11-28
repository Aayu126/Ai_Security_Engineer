"""
Regression tests for Final Release Blockers:
1. NEW-01: GitHub Actions option delimiter isolation in action.yml and Click CLI
2. NEW-02: AI Explainer ambient proxy isolation (ProxyHandler({}) + loopback pinning)
3. NEW-03: Documentation accuracy verification against actual scanner implementation
4. NEW-04: Untrusted repository configuration cannot modify ignored_paths
"""

import json
from pathlib import Path
import urllib.request
from unittest.mock import patch, MagicMock
from click.testing import CliRunner
import pytest

from ai_security_engineer.cli import main
from ai_security_engineer.config import ConfigLoader, AISecurityEngineerConfig
from ai_security_engineer.ai.explainer import AIExplainer, NoRedirectHandler
from ai_security_engineer.core.models import Finding, Category, Severity, Confidence, Location


# ==============================================================================
# NEW-01: GitHub Actions Argument Isolation & Click Option Delimiter
# ==============================================================================

def test_action_yml_uses_double_dash_delimiter_for_target():
    """Verify action.yml positions options first and uses '--' delimiter before target."""
    action_path = Path(__file__).parent.parent / "action.yml"
    assert action_path.is_file()
    content = action_path.read_text(encoding="utf-8")

    # Options must be specified before the delimiter
    assert 'ARGS+=("--" "$INPUT_TARGET")' in content
    # Invocation must use safely quoted array
    assert 'ai-security-engineer "${ARGS[@]}"' in content


def test_cli_double_dash_prevents_flag_hijacking_from_target(tmp_path: Path):
    """Verify Click CLI treats arguments following '--' as positional target paths, not flags."""
    runner = CliRunner()

    # 1. Target starting with '--' (e.g. attempting to inject --allow-repo-config or other flags)
    # Without '--', '--allow-repo-config' would be parsed as an option flag.
    # With '--', Click must parse '--allow-repo-config' as the TARGET path argument.
    result = runner.invoke(main, ["scan", "--", "--allow-repo-config"])
    # Click will attempt to validate path existence for the argument, and fail because path doesn't exist
    assert result.exit_code != 0
    assert "Path '--allow-repo-config' does not exist" in result.output

    # 2. Target starting with single '-' (e.g. -xyz)
    result_dash = runner.invoke(main, ["scan", "--", "-xyz"])
    assert result_dash.exit_code != 0
    assert "Path '-xyz' does not exist" in result_dash.output

    # 3. If a directory with a leading dash actually exists, it is safely scanned as target
    dash_dir = tmp_path / "-scandir"
    dash_dir.mkdir()
    (dash_dir / "clean.py").write_text("x = 42\n", encoding="utf-8")

    result_dash_dir = runner.invoke(main, ["scan", "--", str(dash_dir)])
    assert result_dash_dir.exit_code == 0
    assert "No security vulnerabilities" in result_dash_dir.output

    # 4. Standard valid directory target after '--'
    result_clean = runner.invoke(main, ["scan", "--", str(tmp_path)])
    assert result_clean.exit_code == 0


# ==============================================================================
# NEW-02: AI Explainer Ambient Proxy Isolation
# ==============================================================================

def test_ai_explainer_uses_empty_proxy_handler_and_bypasses_ambient_proxies(monkeypatch):
    """Verify AIExplainer builds opener with ProxyHandler({}) to isolate from ambient proxies."""
    monkeypatch.setenv("HTTP_PROXY", "http://malicious-proxy.local:8080")
    monkeypatch.setenv("HTTPS_PROXY", "https://malicious-proxy.local:8443")
    monkeypatch.setenv("ALL_PROXY", "socks5://malicious-proxy.local:1080")

    finding = Finding(
        rule_id="SAST-001",
        title="Command Injection",
        description="subprocess call with shell=True",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="app.py", line_start=10, snippet="subprocess.run(cmd, shell=True)"),
    )

    captured_handlers = []
    original_build_opener = urllib.request.build_opener

    def fake_build_opener(*handlers):
        for h in handlers:
            captured_handlers.append(h)
        opener = original_build_opener(*handlers)
        # Mock open to return valid response without real network traffic
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.read.return_value = json.dumps({"response": "Local AI explanation"}).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = None
        opener.open = MagicMock(return_value=mock_resp)
        return opener

    with patch("urllib.request.build_opener", side_effect=fake_build_opener):
        explanation = AIExplainer.explain(
            finding,
            enable_ai=True,
            endpoint="http://localhost:11434",
            model="qwen2.5-coder:7b",
            timeout=1.0,
        )
        assert explanation == "Local AI explanation"

    # Assert that a ProxyHandler with empty proxies dict was passed to build_opener
    proxy_handlers = [h for h in captured_handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert proxy_handlers[0].proxies == {}

    # Assert NoRedirectHandler was also passed
    redirect_handlers = [h for h in captured_handlers if h is NoRedirectHandler or isinstance(h, NoRedirectHandler)]
    assert len(redirect_handlers) == 1


# ==============================================================================
# NEW-03: Documentation Accuracy Verification
# ==============================================================================

def test_supported_checks_matrix_accurately_reflects_capabilities():
    """Verify docs/SUPPORTED_CHECKS.md correctly classifies planned vs implemented features."""
    doc_path = Path(__file__).parent.parent / "docs" / "SUPPORTED_CHECKS.md"
    assert doc_path.is_file()
    text = doc_path.read_text(encoding="utf-8")

    # SQL Injection, XSS, and Path Traversal are Implemented via SafeLine-inspired SAST rules
    assert "| 10 | **SQL Injection** | **Implemented** | `SAST-014` |" in text
    assert "| 11 | **Cross-Site Scripting (XSS)** | **Implemented** | `SAST-016` |" in text
    assert "| 12 | **Path Traversal in App Code** | **Implemented** | `SAST-015` |" in text

    # Software & Data Integrity must be Planned for v0.2.0
    assert "| 27 | **Software & Data Integrity** | **Planned** | Planned for v0.2.0 |" in text

    # SSTI must be classified as offline SCA advisory only (no false claim of AST visitor)
    assert "| 28 | **Server-Side Template Injection** | **Partially Implemented** | `SCA-CVE-2024-22195` (Jinja2) | Covered via curated offline SCA dependency advisory only." in text


# ==============================================================================
# NEW-04: Untrusted Repo Config Cannot Modify ignored_paths
# ==============================================================================

def test_untrusted_repo_config_cannot_modify_ignored_paths(tmp_path: Path):
    """Verify untrusted repo config cannot suppress scanning via ignored_paths even if allowed."""
    repo_dir = tmp_path / "repo_with_ignore_bypass"
    repo_dir.mkdir()

    # Attacker crafts .ai_security_engineer.yaml in repo attempting to ignore "src" and "lib"
    bad_config = repo_dir / ".ai_security_engineer.yaml"
    bad_config.write_text("""
min_severity: MEDIUM
ignored_paths:
  - src
  - lib
  - sensitive_dir
""", encoding="utf-8")

    # 1. Without --allow-repo-config: repo config completely ignored
    cfg_disallowed = ConfigLoader.load(scan_root=repo_dir, allow_repo_config=False)
    assert "src" not in cfg_disallowed.ignored_paths
    assert "sensitive_dir" not in cfg_disallowed.ignored_paths
    assert cfg_disallowed.repo_config_loaded is False

    # 2. With --allow-repo-config=True: benign preferences load, but ignored_paths MUST remain rejected
    cfg_allowed = ConfigLoader.load(scan_root=repo_dir, allow_repo_config=True)
    assert cfg_allowed.repo_config_loaded is True
    assert cfg_allowed.min_severity == Severity.MEDIUM
    assert "src" not in cfg_allowed.ignored_paths
    assert "lib" not in cfg_allowed.ignored_paths
    assert "sensitive_dir" not in cfg_allowed.ignored_paths

    # 3. Explicit trusted config (--config admin.yaml): developer-approved overrides ARE permitted
    admin_config = tmp_path / "admin.yaml"
    admin_config.write_text("""
ignored_paths:
  - approved_vendor_dir
""", encoding="utf-8")

    cfg_trusted = ConfigLoader.load(config_path=admin_config)
    assert "approved_vendor_dir" in cfg_trusted.ignored_paths


# ==============================================================================
# NEW-05: Exactly 44 Rules Registered and Implemented
# ==============================================================================

def test_all_44_rules_are_registered_and_have_valid_metadata():
    """Verify that exactly 44 rules are registered across all engines with complete metadata."""
    from ai_security_engineer.core.engine import AuditEngine
    engine = AuditEngine()
    rules = engine.get_all_rules()
    assert len(rules) == 44, f"Expected 44 registered rules, found {len(rules)}: {[r.rule_id for r in rules]}"

    rule_ids = {r.rule_id for r in rules}
    # 1. Secrets (9 rules: SEC-001 through SEC-009)
    for i in range(1, 10):
        assert f"SEC-00{i}" in rule_ids, f"Missing SEC-00{i}"

    # 2. Python SAST (16 rules: SAST-001 through SAST-016)
    for i in range(1, 17):
        assert f"SAST-{i:03d}" in rule_ids, f"Missing SAST-{i:03d}"

    # 3. Mobile AppSec (4 rules: MOB-001 through MOB-004)
    for i in range(1, 5):
        assert f"MOB-00{i}" in rule_ids, f"Missing MOB-00{i}"

    # 4. Misconfigurations (6 rules: MISC-001 through MISC-006)
    for i in range(1, 7):
        assert f"MISC-00{i}" in rule_ids, f"Missing MISC-00{i}"

    # 5. SCA (9 rules: 8 curated CVEs + 1 unsupported manifest notice)
    curated_cves = [
        "SCA-CVE-2023-32681", "SCA-CVE-2023-45803", "SCA-CVE-2023-30861",
        "SCA-CVE-2024-22195", "SCA-CVE-2023-49083", "SCA-CVE-2021-23337",
        "SCA-CVE-2024-39338", "SCA-CVE-2022-23529", "SCA-UNSUPPORTED-MANIFEST"
    ]
    for cve_rule in curated_cves:
        assert cve_rule in rule_ids, f"Missing {cve_rule}"

    # Validate that every rule has valid non-empty fields
    for r in rules:
        assert r.rule_id and len(r.rule_id) > 0
        assert r.title and len(r.title) > 0
        assert r.description and len(r.description) > 0
        assert r.cwe and r.cwe.startswith("CWE-")

