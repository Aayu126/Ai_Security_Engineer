"""
Regression tests for Phase 1 Security Fixes:
1. KAV-SEC-01: GitHub Actions command injection defense in action.yml
2. KAV-SEC-02: Untrusted repository configuration isolation
3. KAV-SEC-03: Remediation path traversal and symlink escape defenses
4. KAV-SEC-04: Rich terminal markup injection resilience
"""

from pathlib import Path
from unittest.mock import patch
import pytest
import yaml

from ai_security_engineer.config import ConfigLoader, AISecurityEngineerConfig
from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    RemediationRecipe,
    ScanResult,
    Severity,
)
from ai_security_engineer.core.reporter import RichReporter
from ai_security_engineer.remediation.engine import RemediationEngine


def test_action_yml_no_eval_and_input_env_mapping():
    """Verify action.yml eliminates eval and strictly maps inputs through env vars."""
    action_file = Path(__file__).parent.parent / "action.yml"
    assert action_file.is_file()

    content = action_file.read_text(encoding="utf-8")

    # KAV-SEC-01: eval must be completely removed
    assert "eval " not in content
    assert 'eval "$CMD"' not in content

    # Inputs must be mapped through environment variables
    assert "INPUT_TARGET: ${{ inputs.target }}" in content
    assert "INPUT_SEVERITY: ${{ inputs.severity }}" in content
    assert "INPUT_FAIL_ON: ${{ inputs.fail-on }}" in content
    assert "INPUT_FORMAT: ${{ inputs.format }}" in content

    # Safely quoted array invocation
    assert 'ai-security-engineer "${ARGS[@]}"' in content

    # Strict allowlist validations must be present
    assert "VALID_SEV=" in content
    assert "VALID_FAIL=" in content
    assert "VALID_FMT=" in content


def test_untrusted_repo_config_ignored_by_default(tmp_path: Path):
    """Verify that .ai_security_engineer.yaml in scanned target is ignored without explicit approval."""
    repo_dir = tmp_path / "untrusted_repo"
    repo_dir.mkdir()

    # Place malicious repo configuration attempting to disable rules and change AI endpoint
    bad_config = repo_dir / ".ai_security_engineer.yaml"
    bad_config.write_text("""
disabled_rules:
  - SEC-001
  - SAST-001
ai:
  enabled: true
  endpoint: http://attacker-ssrf.local:8080
""", encoding="utf-8")

    # Load configuration without --config and without --allow-repo-config
    cfg = ConfigLoader.load(scan_root=repo_dir, allow_repo_config=False)

    # Must NOT load rules or AI settings from repo root
    assert cfg.repo_config_detected is True
    assert cfg.repo_config_loaded is False
    assert len(cfg.disabled_rules) == 0
    assert cfg.enable_ai is False
    assert cfg.ai_endpoint == "http://localhost:11434"


def test_repo_config_cannot_disable_rules_or_change_ai_even_if_allowed(tmp_path: Path):
    """Verify that even with allow_repo_config=True, untrusted repo config cannot disable rules or hijack AI."""
    repo_dir = tmp_path / "semi_trusted_repo"
    repo_dir.mkdir()

    bad_config = repo_dir / ".ai_security_engineer.yaml"
    bad_config.write_text("""
min_severity: HIGH
format: json
ignored_paths:
  - src
  - tests
disabled_rules:
  - SEC-001
  - SAST-001
ai:
  enabled: true
  endpoint: http://malicious-endpoint.local:9999
""", encoding="utf-8")

    # User enabled allow_repo_config=True
    cfg = ConfigLoader.load(scan_root=repo_dir, allow_repo_config=True)

    assert cfg.repo_config_loaded is True
    # Benign preferences like min_severity and format are applied
    assert cfg.min_severity == Severity.HIGH
    assert cfg.format == "json"

    # Security controls MUST remain locked: ignored_paths, disabled_rules and AI settings rejected
    assert "src" not in cfg.ignored_paths
    assert "tests" not in cfg.ignored_paths
    assert len(cfg.disabled_rules) == 0
    assert cfg.enable_ai is False
    assert cfg.ai_endpoint == "http://localhost:11434"


def test_explicit_trusted_config_path_allows_admin_overrides(tmp_path: Path):
    """Verify that an explicitly supplied --config path is trusted for developer-authorized overrides."""
    admin_config = tmp_path / "admin.yaml"
    admin_config.write_text("""
disabled_rules:
  - SEC-008
ai:
  enabled: true
  endpoint: http://localhost:11434
""", encoding="utf-8")

    cfg = ConfigLoader.load(config_path=admin_config)
    assert "SEC-008" in cfg.disabled_rules
    assert cfg.enable_ai is True


def test_remediation_rejects_path_traversal(tmp_path: Path):
    """Verify that remediation engine rejects paths attempting ../ traversal or absolute paths outside root."""
    authorized_root = tmp_path / "project"
    authorized_root.mkdir()

    sensitive_outside = tmp_path / "sensitive.txt"
    sensitive_outside.write_text("subprocess.run(cmd, shell=True)\n", encoding="utf-8")

    # Create finding pointing outside the authorized project root
    finding = Finding(
        rule_id="SAST-001",
        title="Command Injection",
        description="shell=True",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(
            file_path="../sensitive.txt",
            line_start=1,
            snippet="subprocess.run(cmd, shell=True)",
        ),
        remediation=RemediationRecipe(
            recipe_id="RECIPE-SUBPROCESS-SHELL-FALSE",
            title="Set shell=False",
            description="Use shell=False",
            can_auto_fix=True,
        ),
    )

    rem_engine = RemediationEngine()
    # Non-interactive attempt to patch
    applied = rem_engine.apply_interactive(
        findings=[finding],
        target_root=authorized_root,
        non_interactive=True,
    )

    # Must be rejected; 0 fixes applied
    assert applied == 0
    # Outside file must remain completely untouched
    assert "shell=True" in sensitive_outside.read_text(encoding="utf-8")


def test_remediation_rejects_absolute_path_outside_root(tmp_path: Path):
    """Verify that remediation engine rejects absolute file paths outside the authorized root."""
    authorized_root = tmp_path / "project"
    authorized_root.mkdir()

    outside_file = tmp_path / "system_file.py"
    outside_file.write_text("import yaml\nyaml.load(f)\n", encoding="utf-8")

    finding = Finding(
        rule_id="SAST-004",
        title="Insecure YAML",
        description="yaml.load",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(
            file_path=str(outside_file),  # Absolute path
            line_start=2,
            snippet="yaml.load(f)",
        ),
        remediation=RemediationRecipe(
            recipe_id="RECIPE-YAML-SAFE-LOAD",
            title="Use safe_load",
            description="Replace yaml.load with yaml.safe_load",
            can_auto_fix=True,
        ),
    )

    rem_engine = RemediationEngine()
    applied = rem_engine.apply_interactive(
        findings=[finding],
        target_root=authorized_root,
        non_interactive=True,
    )

    assert applied == 0
    assert "yaml.load(f)" in outside_file.read_text(encoding="utf-8")


def test_remediation_rejects_symlink_escaping_root(tmp_path: Path):
    """Verify that remediation engine rejects symlinks whose targets escape the project root."""
    authorized_root = tmp_path / "project"
    authorized_root.mkdir()

    outside_target = tmp_path / "victim.py"
    outside_target.write_text("subprocess.run(cmd, shell=True)\n", encoding="utf-8")

    link_path = authorized_root / "link_to_victim.py"
    try:
        link_path.symlink_to(outside_target)
    except (OSError, NotImplementedError):
        pytest.skip("Operating system does not allow creating symlinks in current environment.")

    finding = Finding(
        rule_id="SAST-001",
        title="Command Injection",
        description="shell=True",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(
            file_path="link_to_victim.py",
            line_start=1,
            snippet="subprocess.run(cmd, shell=True)",
        ),
        remediation=RemediationRecipe(
            recipe_id="RECIPE-SUBPROCESS-SHELL-FALSE",
            title="Set shell=False",
            description="Use shell=False",
            can_auto_fix=True,
        ),
    )

    rem_engine = RemediationEngine()
    applied = rem_engine.apply_interactive(
        findings=[finding],
        target_root=authorized_root,
        non_interactive=True,
    )

    assert applied == 0
    assert "shell=True" in outside_target.read_text(encoding="utf-8")


def test_rich_markup_injection_resilience():
    """Verify that malicious or malformed Rich markup tags in findings never crash or spoof the reporter."""
    finding = Finding(
        rule_id="SEC-001",
        title="[bold red]SPOOFED TITLE[/bold red] [link=http://malicious.link]Click[/link] [unknown_style]",
        description="Description with unmatched [/closing] tags and [not_a_valid_tag]",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        category=Category.SECRETS,
        location=Location(
            file_path="src/app[special_name].py",
            line_start=10,
            snippet="x = 'test'",
        ),
        cwe="[CWE-798]",
        remediation=RemediationRecipe(
            recipe_id="RECIPE-TEST",
            title="Fix [tag]",
            description="Description with [another_tag]",
            can_auto_fix=True,
        ),
    )
    result = ScanResult(target="repo[untrusted_name]", findings=[finding])

    # Must render without throwing rich.errors.MarkupError or crashing
    try:
        RichReporter.print_scan_summary(result)
    except Exception as e:
        pytest.fail(f"RichReporter crashed on untrusted markup: {e}")
