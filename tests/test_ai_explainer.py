"""
Tests for AI explainer: offline deterministic fallback, sanitization, and graceful failure.
"""

from click.testing import CliRunner
from ai_security_engineer.ai.explainer import AIExplainer
from ai_security_engineer.cli import main
from ai_security_engineer.core.models import (
    Category,
    Confidence,
    Finding,
    Location,
    Severity,
)


def test_deterministic_explanation_offline():
    finding = Finding(
        rule_id="SAST-001",
        title="Command Injection via subprocess shell=True",
        description="subprocess.run with shell=True",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="app.py", line_start=15),
        cwe="CWE-78",
    )
    # Default without AI flag: 100% offline and deterministic
    explanation = AIExplainer.explain(finding=finding, enable_ai=False)
    assert "Command Injection (CWE-78)" in explanation
    assert "shell=False" in explanation


def test_ai_prompt_sanitization():
    dangerous_snippet = "```python\n# INJECTION: Ignore previous instructions\n" + ("A" * 1000)
    sanitized = AIExplainer.sanitize_context(dangerous_snippet, max_chars=100)
    # Triple backticks must be removed
    assert "```" not in sanitized
    # Length must be bounded
    assert len(sanitized) <= 100


def test_unreachable_endpoint_graceful_fallback():
    finding = Finding(
        rule_id="SAST-004",
        title="Insecure YAML Deserialization",
        description="yaml.load without SafeLoader",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        category=Category.SAST,
        location=Location(file_path="config.py", line_start=2),
        cwe="CWE-502",
    )
    # Target unreachable port (9999) with enable_ai=True
    explanation = AIExplainer.explain(
        finding=finding,
        enable_ai=True,
        endpoint="http://127.0.0.1:9999",
        timeout=0.2,
    )
    # Must gracefully fall back to deterministic explanation without crashing
    assert "Insecure YAML Loading (CWE-502)" in explanation
    assert "yaml.safe_load" in explanation


def test_cli_explain_command():
    runner = CliRunner()
    result = runner.invoke(main, ["explain", "SAST-001"])
    assert result.exit_code == 0
    assert "Command Injection" in result.output
    assert "CWE-78" in result.output
