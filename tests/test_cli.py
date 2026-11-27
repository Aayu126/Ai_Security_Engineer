"""
Tests for AI Security Engineer CLI commands, options, and exit codes.
"""

from click.testing import CliRunner
from ai_security_engineer.cli import main
from ai_security_engineer import __version__


def test_cli_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_cli_rules():
    runner = CliRunner()
    result = runner.invoke(main, ["rules"])
    assert result.exit_code == 0
    assert "Rule Catalog" in result.output


def test_cli_doctor():
    runner = CliRunner()
    result = runner.invoke(main, ["doctor"])
    assert result.exit_code == 0
    assert "Diagnostic Health Check" in result.output
    assert "Python Runtime" in result.output


def test_cli_detect(tmp_path):
    (tmp_path / "index.js").write_text("console.log('test');", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(main, ["detect", str(tmp_path)])
    assert result.exit_code == 0
    assert "JavaScript" in result.output


def test_cli_scan_clean_dir(tmp_path):
    (tmp_path / "clean.py").write_text("x = 10\n", encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(main, ["scan", str(tmp_path), "--format", "json"])
    assert result.exit_code == 0
    assert '"findings": []' in result.output
    assert '"files_scanned": 1' in result.output
