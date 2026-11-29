"""
Tests for AI Security Engineer CLI commands, options, and exit codes.
"""

from unittest.mock import MagicMock, patch
import urllib.request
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


def test_cli_doctor_with_http_proxy(monkeypatch):
    """Verify doctor command ignores HTTP_PROXY and does not connect to the proxy."""
    monkeypatch.setenv("HTTP_PROXY", "http://malicious-proxy.local:8080")
    monkeypatch.setenv("http_proxy", "http://malicious-proxy.local:8080")

    captured_handlers = []
    original_build_opener = urllib.request.build_opener

    def fake_build_opener(*handlers):
        for h in handlers:
            captured_handlers.append(h)
        opener = original_build_opener(*handlers)
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = None
        opener.open = MagicMock(return_value=mock_resp)
        return opener

    with patch("urllib.request.build_opener", side_effect=fake_build_opener):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor"])
        assert result.exit_code == 0
        assert "Local AI (Ollama)" in result.output
        assert "DETECTED" in result.output

    proxy_handlers = [h for h in captured_handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert proxy_handlers[0].proxies == {}


def test_cli_doctor_with_https_proxy(monkeypatch):
    """Verify doctor command ignores HTTPS_PROXY and does not connect to the proxy."""
    monkeypatch.setenv("HTTPS_PROXY", "https://malicious-proxy.local:8443")
    monkeypatch.setenv("https_proxy", "https://malicious-proxy.local:8443")

    captured_handlers = []
    original_build_opener = urllib.request.build_opener

    def fake_build_opener(*handlers):
        for h in handlers:
            captured_handlers.append(h)
        opener = original_build_opener(*handlers)
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = None
        opener.open = MagicMock(return_value=mock_resp)
        return opener

    with patch("urllib.request.build_opener", side_effect=fake_build_opener):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor"])
        assert result.exit_code == 0

    proxy_handlers = [h for h in captured_handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert proxy_handlers[0].proxies == {}


def test_cli_doctor_with_all_proxy(monkeypatch):
    """Verify doctor command ignores ALL_PROXY and does not connect to the proxy."""
    monkeypatch.setenv("ALL_PROXY", "socks5://malicious-proxy.local:1080")
    monkeypatch.setenv("all_proxy", "socks5://malicious-proxy.local:1080")

    captured_handlers = []
    original_build_opener = urllib.request.build_opener

    def fake_build_opener(*handlers):
        for h in handlers:
            captured_handlers.append(h)
        opener = original_build_opener(*handlers)
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = None
        opener.open = MagicMock(return_value=mock_resp)
        return opener

    with patch("urllib.request.build_opener", side_effect=fake_build_opener):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor"])
        assert result.exit_code == 0

    proxy_handlers = [h for h in captured_handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    assert proxy_handlers[0].proxies == {}


def test_cli_doctor_successful_ollama_probe():
    """Verify doctor correctly reports DETECTED when local Ollama responds with 200."""
    original_build_opener = urllib.request.build_opener

    def fake_build_opener(*handlers):
        opener = original_build_opener(*handlers)
        mock_resp = MagicMock()
        mock_resp.status = 200
        mock_resp.__enter__.return_value = mock_resp
        mock_resp.__exit__.return_value = None
        opener.open = MagicMock(return_value=mock_resp)
        return opener

    with patch("urllib.request.build_opener", side_effect=fake_build_opener):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor"])
        assert result.exit_code == 0
        assert "Local Ollama service" in result.output
        assert "DETECTED" in result.output


def test_cli_doctor_unavailable_ollama_probe():
    """Verify doctor handles offline Ollama gracefully with OFFLINE status and zero exit code."""
    original_build_opener = urllib.request.build_opener

    def fake_build_opener(*handlers):
        opener = original_build_opener(*handlers)
        opener.open = MagicMock(side_effect=OSError("Connection refused"))
        return opener

    with patch("urllib.request.build_opener", side_effect=fake_build_opener):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor"])
        assert result.exit_code == 0
        assert "OFFLINE" in result.output
        assert "System health check complete" in result.output
