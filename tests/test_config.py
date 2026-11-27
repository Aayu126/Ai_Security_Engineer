"""
Tests for safe YAML configuration loading and security controls.
"""

from pathlib import Path
from ai_security_engineer.config import ConfigLoader, AISecurityEngineerConfig
from ai_security_engineer.core.models import Severity


def test_default_config_fallback(tmp_path: Path):
    cfg = ConfigLoader.load(scan_root=tmp_path)
    assert isinstance(cfg, AISecurityEngineerConfig)
    assert cfg.min_severity == Severity.LOW
    assert cfg.fail_on == Severity.HIGH
    assert cfg.max_file_size_bytes == 5 * 1024 * 1024


def test_valid_yaml_config(tmp_path: Path):
    cfg_file = tmp_path / ".ai_security_engineer.yaml"
    cfg_file.write_text("""
min_severity: HIGH
fail_on: CRITICAL
format: json
max_file_size_bytes: 10485760
ignored_paths:
  - tests/fixtures
disabled_rules:
  - SAST005
ai:
  enabled: true
  endpoint: http://127.0.0.1:11434
  model: codellama
""", encoding="utf-8")

    cfg = ConfigLoader.load(config_path=cfg_file)
    assert cfg.min_severity == Severity.HIGH
    assert cfg.fail_on == Severity.CRITICAL
    assert cfg.format == "json"
    assert cfg.max_file_size_bytes == 10485760
    assert "tests/fixtures" in cfg.ignored_paths
    assert "SAST005" in cfg.disabled_rules
    assert cfg.enable_ai is True
    assert cfg.ai_endpoint == "http://127.0.0.1:11434"


def test_safe_load_prevents_code_execution(tmp_path: Path):
    # Exploitative YAML string attempting Python object instantiation
    malicious_yaml = tmp_path / "exploit.yaml"
    malicious_yaml.write_text("exploit: !!python/object/apply:os.system ['echo hacked']", encoding="utf-8")

    # safe_load must raise a constructor error or fail safely without executing
    cfg = ConfigLoader.load(config_path=malicious_yaml)
    assert isinstance(cfg, AISecurityEngineerConfig)
    # The default config must be returned safely
    assert cfg.min_severity == Severity.LOW
