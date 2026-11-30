"""
Safe configuration loader with fail-safe defaults and strict YAML security controls.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
import yaml

from ai_security_engineer.core.models import Severity

DEFAULT_CONFIG_FILENAME = ".ai_security_engineer.yaml"


@dataclass
class AISecurityEngineerConfig:
    """Validated runtime configuration."""
    min_severity: Severity = Severity.LOW
    fail_on: Optional[Severity] = Severity.HIGH
    format: str = "table"
    max_file_size_bytes: int = 5 * 1024 * 1024  # 5 MB
    ignored_paths: Set[str] = field(default_factory=lambda: {
        ".git", ".venv", "venv", "node_modules", "dist", "build", "target", "__pycache__"
    })
    disabled_rules: Set[str] = field(default_factory=set)
    enable_ai: bool = False
    ai_endpoint: str = "http://localhost:11434"
    ai_model: str = "llama3.2"
    repo_config_detected: bool = False
    repo_config_loaded: bool = False


# Backward-compatibility alias
KavachlyConfig = AISecurityEngineerConfig


class ConfigLoader:
    """
    Safely loads and validates AI Security Engineer configuration files.

    Security Guarantees (KAV-SEC-02):
    - Never automatically loads .ai_security_engineer.yaml from untrusted scan targets.
    - Requires an explicit, trusted configuration path via --config.
    - If repo config is allowed with --allow-repo-config, it cannot disable
      security rules or change AI endpoints/flags without explicit trusted config.
    - Exclusively uses yaml.safe_load() to prevent Python object deserialization (CWE-502).
    """

    @classmethod
    def load(
        cls,
        config_path: Optional[Path] = None,
        allow_repo_config: bool = False,
        scan_root: Optional[Path] = None,
    ) -> AISecurityEngineerConfig:
        config = AISecurityEngineerConfig()

        target_file: Optional[Path] = None
        is_trusted = False

        if scan_root and (scan_root / DEFAULT_CONFIG_FILENAME).is_file():
            config.repo_config_detected = True

        if config_path and config_path.is_file():
            target_file = config_path.resolve()
            is_trusted = True
        elif allow_repo_config and scan_root and (scan_root / DEFAULT_CONFIG_FILENAME).is_file():
            candidate = (scan_root / DEFAULT_CONFIG_FILENAME).resolve()
            root_canon = scan_root.resolve()
            if not candidate.is_relative_to(root_canon) and candidate != root_canon:
                return config
            target_file = candidate
            is_trusted = False
            config.repo_config_loaded = True

        if not target_file:
            return config

        try:
            target_canon = target_file.resolve()
            if not is_trusted and scan_root:
                root_canon = scan_root.resolve()
                if not target_canon.is_relative_to(root_canon) and target_canon != root_canon:
                    return config
            with open(target_canon, "r", encoding="utf-8") as f:
                # SAFE LOAD ONLY: Never use yaml.load
                data = yaml.safe_load(f)

            if not isinstance(data, dict):
                return config

            # Parse severity
            if "min_severity" in data:
                val = str(data["min_severity"]).upper()
                if val in Severity.__members__:
                    config.min_severity = Severity(val)

            if "fail_on" in data:
                val = str(data["fail_on"]).upper()
                if val in Severity.__members__:
                    config.fail_on = Severity(val)
                elif val == "NONE":
                    config.fail_on = None

            if "format" in data and str(data["format"]).lower() in {"table", "json", "sarif", "markdown"}:
                config.format = str(data["format"]).lower()

            if "max_file_size_bytes" in data and isinstance(data["max_file_size_bytes"], int):
                if data["max_file_size_bytes"] > 0:
                    config.max_file_size_bytes = data["max_file_size_bytes"]

            # NEW-04: Only trusted configuration can modify ignored_paths to prevent untrusted repo configs from suppressing scans
            if "ignored_paths" in data and isinstance(data["ignored_paths"], list):
                if is_trusted:
                    config.ignored_paths.update(str(p).strip() for p in data["ignored_paths"] if str(p).strip())

            # KAV-SEC-02: Only trusted configuration can disable security rules
            if "disabled_rules" in data and isinstance(data["disabled_rules"], list):
                if is_trusted:
                    config.disabled_rules.update(str(r).strip() for r in data["disabled_rules"] if str(r).strip())

            # KAV-SEC-02: Only trusted configuration can modify AI settings or endpoints
            if "ai" in data and isinstance(data["ai"], dict):
                if is_trusted:
                    ai_data = data["ai"]
                    config.enable_ai = bool(ai_data.get("enabled", False))
                    if "endpoint" in ai_data:
                        config.ai_endpoint = str(ai_data["endpoint"]).strip()
                    if "model" in ai_data:
                        config.ai_model = str(ai_data["model"]).strip()

        except Exception:
            # Fall back safely to standard defaults if YAML is malformed or corrupted
            return AISecurityEngineerConfig()

        return config
