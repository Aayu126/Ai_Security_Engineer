"""
Audit engine coordinator that orchestrates scanners across collected repository files.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from ai_security_engineer.config import AISecurityEngineerConfig
from ai_security_engineer.core.models import Category, Finding, ScanResult, Severity


@dataclass
class RuleDefinition:
    """Registered security rule catalog entry."""
    rule_id: str
    category: Category
    severity: Severity
    title: str
    description: str
    cwe: str = ""


class AuditEngine:
    """
    Coordinates execution of SAST, Secrets, and SCA scanners.
    """

    def __init__(self, config: Optional[AISecurityEngineerConfig] = None) -> None:
        self.config = config or AISecurityEngineerConfig()
        self.scanners: List[Any] = []
        self._initialize_scanners()

    def _initialize_scanners(self) -> None:
        """Dynamically load active scanner modules."""
        # Scanner modules will be loaded here as they are implemented
        try:
            from ai_security_engineer.scanners.secrets.scanner import SecretsScanner
            self.scanners.append(SecretsScanner(config=self.config))
        except ImportError:
            pass

        try:
            from ai_security_engineer.scanners.sast.scanner import SASTScanner
            self.scanners.append(SASTScanner(config=self.config))
        except ImportError:
            pass

        try:
            from ai_security_engineer.scanners.sca.scanner import SCAScanner
            self.scanners.append(SCAScanner(config=self.config))
        except ImportError:
            pass

        try:
            from ai_security_engineer.scanners.mobile.scanner import MobileScanner
            self.scanners.append(MobileScanner(config=self.config))
        except ImportError:
            pass

    def get_all_rules(self) -> List[RuleDefinition]:
        """Aggregate all rule definitions across registered scanners."""
        all_rules: List[RuleDefinition] = []
        for scanner in self.scanners:
            if hasattr(scanner, "get_rules"):
                all_rules.extend(scanner.get_rules())
        return all_rules

    def run(self, target: Path, files: List[Path]) -> ScanResult:
        """
        Execute all active scanners across target files.
        """
        result = ScanResult(target=str(target))

        for file_path in files:
            for scanner in self.scanners:
                try:
                    findings = scanner.scan_file(file_path, target_root=target)
                    for f in findings:
                        # Skip if rule is disabled in config
                        if f.rule_id in self.config.disabled_rules:
                            continue
                        result.findings.append(f)
                except Exception as e:
                    result.errors.append(f"Error scanning {file_path.name} with {scanner.__class__.__name__}: {str(e)}")

        # Deduplicate findings based on deterministic fingerprint
        seen_ids: Set[str] = set()
        deduped_findings: List[Finding] = []
        for f in result.findings:
            if f.id not in seen_ids:
                seen_ids.add(f.id)
                deduped_findings.append(f)

        # Sort findings descending by severity rank
        deduped_findings.sort(key=lambda f: f.severity.rank, reverse=True)
        result.findings = deduped_findings
        return result
