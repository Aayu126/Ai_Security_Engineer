"""
Base scanner interface and contract for all Kavachly audit scanners.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Optional

from kavachly.config import KavachlyConfig
from kavachly.core.engine import RuleDefinition
from kavachly.core.models import Category, Finding


class BaseScanner(ABC):
    """
    Abstract base class for security scanner modules.
    """

    def __init__(self, config: Optional[KavachlyConfig] = None) -> None:
        self.config = config or KavachlyConfig()

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the scanner."""
        pass

    @property
    @abstractmethod
    def category(self) -> Category:
        """Primary audit category."""
        pass

    @abstractmethod
    def get_rules(self) -> List[RuleDefinition]:
        """Return all rule definitions managed by this scanner."""
        pass

    @abstractmethod
    def scan_file(self, file_path: Path, target_root: Path) -> List[Finding]:
        """Scan a single file and return discovered security findings."""
        pass
