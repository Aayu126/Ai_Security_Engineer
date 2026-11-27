"""
Hardened filesystem utilities for secure, local-first repository scanning.
"""

from kavachly.filesystem.detector import is_binary_file, is_safe_file_size
from kavachly.filesystem.walker import HardenedWalker

__all__ = ["HardenedWalker", "is_binary_file", "is_safe_file_size"]
