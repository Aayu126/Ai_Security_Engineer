"""
Hardened filesystem utilities for secure, local-first repository scanning.
"""

from ai_security_engineer.filesystem.detector import is_binary_file, is_safe_file_size
from ai_security_engineer.filesystem.secure_file import (
    PathTraversalSecurityError,
    safe_open,
    safe_read_bytes,
    safe_read_text,
    validate_path_containment,
)
from ai_security_engineer.filesystem.walker import HardenedWalker

__all__ = [
    "HardenedWalker",
    "is_binary_file",
    "is_safe_file_size",
    "PathTraversalSecurityError",
    "safe_open",
    "safe_read_bytes",
    "safe_read_text",
    "validate_path_containment",
]
