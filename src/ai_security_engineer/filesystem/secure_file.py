"""
Shared Secure File Access Utility for AI Security Engineer.

Provides canonical containment validation and secure file-reading operations
to prevent directory traversal (CWE-22) and symlink escape vulnerabilities.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import IO, Iterator, Optional, Union


class PathTraversalSecurityError(SecurityError if "SecurityError" in globals() else ValueError):
    """Raised when a candidate path escapes its designated trusted root boundary."""
    pass


def validate_path_containment(
    candidate_path: Union[str, Path],
    trusted_root: Optional[Union[str, Path]] = None,
    allow_uncontained_fallback: bool = False,
) -> Path:
    """
    Validate that candidate_path canonically resides within trusted_root.

    Security Guarantees:
    - Resolves symlinks and relative path sequences (../) via Path.resolve().
    - Enforces canonical directory boundary containment via Path.is_relative_to().
    - Defends against symlink escape attacks by resolving to real filesystem target.
    - Rejects paths outside trusted_root unless allow_uncontained_fallback is True.

    Residual TOCTOU Limitation:
    - In concurrent multi-process environments, an attacker with write access to the
      filesystem could swap a path component between resolution and subsequent file
      descriptor operations. For high-assurance isolation, target scan trees should
      be mounted read-only or restrict concurrent local workspace mutation.
    """
    cand = Path(candidate_path)

    if trusted_root is not None:
        resolved_root = Path(trusted_root).resolve()
        resolved_cand = cand.resolve()

        # Enforce canonical containment check
        if not resolved_cand.is_relative_to(resolved_root) and resolved_cand != resolved_root:
            raise PathTraversalSecurityError(
                f"Path traversal detected: Candidate '{candidate_path}' resolves to "
                f"'{resolved_cand}', which escapes trusted root '{resolved_root}'."
            )
        return resolved_cand

    # If no trusted root is supplied, containment cannot be formally verified.
    if allow_uncontained_fallback:
        return cand.resolve()

    raise ValueError(
        f"Cannot establish path containment for '{candidate_path}': No trusted root directory was provided."
    )


def safe_read_text(
    file_path: Union[str, Path],
    trusted_root: Optional[Union[str, Path]] = None,
    encoding: str = "utf-8",
    errors: str = "replace",
    allow_uncontained_fallback: bool = True,
    raise_on_escape: bool = False,
) -> str:
    """
    Safely read text content of a file after canonical path containment validation.

    Returns the file content if valid. Returns empty string if file is missing,
    unreadable, or uncontained (unless raise_on_escape is True).
    """
    try:
        if trusted_root is not None:
            resolved_root = Path(trusted_root).resolve()
            resolved_file = Path(file_path).resolve()
            if not resolved_file.is_relative_to(resolved_root) and resolved_file != resolved_root:
                if raise_on_escape:
                    raise PathTraversalSecurityError(
                        f"Path traversal detected: '{file_path}' resolves outside '{trusted_root}'."
                    )
                return ""
            target = resolved_file
        else:
            if not allow_uncontained_fallback:
                raise ValueError("No trusted root provided and allow_uncontained_fallback is False.")
            target = Path(file_path).resolve()

        if not target.is_file():
            return ""

        return target.read_text(encoding=encoding, errors=errors)

    except PathTraversalSecurityError:
        if raise_on_escape:
            raise
        return ""
    except (OSError, PermissionError, ValueError):
        return ""


def safe_read_bytes(
    file_path: Union[str, Path],
    trusted_root: Optional[Union[str, Path]] = None,
    allow_uncontained_fallback: bool = True,
    raise_on_escape: bool = False,
) -> bytes:
    """
    Safely read binary content of a file after canonical path containment validation.
    """
    try:
        if trusted_root is not None:
            resolved_root = Path(trusted_root).resolve()
            resolved_file = Path(file_path).resolve()
            if not resolved_file.is_relative_to(resolved_root) and resolved_file != resolved_root:
                if raise_on_escape:
                    raise PathTraversalSecurityError(
                        f"Path traversal detected: '{file_path}' resolves outside '{trusted_root}'."
                    )
                return b""
            target = resolved_file
        else:
            if not allow_uncontained_fallback:
                raise ValueError("No trusted root provided and allow_uncontained_fallback is False.")
            target = Path(file_path).resolve()

        if not target.is_file():
            return b""

        return target.read_bytes()

    except PathTraversalSecurityError:
        if raise_on_escape:
            raise
        return b""
    except (OSError, PermissionError, ValueError):
        return b""


@contextlib.contextmanager
def safe_open(
    file_path: Union[str, Path],
    mode: str = "r",
    trusted_root: Optional[Union[str, Path]] = None,
    encoding: Optional[str] = None,
    errors: Optional[str] = None,
    allow_uncontained_fallback: bool = True,
) -> Iterator[IO]:
    """
    Safely open a file stream within a context manager after canonical path containment check.
    """
    if trusted_root is not None:
        resolved_root = Path(trusted_root).resolve()
        resolved_file = Path(file_path).resolve()
        if not resolved_file.is_relative_to(resolved_root) and resolved_file != resolved_root:
            raise PathTraversalSecurityError(
                f"Path traversal detected: '{file_path}' resolves outside trusted root '{trusted_root}'."
            )
        target = resolved_file
    else:
        if not allow_uncontained_fallback:
            raise ValueError("No trusted root provided and allow_uncontained_fallback is False.")
        target = Path(file_path).resolve()

    kwargs = {}
    if "b" not in mode:
        if encoding is not None:
            kwargs["encoding"] = encoding
        else:
            kwargs["encoding"] = "utf-8"
        if errors is not None:
            kwargs["errors"] = errors
        else:
            kwargs["errors"] = "replace"

    f = open(target, mode, **kwargs)
    try:
        yield f
    finally:
        f.close()
