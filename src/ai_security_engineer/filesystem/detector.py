"""
Binary file detection and file size guardrails.
"""

from pathlib import Path
from typing import Optional, Set

# Common binary file extensions to bypass reading entirely
KNOWN_BINARY_EXTENSIONS: Set[str] = {
    ".exe", ".dll", ".so", ".dylib", ".bin", ".iso", ".img",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff",
    ".mp3", ".wav", ".ogg", ".flac", ".mp4", ".mkv", ".avi", ".mov",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".pyc", ".pyo", ".pyd", ".class", ".o", ".a", ".obj",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".wasm", ".db", ".sqlite", ".sqlite3",
}

DEFAULT_MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024  # 5 MB


def is_binary_file(path: Path, sample_size: int = 8192, trusted_root: Optional[Path] = None) -> bool:
    """
    Determine if a file is binary using extension lookup and content sniffing.

    Security Guarantee:
    - Never reads more than sample_size bytes into memory.
    - Prevents OOM crashes when scanning large unknown files.
    - Catches null bytes and high concentrations of non-ASCII control characters.
    - Validates path containment against trusted_root if provided.
    """
    # 1. Quick extension check
    if path.suffix.lower() in KNOWN_BINARY_EXTENSIONS:
        return True

    try:
        resolved_path = path.resolve()
        if trusted_root is not None:
            resolved_root = trusted_root.resolve()
            if not resolved_path.is_relative_to(resolved_root) and resolved_path != resolved_root:
                return True
        with open(resolved_path, "rb") as f:
            chunk = f.read(sample_size)
    except (OSError, PermissionError):
        # Fail safe: if unreadable, treat as non-text to avoid scanner crashes
        return True

    if not chunk:
        return False

    # 2. Check for null bytes (standard binary indicator)
    if b"\x00" in chunk:
        return True

    # 3. Control character ratio check (excluding common whitespace \t, \n, \r)
    text_chars = bytearray({7, 8, 9, 10, 12, 13, 27} | set(range(0x20, 0x100)) - {0x7F})
    non_text = chunk.translate(None, text_chars)

    # If more than 20% non-text characters, classify as binary
    return len(non_text) / len(chunk) > 0.20


def is_safe_file_size(path: Path, max_bytes: int = DEFAULT_MAX_FILE_SIZE_BYTES) -> bool:
    """
    Check if file is within safe memory/processing limits without reading contents.
    """
    try:
        return path.stat().st_size <= max_bytes
    except (OSError, PermissionError):
        return False
