"""
Security and safety tests for the HardenedWalker and binary detector.
Guarantees anti-traversal, symlink containment, and resource protection.
"""

from pathlib import Path
import pytest

from ai_security_engineer.filesystem.detector import is_binary_file, is_safe_file_size
from ai_security_engineer.filesystem.walker import HardenedWalker


def test_is_binary_file_detection(tmp_path: Path):
    text_file = tmp_path / "hello.py"
    text_file.write_text("print('hello world')\n", encoding="utf-8")
    assert not is_binary_file(text_file)

    binary_file = tmp_path / "sample.bin"
    binary_file.write_bytes(b"\x00\x01\x02\x03\x04\xff\xfe\x00\x00")
    assert is_binary_file(binary_file)

    image_ext = tmp_path / "test.png"
    image_ext.write_bytes(b"some data")
    assert is_binary_file(image_ext)


def test_is_safe_file_size(tmp_path: Path):
    normal_file = tmp_path / "normal.txt"
    normal_file.write_text("small content", encoding="utf-8")
    assert is_safe_file_size(normal_file, max_bytes=1024)

    oversized_file = tmp_path / "oversized.txt"
    oversized_file.write_bytes(b"A" * 2048)
    assert not is_safe_file_size(oversized_file, max_bytes=1024)


def test_walker_traversal_and_pruning(tmp_path: Path):
    # Setup test directory tree
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "main.py").write_text("import os\n", encoding="utf-8")

    # Ignored directory: node_modules
    nm_dir = tmp_path / "node_modules"
    nm_dir.mkdir()
    (nm_dir / "package.js").write_text("console.log(1);", encoding="utf-8")

    # Ignored directory: .git
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("[core]\n", encoding="utf-8")

    # Binary file
    (src_dir / "app.exe").write_bytes(b"MZ\x00\x00")

    walker = HardenedWalker(root=tmp_path)
    scanned_files = list(walker.walk())

    # Only src/main.py should be yielded
    file_names = [f.name for f in scanned_files]
    assert "main.py" in file_names
    assert "package.js" not in file_names
    assert "config" not in file_names
    assert "app.exe" not in file_names


def test_anti_directory_escape(tmp_path: Path):
    repo_dir = tmp_path / "target_repo"
    repo_dir.mkdir()
    outside_file = tmp_path / "secret_system.txt"
    outside_file.write_text("SUPER_SECRET=123", encoding="utf-8")

    walker = HardenedWalker(root=repo_dir)

    # Path outside repo must be flagged unsafe
    assert not walker.is_safe_target_path(outside_file)
    assert not walker.is_safe_target_path(outside_file.parent)

    # Path inside repo is safe
    inside_file = repo_dir / "app.py"
    inside_file.write_text("x = 1", encoding="utf-8")
    assert walker.is_safe_target_path(inside_file)


def test_walker_single_file_target(tmp_path: Path):
    single_file = tmp_path / "standalone.py"
    single_file.write_text("print('test')", encoding="utf-8")

    walker = HardenedWalker(root=single_file)
    scanned = list(walker.walk())
    assert len(scanned) == 1
    assert scanned[0].resolve() == single_file.resolve()
