"""
Tests for technology and ecosystem detection.
"""

from pathlib import Path
from ai_security_engineer.detection.tech import TechDetector


def test_tech_detection_python_repo(tmp_path: Path):
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM python:3.11-slim\n", encoding="utf-8")

    sample_files = [
        tmp_path / "main.py",
        tmp_path / "requirements.txt",
        tmp_path / "Dockerfile",
    ]

    stack = TechDetector.detect(root=tmp_path, sample_files=sample_files)

    assert "Python" in stack.languages
    assert any("requirements.txt" in lock for lock in stack.lockfiles)
    assert stack.has_docker is True
    assert stack.file_counts_by_extension.get(".py") == 1


def test_tech_detection_node_repo(tmp_path: Path):
    (tmp_path / "index.ts").write_text("console.log('hi');", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")

    sample_files = [
        tmp_path / "index.ts",
        tmp_path / "package-lock.json",
    ]

    stack = TechDetector.detect(root=tmp_path, sample_files=sample_files)

    assert "TypeScript" in stack.languages
    assert any("package-lock.json" in lock for lock in stack.lockfiles)
