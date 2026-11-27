"""
Local-first, static technology and ecosystem detection.
Identifies languages, frameworks, and package ecosystems without running any code.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Set


@dataclass
class DetectedTechStack:
    """Detected technology stack of the scanned target."""
    languages: List[str] = field(default_factory=list)
    frameworks: List[str] = field(default_factory=list)
    package_managers: List[str] = field(default_factory=list)
    lockfiles: List[str] = field(default_factory=list)
    has_docker: bool = False
    has_ci_cd: bool = False
    file_counts_by_extension: Dict[str, int] = field(default_factory=dict)

    def summary(self) -> str:
        parts = []
        if self.languages:
            parts.append(f"Languages: {', '.join(self.languages)}")
        if self.frameworks:
            parts.append(f"Frameworks: {', '.join(self.frameworks)}")
        if self.lockfiles:
            parts.append(f"Lockfiles: {', '.join(self.lockfiles)}")
        if self.has_docker:
            parts.append("Docker: Yes")
        if self.has_ci_cd:
            parts.append("CI/CD: Yes")
        return " | ".join(parts) if parts else "Generic / Unknown"


class TechDetector:
    """
    Analyzes project layout statically to determine active tech stack.
    """

    LANGUAGE_EXTENSIONS: Dict[str, str] = {
        ".py": "Python",
        ".js": "JavaScript",
        ".jsx": "JavaScript",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".go": "Go",
        ".rs": "Rust",
        ".java": "Java",
        ".kt": "Kotlin",
        ".rb": "Ruby",
        ".php": "PHP",
        ".cs": "C#",
        ".cpp": "C++",
        ".c": "C",
        ".sh": "Shell",
    }

    LOCKFILE_MAP: Dict[str, str] = {
        "requirements.txt": "pip (Python)",
        "Pipfile.lock": "pipenv (Python)",
        "poetry.lock": "poetry (Python)",
        "pyproject.toml": "PEP 518 (Python)",
        "package-lock.json": "npm (Node.js)",
        "yarn.lock": "yarn (Node.js)",
        "pnpm-lock.yaml": "pnpm (Node.js)",
        "go.mod": "go modules (Go)",
        "go.sum": "go checksum (Go)",
        "Cargo.lock": "cargo (Rust)",
        "Cargo.toml": "cargo (Rust)",
        "pom.xml": "maven (Java)",
        "build.gradle": "gradle (Java)",
        "Gemfile.lock": "bundler (Ruby)",
        "composer.lock": "composer (PHP)",
    }

    @classmethod
    def detect(cls, root: Path, sample_files: List[Path]) -> DetectedTechStack:
        """
        Detect stack using gathered files and root directory inspection.
        """
        detected_languages: Set[str] = set()
        detected_frameworks: Set[str] = set()
        detected_lockfiles: Set[str] = set()
        file_counts: Dict[str, int] = {}
        has_docker = False
        has_ci_cd = False

        # 1. Extension counting
        for file_path in sample_files:
            ext = file_path.suffix.lower()
            if ext:
                file_counts[ext] = file_counts.get(ext, 0) + 1
                if ext in cls.LANGUAGE_EXTENSIONS:
                    detected_languages.add(cls.LANGUAGE_EXTENSIONS[ext])

            name = file_path.name.lower()
            if "dockerfile" in name or name == "docker-compose.yml" or name == "compose.yaml":
                has_docker = True

            if ".github" in file_path.parts or ".gitlab-ci.yml" in file_path.name:
                has_ci_cd = True

            # Match lockfiles
            for lock_name, ecosystem in cls.LOCKFILE_MAP.items():
                if file_path.name == lock_name:
                    detected_lockfiles.add(f"{lock_name} [{ecosystem}]")

        # 2. Check root indicators directly if not in sample_files
        if root.is_dir():
            for lock_name, ecosystem in cls.LOCKFILE_MAP.items():
                if (root / lock_name).is_file():
                    detected_lockfiles.add(f"{lock_name} [{ecosystem}]")

            if (root / "Dockerfile").is_file() or (root / "docker-compose.yml").is_file():
                has_docker = True

            if (root / ".github").is_dir() or (root / ".gitlab-ci.yml").is_file():
                has_ci_cd = True

        # 3. Framework heuristics from lockfiles or config
        for lock in detected_lockfiles:
            if "pip" in lock or "poetry" in lock:
                detected_languages.add("Python")
            elif "npm" in lock or "yarn" in lock or "pnpm" in lock:
                detected_languages.add("JavaScript/TypeScript")
            elif "cargo" in lock:
                detected_languages.add("Rust")
            elif "go" in lock:
                detected_languages.add("Go")

        return DetectedTechStack(
            languages=sorted(list(detected_languages)),
            frameworks=sorted(list(detected_frameworks)),
            lockfiles=sorted(list(detected_lockfiles)),
            has_docker=has_docker,
            has_ci_cd=has_ci_cd,
            file_counts_by_extension=file_counts,
        )
