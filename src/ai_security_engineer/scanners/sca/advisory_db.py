"""
Embedded offline vulnerability advisory database for Software Composition Analysis.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Dict, List, Optional, Tuple
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from ai_security_engineer.core.models import Confidence, Severity


@dataclass
class VulnerabilityRange:
    vulnerable_spec: str
    patched_version: str


@dataclass
class VulnerabilityAdvisory:
    cve: str
    package: str
    ecosystem: str
    vulnerable_spec: str
    patched_version: str
    severity: Severity
    title: str
    description: str
    ranges: Optional[List[VulnerabilityRange]] = None

    def get_ranges(self) -> List[VulnerabilityRange]:
        if self.ranges:
            return self.ranges
        return [VulnerabilityRange(vulnerable_spec=self.vulnerable_spec, patched_version=self.patched_version)]


# Curated high-impact offline advisory database for common dependencies
OFFLINE_ADVISORIES: List[VulnerabilityAdvisory] = [
    # Python / PyPI
    VulnerabilityAdvisory(
        cve="CVE-2023-32681",
        package="requests",
        ecosystem="PyPI",
        vulnerable_spec="<2.31.0",
        patched_version="2.31.0",
        severity=Severity.HIGH,
        title="Sensitive Header Leak in Requests via HTTP Redirect",
        description="Unintended leak of Proxy-Authorization header during cross-origin redirect.",
    ),
    VulnerabilityAdvisory(
        cve="CVE-2023-45803",
        package="urllib3",
        ecosystem="PyPI",
        vulnerable_spec="<1.26.18, >=2.0.0,<2.0.7",
        patched_version="1.26.18, 2.0.7",
        severity=Severity.HIGH,
        title="Cookie and Auth Header Leak on Cross-Host Redirects in Urllib3",
        description="Urllib3 forwards sensitive Authorization headers across redirects.",
        ranges=[
            VulnerabilityRange(vulnerable_spec="<1.26.18", patched_version="1.26.18"),
            VulnerabilityRange(vulnerable_spec=">=2.0.0,<2.0.7", patched_version="2.0.7"),
        ],
    ),
    VulnerabilityAdvisory(
        cve="CVE-2023-30861",
        package="flask",
        ecosystem="PyPI",
        vulnerable_spec="<2.2.5, >=2.3.0,<2.3.2",
        patched_version="2.2.5, 2.3.2",
        severity=Severity.HIGH,
        title="Session Cookie Tampering Risk in Flask",
        description="Potential session cookie validation bypass when SECRET_KEY is weak or missing.",
        ranges=[
            VulnerabilityRange(vulnerable_spec="<2.2.5", patched_version="2.2.5"),
            VulnerabilityRange(vulnerable_spec=">=2.3.0,<2.3.2", patched_version="2.3.2"),
        ],
    ),
    VulnerabilityAdvisory(
        cve="CVE-2024-22195",
        package="jinja2",
        ecosystem="PyPI",
        vulnerable_spec="<3.1.3",
        patched_version="3.1.3",
        severity=Severity.MEDIUM,
        title="Server-Side Template Injection (SSTI) / XSS in Jinja2",
        description="XML attribute escaping vulnerability allowing code injection in xmlattr filter.",
    ),
    VulnerabilityAdvisory(
        cve="CVE-2023-49083",
        package="cryptography",
        ecosystem="PyPI",
        vulnerable_spec="<41.0.6",
        patched_version="41.0.6",
        severity=Severity.HIGH,
        title="NULL Pointer Dereference in Cryptography PKCS7 Parsing",
        description="Denial of service and memory corruption when loading malformed PKCS#7 certificates.",
    ),
    # Node.js / npm
    VulnerabilityAdvisory(
        cve="CVE-2021-23337",
        package="lodash",
        ecosystem="npm",
        vulnerable_spec="<4.17.21",
        patched_version="4.17.21",
        severity=Severity.HIGH,
        title="Command Injection / Prototype Pollution in Lodash",
        description="Prototype pollution via template function leading to command injection.",
    ),
    VulnerabilityAdvisory(
        cve="CVE-2024-39338",
        package="axios",
        ecosystem="npm",
        vulnerable_spec="<1.7.4",
        patched_version="1.7.4",
        severity=Severity.HIGH,
        title="Server-Side Request Forgery (SSRF) in Axios",
        description="SSRF vulnerability allowing attackers to bypass origin checks with relative protocol URLs.",
    ),
    VulnerabilityAdvisory(
        cve="CVE-2022-23529",
        package="jsonwebtoken",
        ecosystem="npm",
        vulnerable_spec="<9.0.0",
        patched_version="9.0.0",
        severity=Severity.CRITICAL,
        title="Remote Code Execution in jsonwebtoken verify()",
        description="Arbitrary file write and code execution through untrusted secretOrPublicKey parameters.",
    ),
]


@dataclass
class AdvisoryMatch:
    """Detailed matching result for dependency vulnerability checking."""
    advisory: VulnerabilityAdvisory
    package: str
    version_str: str
    match_type: str  # "exact", "range_overlap", "unverified"
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    patched_version: str


ADVISORY_DB_METADATA: Dict[str, Any] = {
    "source": "Curated subset from GitHub Advisory Database (GHSA) and PyPA Advisory Database",
    "last_updated": "2024-08-01",
    "total_advisories": len(OFFLINE_ADVISORIES),
    "supported_ecosystems": ["PyPI", "npm"],
    "supported_manifests": [
        "requirements.txt (pip)",
        "package-lock.json v2/v3 (npm)",
        "pyproject.toml (PEP 621 / Poetry)",
        "Pipfile / Pipfile.lock (pipenv)",
        "package.json (npm)",
        "yarn.lock (Yarn)",
        "pnpm-lock.yaml (pnpm)",
        "poetry.lock (Poetry)",
    ],
    "is_curated_offline_subset": True,
    "disclaimer": (
        "This database is an offline curated demonstration subset containing 8 high-impact advisories. "
        "It does NOT provide complete vulnerability coverage. Dependencies not flagged are NOT guaranteed safe. "
        "Full production SCA requires live advisory feeds (OSV, NVD, or commercial vulnerability databases)."
    ),
}


def _normalize_version_specifier(ver_str: str, ecosystem: str = "PyPI") -> str:
    """Normalize npm/pypi version ranges to valid SpecifierSet strings."""
    s = ver_str.strip()
    if not s or s in {"*", "latest", "x", "X"}:
        return "*"

    if s.startswith("v") and len(s) > 1 and s[1].isdigit():
        s = s[1:]
    if s.startswith("="):
        s = s.lstrip("=")

    # Handle npm wildcard X.Y.x or X.Y.*
    if re.match(r"^\d+\.\d+\.[xX\*]$", s):
        parts = s.split(".")
        major, minor = int(parts[0]), int(parts[1])
        return f">={major}.{minor}.0,<{major}.{minor + 1}.0"

    # Handle npm wildcard X.x or X.*
    if re.match(r"^\d+\.[xX\*]$", s):
        major = int(s.split(".")[0])
        return f">={major}.0.0,<{major + 1}.0.0"

    # Handle npm caret syntax: ^X.Y.Z
    if s.startswith("^"):
        v_part = s[1:].strip()
        parts = re.findall(r"\d+", v_part)
        if parts:
            major = int(parts[0])
            minor = int(parts[1]) if len(parts) > 1 else 0
            patch = int(parts[2]) if len(parts) > 2 else 0
            if major > 0:
                return f">={major}.{minor}.{patch},<{major + 1}.0.0"
            elif minor > 0:
                return f">=0.{minor}.{patch},<0.{minor + 1}.0"
            else:
                return f"==0.0.{patch}"

    # Handle npm tilde syntax: ~X.Y.Z
    if s.startswith("~"):
        v_part = s[1:].strip()
        parts = re.findall(r"\d+", v_part)
        if parts:
            major = int(parts[0])
            minor = int(parts[1]) if len(parts) > 1 else 0
            patch = int(parts[2]) if len(parts) > 2 else 0
            return f">={major}.{minor}.{patch},<{major}.{minor + 1}.0"

    # Handle npm space-separated multiple bounds: '>=1.0.0 <1.7.4'
    if " " in s and any(op in s for op in [">", "<", "="]):
        parts = [p.strip() for p in s.split() if p.strip()]
        return ",".join(parts)

    return s


@dataclass
class Interval:
    lower: Optional[Version] = None
    lower_inc: bool = True
    upper: Optional[Version] = None
    upper_inc: bool = False


def _spec_to_interval(spec: SpecifierSet) -> Optional[Interval]:
    """Convert a SpecifierSet representing a contiguous interval to an Interval object."""
    interval = Interval()
    for s in spec:
        try:
            v = Version(s.version)
        except InvalidVersion:
            return None
        if s.operator == ">=":
            if interval.lower is None or v > interval.lower or (v == interval.lower and not interval.lower_inc):
                interval.lower = v
                interval.lower_inc = True
        elif s.operator == ">":
            if interval.lower is None or v >= interval.lower:
                interval.lower = v
                interval.lower_inc = False
        elif s.operator == "<=":
            if interval.upper is None or v < interval.upper or (v == interval.upper and not interval.upper_inc):
                interval.upper = v
                interval.upper_inc = True
        elif s.operator == "<":
            if interval.upper is None or v <= interval.upper:
                interval.upper = v
                interval.upper_inc = False
        elif s.operator == "==":
            interval.lower = v
            interval.lower_inc = True
            interval.upper = v
            interval.upper_inc = True
        elif s.operator == "~=":
            if interval.lower is None or v > interval.lower:
                interval.lower = v
                interval.lower_inc = True
            parts = s.version.split(".")
            if len(parts) >= 2:
                try:
                    next_minor = Version(f"{parts[0]}.{int(parts[1]) + 1}.0")
                    if interval.upper is None or next_minor < interval.upper:
                        interval.upper = next_minor
                        interval.upper_inc = False
                except (ValueError, InvalidVersion):
                    pass
    return interval


def _intervals_overlap(a: Interval, b: Interval) -> bool:
    """Determine whether two intervals overlap."""
    if a.lower is not None and b.upper is not None:
        if a.lower > b.upper:
            return False
        if a.lower == b.upper and not (a.lower_inc and b.upper_inc):
            return False

    if a.upper is not None and b.lower is not None:
        if a.upper < b.lower:
            return False
        if a.upper == b.lower and not (a.upper_inc and b.lower_inc):
            return False

    return True


def _is_specifier_overlapping(dep_spec: SpecifierSet, vuln_spec: SpecifierSet, patched_v: Optional[Version] = None) -> bool:
    """
    Determine if a dependency specifier range allows versions within the vulnerable range.
    Performs pure two-sided interval evaluation with boundary inclusivity checks.
    """
    dep_interval = _spec_to_interval(dep_spec)
    vuln_interval = _spec_to_interval(vuln_spec)
    if dep_interval is None or vuln_interval is None:
        return False
    return _intervals_overlap(dep_interval, vuln_interval)


class AdvisoryDatabase:
    """
    Offline matcher for vulnerable dependency versions and specifier ranges.
    KAV-SEC-08 / KAV-SEC-14: Supports version ranges, specifier intersections, and explicit unverified warnings.
    """

    @classmethod
    def get_metadata(cls) -> Dict[str, Any]:
        """Return transparency metadata regarding the embedded advisory database (KAV-SEC-14)."""
        return dict(ADVISORY_DB_METADATA)

    @classmethod
    def check_dependency(cls, package: str, version_str: str, ecosystem: str = "pypi") -> List[AdvisoryMatch]:
        matches: List[AdvisoryMatch] = []
        clean_pkg = package.lower().replace("_", "-")

        # Find matching advisories for this package and ecosystem
        relevant_advisories = [
            adv for adv in OFFLINE_ADVISORIES
            if adv.ecosystem.lower() == ecosystem.lower() and adv.package.lower() == clean_pkg
        ]

        if not relevant_advisories:
            return matches

        norm_ver_str = _normalize_version_specifier(version_str, ecosystem)

        # Case 1: Unpinned package (*)
        if norm_ver_str == "*" or not norm_ver_str:
            for adv in relevant_advisories:
                matches.append(
                    AdvisoryMatch(
                        advisory=adv,
                        package=clean_pkg,
                        version_str="*",
                        match_type="unverified",
                        title=f"Unpinned Dependency Risk: {clean_pkg} (*) - {adv.cve}",
                        description=(
                            f"Package '{clean_pkg}' has unpinned version (*) and cannot be verified statically. "
                            f"It may resolve to versions vulnerable to {adv.cve} ({adv.vulnerable_spec}). "
                            f"Pin to a safe version (>= {adv.patched_version})."
                        ),
                        severity=adv.severity,
                        confidence=Confidence.LOW,
                        patched_version=adv.patched_version,
                    )
                )
            return matches

        # Case 2: Pinned single version (e.g., "2.28.1", "2.31.0rc1", "1.26.18")
        if not any(norm_ver_str.startswith(op) for op in [">=", "<=", "!=", "~=", ">", "<"]):
            try:
                parsed_version = Version(norm_ver_str)
                point_interval = Interval(
                    lower=parsed_version, lower_inc=True,
                    upper=parsed_version, upper_inc=True
                )
                for adv in relevant_advisories:
                    for r in adv.get_ranges():
                        vuln_interval = _spec_to_interval(SpecifierSet(r.vulnerable_spec))
                        is_vuln = False
                        if vuln_interval is not None:
                            is_vuln = _intervals_overlap(point_interval, vuln_interval)
                        else:
                            try:
                                spec = SpecifierSet(r.vulnerable_spec)
                                is_vuln = (parsed_version in spec)
                            except InvalidSpecifier:
                                pass

                        if is_vuln:
                            matches.append(
                                AdvisoryMatch(
                                    advisory=adv,
                                    package=clean_pkg,
                                    version_str=version_str,
                                    match_type="exact",
                                    title=f"Vulnerable Dependency: {clean_pkg} ({version_str}) - {adv.cve}",
                                    description=(
                                        f"{adv.title}\n{adv.description} (Vulnerable: {r.vulnerable_spec}, "
                                        f"Patched: {r.patched_version})"
                                    ),
                                    severity=adv.severity,
                                    confidence=Confidence.HIGH,
                                    patched_version=r.patched_version,
                                )
                            )
                            break
                return matches
            except InvalidVersion:
                pass

        # Case 3: Version specifier range (e.g., ">=2.28.0,<2.31.0", "~=2.28.0", ">=2.32.0", "^1.7.0")
        try:
            dep_spec = SpecifierSet(norm_ver_str)
            for adv in relevant_advisories:
                for r in adv.get_ranges():
                    vuln_spec = SpecifierSet(r.vulnerable_spec)
                    patched_v = None
                    try:
                        patched_v = Version(r.patched_version)
                    except InvalidVersion:
                        pass

                    if _is_specifier_overlapping(dep_spec, vuln_spec, patched_v):
                        matches.append(
                            AdvisoryMatch(
                                advisory=adv,
                                package=clean_pkg,
                                version_str=version_str,
                                match_type="range_overlap",
                                title=f"Vulnerable Dependency Range: {clean_pkg} ({version_str}) - {adv.cve}",
                                description=(
                                    f"Declared version range '{version_str}' allows versions vulnerable to {adv.cve} "
                                    f"({r.vulnerable_spec}). Constrain to >= {r.patched_version}."
                                ),
                                severity=adv.severity,
                                confidence=Confidence.MEDIUM,
                                patched_version=r.patched_version,
                            )
                        )
                        break
            return matches
        except (InvalidSpecifier, InvalidVersion):
            # Case 4: Cannot parse or establish version safety
            for adv in relevant_advisories:
                matches.append(
                    AdvisoryMatch(
                        advisory=adv,
                        package=clean_pkg,
                        version_str=version_str,
                        match_type="unverified",
                        title=f"Unverified Dependency Range: {clean_pkg} ({version_str}) - {adv.cve}",
                        description=(
                            f"Version range '{version_str}' for package '{clean_pkg}' cannot be verified statically. "
                            f"It may resolve to vulnerable versions ({adv.vulnerable_spec})."
                        ),
                        severity=Severity.LOW,
                        confidence=Confidence.LOW,
                        patched_version=adv.patched_version,
                    )
                )
            return matches

    @classmethod
    def find_vulnerabilities(cls, package: str, version_str: str, ecosystem: str) -> List[VulnerabilityAdvisory]:
        """Backward-compatible helper returning raw advisories."""
        matches = cls.check_dependency(package, version_str, ecosystem)
        return [m.advisory for m in matches if m.advisory]
