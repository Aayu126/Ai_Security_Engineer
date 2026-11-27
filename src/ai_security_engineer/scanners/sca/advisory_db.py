"""
Embedded offline vulnerability advisory database for Software Composition Analysis.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from ai_security_engineer.core.models import Confidence, Severity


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
        vulnerable_spec="<2.0.7",
        patched_version="2.0.7",
        severity=Severity.HIGH,
        title="Cookie and Auth Header Leak on Cross-Host Redirects in Urllib3",
        description="Urllib3 forwards sensitive Authorization headers across redirects.",
    ),
    VulnerabilityAdvisory(
        cve="CVE-2023-30861",
        package="flask",
        ecosystem="PyPI",
        vulnerable_spec="<2.2.5",
        patched_version="2.2.5",
        severity=Severity.HIGH,
        title="Session Cookie Tampering Risk in Flask",
        description="Potential session cookie validation bypass when SECRET_KEY is weak or missing.",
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
    "supported_manifests": ["requirements.txt (pip)", "package-lock.json v2/v3 (npm)"],
    "is_curated_offline_subset": True,
    "disclaimer": (
        "This database is an offline curated demonstration subset containing 8 high-impact advisories. "
        "It does NOT provide complete vulnerability coverage. Dependencies not flagged are NOT guaranteed safe. "
        "Full production SCA requires live advisory feeds (OSV, NVD, or commercial vulnerability databases)."
    ),
}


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

        clean_ver_str = version_str.lstrip("=").strip()

        # Case 1: Unpinned package (*)
        if clean_ver_str == "*" or not clean_ver_str:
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

        # Case 2: Pinned single version (e.g., "2.28.1")
        try:
            parsed_version = Version(clean_ver_str)
            for adv in relevant_advisories:
                try:
                    spec = SpecifierSet(adv.vulnerable_spec)
                    if parsed_version in spec:
                        matches.append(
                            AdvisoryMatch(
                                advisory=adv,
                                package=clean_pkg,
                                version_str=clean_ver_str,
                                match_type="exact",
                                title=f"Vulnerable Dependency: {clean_pkg} ({clean_ver_str}) - {adv.cve}",
                                description=(
                                    f"{adv.title}\n{adv.description} (Vulnerable: {adv.vulnerable_spec}, "
                                    f"Patched: {adv.patched_version})"
                                ),
                                severity=adv.severity,
                                confidence=Confidence.HIGH,
                                patched_version=adv.patched_version,
                            )
                        )
                except InvalidSpecifier:
                    continue
            return matches
        except InvalidVersion:
            pass

        # Case 3: Version specifier range (e.g., ">=2.28.0,<2.31.0" or "~=2.28.0" or ">=2.28.0")
        try:
            dep_spec = SpecifierSet(version_str)
            for adv in relevant_advisories:
                vuln_spec = SpecifierSet(adv.vulnerable_spec)
                patched_v = Version(adv.patched_version)

                # Check if the specifier allows versions within the vulnerable range
                is_overlapping = False
                for s in dep_spec:
                    try:
                        bound_v = Version(s.version)
                        if bound_v in vuln_spec:
                            is_overlapping = True
                            break
                    except InvalidVersion:
                        pass

                # If the spec does not guarantee >= patched_version, it may resolve to a vulnerable package
                if not is_overlapping:
                    try:
                        if patched_v not in dep_spec:
                            is_overlapping = True
                    except Exception:
                        pass

                if is_overlapping:
                    matches.append(
                        AdvisoryMatch(
                            advisory=adv,
                            package=clean_pkg,
                            version_str=version_str,
                            match_type="range_overlap",
                            title=f"Vulnerable Dependency Range: {clean_pkg} ({version_str}) - {adv.cve}",
                            description=(
                                f"Declared version range '{version_str}' allows versions vulnerable to {adv.cve} "
                                f"({adv.vulnerable_spec}). Constrain to >= {adv.patched_version}."
                            ),
                            severity=adv.severity,
                            confidence=Confidence.MEDIUM,
                            patched_version=adv.patched_version,
                        )
                    )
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
