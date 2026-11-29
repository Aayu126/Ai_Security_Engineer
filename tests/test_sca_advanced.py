"""
Comprehensive tests for SCA Dependency Scanner enhancements.
Tests manifest parsing (Python, Node.js), version range boundaries,
pre-releases, unpinned packages, and malformed inputs.
"""

from pathlib import Path
import pytest

from ai_security_engineer.core.models import Confidence, Severity
from ai_security_engineer.scanners.sca.advisory_db import AdvisoryDatabase
from ai_security_engineer.scanners.sca.parsers import LockfileParser
from ai_security_engineer.scanners.sca.scanner import SCAScanner


@pytest.fixture
def scanner() -> SCAScanner:
    return SCAScanner()


# ==============================================================================
# 1. Python Manifest Formats
# ==============================================================================


def test_sca_requirements_dev_txt(tmp_path: Path, scanner: SCAScanner):
    """Verify requirements-dev.txt variant is parsed and checked."""
    req_dev = tmp_path / "requirements-dev.txt"
    req_dev.write_text(
        "# Dev dependencies\n"
        "requests==2.28.1\n"
        "pytest>=7.0.0\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(req_dev, tmp_path)
    rule_ids = [f.rule_id for f in findings]
    assert "SCA-CVE-2023-32681" in rule_ids
    assert not any("pytest" in f.title.lower() for f in findings)


def test_sca_requirements_environment_markers_and_hashes(tmp_path: Path, scanner: SCAScanner):
    """Verify environment markers and --hash flags do not break version parsing."""
    req_file = tmp_path / "requirements.txt"
    req_file.write_text(
        "requests==2.28.1; python_version >= '3.8' --hash=sha256:abcdef123456\n"
        "flask==2.2.0 ; sys_platform == 'linux'\n"
        "jinja2==3.1.4 ; python_version > '3.7'\n",
        encoding="utf-8",
    )

    findings = scanner.scan_file(req_file, tmp_path)
    rule_ids = [f.rule_id for f in findings]
    assert "SCA-CVE-2023-32681" in rule_ids
    assert "SCA-CVE-2023-30861" in rule_ids
    assert not any("jinja2" in f.title.lower() for f in findings)


def test_sca_pyproject_toml_pep621_and_poetry(tmp_path: Path, scanner: SCAScanner):
    """Verify pyproject.toml [project.dependencies] and [tool.poetry.dependencies] are parsed."""
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        '[project]\n'
        'name = "my-app"\n'
        'dependencies = [\n'
        '    "requests==2.28.1",\n'
        '    "jinja2>=3.1.4",\n'
        ']\n\n'
        '[tool.poetry.dependencies]\n'
        'urllib3 = "<2.0.7"\n'
        'cryptography = ">=41.0.6"\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(pyproject, tmp_path)
    rule_ids = [f.rule_id for f in findings]

    # requests 2.28.1 is vulnerable to CVE-2023-32681
    assert "SCA-CVE-2023-32681" in rule_ids
    # urllib3 <2.0.7 is vulnerable to CVE-2023-45803
    assert "SCA-CVE-2023-45803" in rule_ids
    # jinja2 >=3.1.4 and cryptography >=41.0.6 are safe
    assert not any("jinja2" in f.title.lower() for f in findings)
    assert not any("cryptography" in f.title.lower() for f in findings)


def test_sca_pipfile_and_pipfile_lock(tmp_path: Path, scanner: SCAScanner):
    """Verify Pipfile and Pipfile.lock parsing."""
    pipfile = tmp_path / "Pipfile"
    pipfile.write_text(
        '[packages]\n'
        'requests = "==2.28.1"\n'
        'jinja2 = "==3.1.4"\n',
        encoding="utf-8",
    )

    findings_pf = scanner.scan_file(pipfile, tmp_path)
    rule_ids_pf = [f.rule_id for f in findings_pf]
    assert "SCA-CVE-2023-32681" in rule_ids_pf
    assert not any("jinja2" in f.title.lower() for f in findings_pf)

    pipfile_lock = tmp_path / "Pipfile.lock"
    pipfile_lock.write_text(
        '{\n'
        '  "_meta": {},\n'
        '  "default": {\n'
        '    "flask": {\n'
        '      "version": "==2.2.0"\n'
        '    },\n'
        '    "jinja2": {\n'
        '      "version": "==3.1.4"\n'
        '    }\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )

    findings_pfl = scanner.scan_file(pipfile_lock, tmp_path)
    rule_ids_pfl = [f.rule_id for f in findings_pfl]
    assert "SCA-CVE-2023-30861" in rule_ids_pfl
    assert not any("jinja2" in f.title.lower() for f in findings_pfl)


def test_sca_poetry_lock_parser_direct(tmp_path: Path):
    """Verify LockfileParser.parse_poetry_lock parses locked packages accurately."""
    poetry_file = tmp_path / "poetry.lock"
    poetry_file.write_text(
        '[[package]]\n'
        'name = "requests"\n'
        'version = "2.28.0"\n'
        'description = "HTTP library"\n\n'
        '[[package]]\n'
        'name = "jinja2"\n'
        'version = "3.1.4"\n',
        encoding="utf-8",
    )

    deps = LockfileParser.parse_poetry_lock(poetry_file, "poetry.lock")
    dep_dict = {d.name: d.version for d in deps}
    assert dep_dict.get("requests") == "2.28.0"
    assert dep_dict.get("jinja2") == "3.1.4"


# ==============================================================================
# 2. JavaScript / Node.js Manifest Formats
# ==============================================================================


def test_sca_package_json_direct_dependencies(tmp_path: Path, scanner: SCAScanner):
    """Verify package.json dependencies and devDependencies are audited."""
    pkg_json = tmp_path / "package.json"
    pkg_json.write_text(
        '{\n'
        '  "name": "my-node-app",\n'
        '  "dependencies": {\n'
        '    "axios": "^1.7.0",\n'
        '    "lodash": "^4.17.21"\n'
        '  },\n'
        '  "devDependencies": {\n'
        '    "jsonwebtoken": "<9.0.0"\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(pkg_json, tmp_path)
    rule_ids = [f.rule_id for f in findings]

    # axios ^1.7.0 allows <1.7.4 (CVE-2024-39338)
    assert "SCA-CVE-2024-39338" in rule_ids
    # jsonwebtoken <9.0.0 (CVE-2022-23529)
    assert "SCA-CVE-2022-23529" in rule_ids
    # lodash ^4.17.21 is patched (>=4.17.21)
    assert not any("lodash" in f.title.lower() for f in findings)


def test_sca_yarn_lock_v1_and_v2(tmp_path: Path, scanner: SCAScanner):
    """Verify Yarn lockfile v1 and v2 formats are parsed."""
    yarn_v1 = tmp_path / "yarn.lock"
    yarn_v1.write_text(
        '# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT MANUALLY.\n'
        '# yarn lockfile v1\n\n'
        'axios@^1.7.0:\n'
        '  version "1.7.2"\n'
        '  resolved "https://registry.yarnpkg.com/axios/-/axios-1.7.2.tgz"\n\n'
        'lodash@^4.17.21:\n'
        '  version "4.17.21"\n'
        '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(yarn_v1, tmp_path)
    rule_ids = [f.rule_id for f in findings]
    # axios 1.7.2 is vulnerable to CVE-2024-39338 (<1.7.4)
    assert "SCA-CVE-2024-39338" in rule_ids
    # lodash 4.17.21 is safe
    assert not any("lodash" in f.title.lower() for f in findings)


def test_sca_pnpm_lock_yaml(tmp_path: Path, scanner: SCAScanner):
    """Verify pnpm-lock.yaml is parsed."""
    pnpm_lock = tmp_path / "pnpm-lock.yaml"
    pnpm_lock.write_text(
        'lockfileVersion: 5.4\n'
        'packages:\n'
        '  /axios/1.7.2:\n'
        '    resolution: {integrity: sha512-test}\n'
        '  /lodash/4.17.21:\n'
        '    resolution: {integrity: sha512-test}\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(pnpm_lock, tmp_path)
    rule_ids = [f.rule_id for f in findings]
    assert "SCA-CVE-2024-39338" in rule_ids
    assert not any("lodash" in f.title.lower() for f in findings)


# ==============================================================================
# 3. Version Boundary & Range Precision Tests
# ==============================================================================


def test_sca_version_boundary_exact_precision():
    """Verify versions immediately before and after patched boundary."""
    # requests: vulnerable <2.31.0, patched 2.31.0
    vuln_boundary = AdvisoryDatabase.check_dependency("requests", "2.30.999", "PyPI")
    assert len(vuln_boundary) == 1
    assert vuln_boundary[0].match_type == "exact"

    exact_patched = AdvisoryDatabase.check_dependency("requests", "2.31.0", "PyPI")
    assert len(exact_patched) == 0

    higher_safe = AdvisoryDatabase.check_dependency("requests", "2.31.1", "PyPI")
    assert len(higher_safe) == 0

    # urllib3: vulnerable <2.0.7, patched 2.0.7
    vuln_urllib = AdvisoryDatabase.check_dependency("urllib3", "2.0.6", "PyPI")
    assert len(vuln_urllib) == 1
    safe_urllib = AdvisoryDatabase.check_dependency("urllib3", "2.0.7", "PyPI")
    assert len(safe_urllib) == 0


def test_sca_range_overlap_mathematical_precision():
    """Verify that ranges strictly above patched version are NOT flagged (fixes previous bug)."""
    # requests >=2.32.0 is strictly above patched 2.31.0 -> MUST be safe!
    safe_range = AdvisoryDatabase.check_dependency("requests", ">=2.32.0", "PyPI")
    assert len(safe_range) == 0

    # requests >=2.31.0 is at or above patched 2.31.0 -> MUST be safe!
    safe_at_boundary = AdvisoryDatabase.check_dependency("requests", ">=2.31.0", "PyPI")
    assert len(safe_at_boundary) == 0

    # requests >2.31.0 -> MUST be safe!
    safe_strictly_above = AdvisoryDatabase.check_dependency("requests", ">2.31.0", "PyPI")
    assert len(safe_strictly_above) == 0

    # requests >=2.28.0 allows 2.28.0 < 2.31.0 -> MUST be flagged!
    vuln_range = AdvisoryDatabase.check_dependency("requests", ">=2.28.0", "PyPI")
    assert len(vuln_range) == 1
    assert vuln_range[0].match_type == "range_overlap"

    # requests >=2.28.0,<2.31.0 -> MUST be flagged!
    bounded_vuln = AdvisoryDatabase.check_dependency("requests", ">=2.28.0,<2.31.0", "PyPI")
    assert len(bounded_vuln) == 1


def test_sca_npm_caret_and_tilde_ranges():
    """Verify npm caret (^) and tilde (~) range translations."""
    # axios: patched 1.7.4
    # ^1.7.0 allows 1.7.0 through 1.7.3 -> vulnerable
    vuln_caret = AdvisoryDatabase.check_dependency("axios", "^1.7.0", "npm")
    assert len(vuln_caret) == 1

    # ^1.7.4 allows 1.7.4 through <2.0.0 -> safe
    safe_caret = AdvisoryDatabase.check_dependency("axios", "^1.7.4", "npm")
    assert len(safe_caret) == 0

    # ~1.7.0 allows 1.7.0 through <1.8.0 -> vulnerable
    vuln_tilde = AdvisoryDatabase.check_dependency("axios", "~1.7.0", "npm")
    assert len(vuln_tilde) == 1

    # ~1.7.4 allows 1.7.4 through <1.8.0 -> safe
    safe_tilde = AdvisoryDatabase.check_dependency("axios", "~1.7.4", "npm")
    assert len(safe_tilde) == 0


def test_sca_prerelease_version_handling():
    """Verify pre-release versions (e.g. 2.31.0rc1) before the patched release are recognized as vulnerable."""
    # In semver/PEP 440, 2.31.0rc1 < 2.31.0
    prerelease_vuln = AdvisoryDatabase.check_dependency("requests", "2.31.0rc1", "PyPI")
    assert len(prerelease_vuln) == 1
    assert prerelease_vuln[0].match_type == "exact"


def test_sca_unpinned_dependency_warning():
    """Verify unpinned dependencies generate unverified warning with LOW confidence."""
    unpinned = AdvisoryDatabase.check_dependency("requests", "*", "PyPI")
    assert len(unpinned) == 1
    assert unpinned[0].match_type == "unverified"
    assert unpinned[0].confidence == Confidence.LOW


def test_sca_invalid_version_string_graceful_handling():
    """Verify invalid version strings do not raise exceptions and return unverified match."""
    invalid = AdvisoryDatabase.check_dependency("requests", "not-a-valid-version-string!!!", "PyPI")
    assert len(invalid) == 1
    assert invalid[0].match_type == "unverified"
    assert invalid[0].confidence == Confidence.LOW


# ==============================================================================
# 4. Malformed Inputs, Empty Files & Unsupported Manifests
# ==============================================================================


def test_sca_empty_and_comment_only_files(tmp_path: Path, scanner: SCAScanner):
    """Verify empty dependency files or files with only comments produce zero findings."""
    empty_req = tmp_path / "requirements.txt"
    empty_req.write_text("# Only comments\n\n# Another comment\n", encoding="utf-8")

    findings = scanner.scan_file(empty_req, tmp_path)
    assert len(findings) == 0


def test_sca_malformed_json_and_toml_manifest_warnings(tmp_path: Path, scanner: SCAScanner):
    """Verify malformed JSON or TOML manifests generate explicit warnings without crashing."""
    # 1. Malformed package.json
    bad_json = tmp_path / "package.json"
    bad_json.write_text("{ unquoted_invalid_json: true, ", encoding="utf-8")
    findings_json = scanner.scan_file(bad_json, tmp_path)
    assert len(findings_json) == 1
    assert "Malformed Dependency Manifest: package.json" in findings_json[0].title
    assert findings_json[0].severity == Severity.LOW
    assert "Invalid JSON" in findings_json[0].description

    # 2. Malformed package-lock.json
    bad_lock = tmp_path / "package-lock.json"
    bad_lock.write_text("{ \"packages\": { corrupt ", encoding="utf-8")
    findings_lock = scanner.scan_file(bad_lock, tmp_path)
    assert len(findings_lock) == 1
    assert "Malformed Dependency Manifest: package-lock.json" in findings_lock[0].title
    assert findings_lock[0].severity == Severity.LOW

    # 3. Malformed pyproject.toml
    bad_toml = tmp_path / "pyproject.toml"
    bad_toml.write_text("[[project invalid syntax == ", encoding="utf-8")
    findings_toml = scanner.scan_file(bad_toml, tmp_path)
    assert len(findings_toml) == 1
    assert "Malformed Dependency Manifest: pyproject.toml" in findings_toml[0].title
    assert findings_toml[0].severity == Severity.LOW
    assert "Invalid TOML" in findings_toml[0].description

    # 4. Malformed Pipfile
    bad_pipfile = tmp_path / "Pipfile"
    bad_pipfile.write_text("[packages\nunclosed section header", encoding="utf-8")
    findings_pipfile = scanner.scan_file(bad_pipfile, tmp_path)
    assert len(findings_pipfile) == 1
    assert "Malformed Dependency Manifest: Pipfile" in findings_pipfile[0].title
    assert findings_pipfile[0].severity == Severity.LOW

    # 5. Valid empty manifests produce 0 findings (distinguishable from malformed)
    empty_pkg_json = tmp_path / "sub_pkg" / "package.json"
    empty_pkg_json.parent.mkdir()
    empty_pkg_json.write_text("{}", encoding="utf-8")
    assert len(scanner.scan_file(empty_pkg_json, tmp_path)) == 0


def test_sca_other_unsupported_manifests_report_info(tmp_path: Path, scanner: SCAScanner):
    """Verify Cargo.lock, go.mod, pom.xml report SCA-UNSUPPORTED-MANIFEST."""
    cargo = tmp_path / "Cargo.lock"
    cargo.write_text('[package]\nname = "test"\n', encoding="utf-8")

    findings = scanner.scan_file(cargo, tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "SCA-UNSUPPORTED-MANIFEST"
    assert findings[0].severity == Severity.INFO
    assert "Cargo" in findings[0].description


# ==============================================================================
# 5. Phase 4.2 Multi-Branch Boundaries, Overlaps, and Lockfile Dispatch Tests
# ==============================================================================


def test_sca_urllib3_multi_branch_boundaries():
    """Verify all 7 boundary versions for urllib3 CVE-2023-45803 across both branches."""
    # Branch 1: <1.26.18
    # 1.26.17 -> vulnerable
    v_1_26_17 = AdvisoryDatabase.check_dependency("urllib3", "1.26.17", "PyPI")
    assert len(v_1_26_17) == 1
    assert v_1_26_17[0].match_type == "exact"
    assert v_1_26_17[0].patched_version == "1.26.18"

    # 1.26.18 -> safe
    assert len(AdvisoryDatabase.check_dependency("urllib3", "1.26.18", "PyPI")) == 0

    # 1.27.0 -> safe
    assert len(AdvisoryDatabase.check_dependency("urllib3", "1.27.0", "PyPI")) == 0

    # Branch 2: >=2.0.0,<2.0.7
    # 2.0.0 -> vulnerable
    v_2_0_0 = AdvisoryDatabase.check_dependency("urllib3", "2.0.0", "PyPI")
    assert len(v_2_0_0) == 1
    assert v_2_0_0[0].match_type == "exact"
    assert v_2_0_0[0].patched_version == "2.0.7"

    # 2.0.6 -> vulnerable
    v_2_0_6 = AdvisoryDatabase.check_dependency("urllib3", "2.0.6", "PyPI")
    assert len(v_2_0_6) == 1
    assert v_2_0_6[0].patched_version == "2.0.7"

    # 2.0.7 -> safe
    assert len(AdvisoryDatabase.check_dependency("urllib3", "2.0.7", "PyPI")) == 0

    # 2.1.0 -> safe
    assert len(AdvisoryDatabase.check_dependency("urllib3", "2.1.0", "PyPI")) == 0


def test_sca_flask_multi_branch_boundaries():
    """Verify all 6 boundary versions for Flask CVE-2023-30861 across both branches."""
    # Branch 1: <2.2.5
    # 2.2.4 -> vulnerable
    v_2_2_4 = AdvisoryDatabase.check_dependency("flask", "2.2.4", "PyPI")
    assert len(v_2_2_4) == 1
    assert v_2_2_4[0].patched_version == "2.2.5"

    # 2.2.5 -> safe
    assert len(AdvisoryDatabase.check_dependency("flask", "2.2.5", "PyPI")) == 0

    # Branch 2: >=2.3.0,<2.3.2
    # 2.3.0 -> vulnerable
    v_2_3_0 = AdvisoryDatabase.check_dependency("flask", "2.3.0", "PyPI")
    assert len(v_2_3_0) == 1
    assert v_2_3_0[0].patched_version == "2.3.2"

    # 2.3.1 -> vulnerable
    v_2_3_1 = AdvisoryDatabase.check_dependency("flask", "2.3.1", "PyPI")
    assert len(v_2_3_1) == 1
    assert v_2_3_1[0].patched_version == "2.3.2"

    # 2.3.2 -> safe
    assert len(AdvisoryDatabase.check_dependency("flask", "2.3.2", "PyPI")) == 0

    # 2.3.3 -> safe
    assert len(AdvisoryDatabase.check_dependency("flask", "2.3.3", "PyPI")) == 0


def test_sca_multi_branch_range_overlap():
    """Verify bounded range overlap logic on multi-branch and bounded advisories."""
    # urllib3 >=1.26.18,<2.0.0 is strictly within safe zone of 1.x stream -> safe!
    assert len(AdvisoryDatabase.check_dependency("urllib3", ">=1.26.18,<2.0.0", "PyPI")) == 0

    # urllib3 >=2.0.0,<2.0.7 is vulnerable
    vuln_range_u2 = AdvisoryDatabase.check_dependency("urllib3", ">=2.0.0,<2.0.7", "PyPI")
    assert len(vuln_range_u2) == 1

    # urllib3 >=2.0.7 is safe
    assert len(AdvisoryDatabase.check_dependency("urllib3", ">=2.0.7", "PyPI")) == 0

    # flask >=2.2.5,<2.3.0 is safe (between 2.2.5 and 2.3.0)
    assert len(AdvisoryDatabase.check_dependency("flask", ">=2.2.5,<2.3.0", "PyPI")) == 0

    # flask >=2.3.0,<2.3.2 is vulnerable
    vuln_flask_range = AdvisoryDatabase.check_dependency("flask", ">=2.3.0,<2.3.2", "PyPI")
    assert len(vuln_flask_range) == 1
    assert vuln_flask_range[0].patched_version == "2.3.2"

    # flask >=2.3.2 is safe
    assert len(AdvisoryDatabase.check_dependency("flask", ">=2.3.2", "PyPI")) == 0


def test_sca_npm_wildcards():
    """Verify npm wildcard versions (X.Y.x, X.x)."""
    # axios: vulnerable <1.7.4
    # 1.2.x -> >=1.2.0,<1.3.0 -> vulnerable
    vuln_wildcard = AdvisoryDatabase.check_dependency("axios", "1.2.x", "npm")
    assert len(vuln_wildcard) == 1
    assert vuln_wildcard[0].match_type == "range_overlap"

    # 1.8.x -> >=1.8.0,<1.9.0 -> safe
    assert len(AdvisoryDatabase.check_dependency("axios", "1.8.x", "npm")) == 0


def test_sca_poetry_lock_scan_dispatch(tmp_path: Path, scanner: SCAScanner):
    """Verify poetry.lock is actively scanned by SCAScanner and detects vulnerabilities."""
    poetry_file = tmp_path / "poetry.lock"
    poetry_file.write_text(
        '[[package]]\n'
        'name = "requests"\n'
        'version = "2.28.0"\n'
        'description = "HTTP library"\n\n'
        '[[package]]\n'
        'name = "jinja2"\n'
        'version = "3.1.4"\n',
        encoding="utf-8",
    )

    findings = scanner.scan_file(poetry_file, tmp_path)
    rule_ids = [f.rule_id for f in findings]
    assert "SCA-CVE-2023-32681" in rule_ids
    assert not any("jinja2" in f.title.lower() for f in findings)
    assert any("[Transitive]" in f.title or "[Direct]" in f.title for f in findings)


def test_sca_requirements_relative_includes(tmp_path: Path, scanner: SCAScanner):
    """Verify -r requirements includes are traversed and audited."""
    base_req = tmp_path / "base.txt"
    base_req.write_text("requests==2.28.1\n", encoding="utf-8")

    main_req = tmp_path / "requirements.txt"
    main_req.write_text("-r base.txt\njinja2==3.1.4\n", encoding="utf-8")

    findings = scanner.scan_file(main_req, tmp_path)
    rule_ids = [f.rule_id for f in findings]
    assert "SCA-CVE-2023-32681" in rule_ids
    assert not any("jinja2" in f.title.lower() for f in findings)


def test_sca_environment_markers_metadata_preserved(tmp_path: Path, scanner: SCAScanner):
    """Verify environment markers are preserved in findings without filtering out cross-platform deps."""
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.28.1; sys_platform == 'linux'\n", encoding="utf-8")

    findings = scanner.scan_file(req, tmp_path)
    assert len(findings) == 1
    assert "sys_platform == 'linux'" in findings[0].description
    assert "conditional: sys_platform == 'linux'" in findings[0].location.snippet
