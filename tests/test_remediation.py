"""
Tests for approval-based remediation: diffs, backups, atomic writes, and recipes.
"""

from pathlib import Path
from click.testing import CliRunner

from ai_security_engineer.cli import main
from ai_security_engineer.remediation.backup import BackupManager
from ai_security_engineer.remediation.diff import DiffViewer
from ai_security_engineer.remediation.engine import RemediationEngine
from ai_security_engineer.remediation.recipes import RecipeRegistry


def test_unified_diff_generation():
    orig = "def run():\n    subprocess.run('ls', shell=True)\n"
    patch = "def run():\n    subprocess.run(['ls'], shell=False)\n"
    diff = DiffViewer.generate_unified_diff(orig, patch, filename="app.py")
    assert "--- a/app.py" in diff
    assert "+++ b/app.py" in diff
    assert "-    subprocess.run('ls', shell=True)" in diff
    assert "+    subprocess.run(['ls'], shell=False)" in diff


def test_backup_and_restore(tmp_path: Path):
    target = tmp_path / "sample.py"
    target.write_text("initial = True\n", encoding="utf-8")

    backup = BackupManager.create_backup(target)
    assert backup.is_file()
    assert backup.name == "sample.py.ai_security_engineer.bak"
    assert backup.read_text(encoding="utf-8") == "initial = True\n"

    # Modify original
    target.write_text("corrupted = True\n", encoding="utf-8")
    # Restore from backup
    assert BackupManager.restore_backup(backup, target) is True
    assert target.read_text(encoding="utf-8") == "initial = True\n"

    BackupManager.cleanup_backup(backup)
    assert not backup.exists()


def test_recipe_shell_false():
    orig = "import subprocess\nsubprocess.run(cmd, shell=True)\n"
    success, patched = RecipeRegistry.apply_recipe("RECIPE-SUBPROCESS-SHELL-FALSE", orig, line_number=2)
    assert success is True
    assert "shell=False" in patched
    assert "shell=True" not in patched


def test_recipe_yaml_safe_load():
    orig = "import yaml\nconfig = yaml.load(f)\n"
    success, patched = RecipeRegistry.apply_recipe("RECIPE-YAML-SAFE-LOAD", orig, line_number=2)
    assert success is True
    assert "yaml.safe_load(f)" in patched


def test_atomic_patch_and_syntax_validation(tmp_path: Path):
    py_file = tmp_path / "code.py"
    py_file.write_text("a = 1\n", encoding="utf-8")

    engine = RemediationEngine()
    # Valid syntax
    assert engine.validate_syntax(py_file, "a = 2\n") is True
    # Invalid syntax
    assert engine.validate_syntax(py_file, "a = (\n") is False

    # Atomic patch application
    assert engine.apply_patch_atomically(py_file, "a = 2\n") is True
    assert py_file.read_text(encoding="utf-8") == "a = 2\n"


def test_cli_fix_dry_run(tmp_path: Path):
    vuln = tmp_path / "vuln.py"
    vuln.write_text("import subprocess\nsubprocess.run(cmd, shell=True)\n", encoding="utf-8")

    runner = CliRunner()
    result = runner.invoke(main, ["fix", str(tmp_path), "--dry-run"])
    assert result.exit_code == 0
    assert "DRY RUN MODE" in result.output
    assert "shell=False" in result.output
    # Original file must NOT have been changed in dry-run
    assert "shell=True" in vuln.read_text(encoding="utf-8")
