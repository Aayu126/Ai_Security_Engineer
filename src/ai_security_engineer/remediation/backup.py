"""
Backup and rollback manager for atomic code remediation.
"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
from typing import Optional


class BackupManager:
    """
    Creates and restores safety backup snapshots before applying patches.
    """

    BACKUP_SUFFIX = ".ai_security_engineer.bak"

    @classmethod
    def create_backup(cls, file_path: Path) -> Path:
        """
        Create a copy of the target file with .ai_security_engineer.bak extension.
        """
        backup_path = file_path.with_name(file_path.name + cls.BACKUP_SUFFIX)
        shutil.copy2(file_path, backup_path)
        return backup_path

    @classmethod
    def restore_backup(cls, backup_path: Path, target_path: Path) -> bool:
        """
        Restore original file from backup in case of syntax failure.
        """
        if not backup_path.is_file():
            return False
        shutil.copy2(backup_path, target_path)
        return True

    @classmethod
    def cleanup_backup(cls, backup_path: Path) -> None:
        """Delete backup file once patch is confirmed and verified."""
        try:
            if backup_path.is_file():
                backup_path.unlink()
        except OSError:
            pass
