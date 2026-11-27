"""
Sample vulnerable Python application for end-to-end AI Security Engineer auditing tests.
"""

import hashlib
import os
import pickle
import subprocess
import yaml


def process_user_task(command_input: str, serialized_data: bytes, yaml_string: str):
    # SAST-001: Subprocess with shell=True
    subprocess.run(f"echo {command_input}", shell=True)

    # SAST-002: os.system
    os.system("echo 'audit test'")

    # SAST-003: pickle.loads
    pickle.loads(serialized_data)

    # SAST-004: yaml.load
    yaml.load(yaml_string)

    # SAST-006: Weak hash
    hasher = hashlib.md5(b"test-data")
    return hasher.hexdigest()
