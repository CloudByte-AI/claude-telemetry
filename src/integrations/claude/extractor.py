"""
Project identity from a working directory.

generate_project_id() is the PROJECT.project_id every client uses (Cursor's session bootstrap
computes the same hash), so a project has one row whichever client saw it first.
"""

import hashlib
from pathlib import Path
from typing import Any, Dict

from src.common.time_utils import get_now_ist_iso
from src.integrations.claude.reader import normalize_project_name


def generate_project_id(project_path: str) -> str:
    """
    Generate a unique project ID from the project path.

    Args:
        project_path: Full path to the project

    Returns:
        str: Unique project ID (hash of normalized path)

    Note:
        Path is normalized before hashing to prevent duplicates from:
        - Case differences (D: vs d: on Windows)
        - Trailing slashes
        - Backslash vs forward slash
    """
    # Normalize: lowercase, consistent slashes, remove trailing slashes
    normalized = project_path.strip().lower().replace("\\", "/").rstrip("/")
    return hashlib.md5(normalized.encode()).hexdigest()


def extract_project_info(cwd: str) -> Dict[str, Any]:
    """
    Extract project information from current working directory.

    Args:
        cwd: Current working directory path

    Returns:
        Dict with keys: project_id, name, path, created_at
    """
    # Extract project name from path (last folder name)
    path_obj = Path(cwd)
    project_name = path_obj.name

    # Normalize for Claude's folder naming
    normalized_name = normalize_project_name(cwd)

    return {
        "project_id": generate_project_id(cwd),
        "name": normalized_name,
        "path": cwd,
        "created_at": get_now_ist_iso(),
    }
