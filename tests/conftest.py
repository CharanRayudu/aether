"""Test-session hygiene helpers for workspace runtime artifacts.

This keeps transient pytest/cache folders from lingering in the repo root,
which in turn keeps the Obsidian vault and generated indexes cleaner.
"""

from __future__ import annotations

import shutil
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_PATTERNS = (
    "pytest-cache-files-*",
    ".pytest_cache",
    ".tmp_test_runs",
)


def _cleanup_workspace_artifacts() -> None:
    for pattern in ARTIFACT_PATTERNS:
        for path in REPO_ROOT.glob(pattern):
            try:
                if path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
                elif path.exists():
                    path.unlink(missing_ok=True)
            except OSError:
                # Best-effort cleanup only. Tests should not fail because a
                # transient artifact has unusual permissions.
                continue


def pytest_sessionstart(session) -> None:  # type: ignore[no-untyped-def]
    _cleanup_workspace_artifacts()


def pytest_sessionfinish(session, exitstatus) -> None:  # type: ignore[no-untyped-def]
    _cleanup_workspace_artifacts()
