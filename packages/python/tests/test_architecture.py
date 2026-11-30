"""Guards the dependency rule: `vibeshield.adapters` may import `vibeshield.core`, never the
other way round, and `vibeshield.core` stays free of web frameworks.

The contracts live in `pyproject.toml` (`[tool.importlinter]`); `lint-imports` runs the same check.
It runs in a subprocess because import-linter reconfigures the `logging` module globally.
"""

import os
import subprocess
import sys
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
SRC = PACKAGE_ROOT / "src"


def test_import_contracts_are_kept():
    result = subprocess.run(
        [sys.executable, "-c", "import sys; from importlinter.cli import lint_imports_command; sys.exit(lint_imports_command())"],
        cwd=PACKAGE_ROOT,
        env={**os.environ, "PYTHONPATH": str(SRC)},
        capture_output=True,
        text=True,
    )
    report = result.stdout + result.stderr
    assert result.returncode == 0, report
    assert "Contracts: 2 kept, 0 broken." in report
