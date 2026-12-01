"""
CLI of the README example check: exits 1 and lists the offending blocks when a Python sample no longer runs.

Run with: python scripts/check_readme_examples.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from readme_examples import check_readme_python  # noqa: E402

checked, errors = check_readme_python()
if errors:
    print("\n".join(errors), file=sys.stderr)
    print(f"README check failed: {len(errors)} error(s) in {checked} Python block(s).", file=sys.stderr)
    sys.exit(1)
print(f"README check passed: {checked} Python block(s) run against the package.")
