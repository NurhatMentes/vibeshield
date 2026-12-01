"""
Runs every example (`examples/*.py`) and the showcase (`scripts/showcase.py`) in its own process and fails when one
exits non-zero (the self-checking examples exit 1 when a claim they print does not hold). No external network:
examples use mocks, an in-process ASGI transport or a loopback server.

Run with: python scripts/run_examples.py
"""

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parents[1]


def example_files() -> List[Path]:
    return sorted((ROOT / "examples").glob("*.py")) + [ROOT / "scripts" / "showcase.py"]


def run_example(path: Path) -> Tuple[bool, str, float]:
    started = time.monotonic()
    environment = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run([sys.executable, "-B", str(path)], cwd=ROOT, env=environment, capture_output=True, text=True, timeout=120)
    return result.returncode == 0, result.stdout + result.stderr, time.monotonic() - started


def main() -> int:
    failed = 0
    files = example_files()
    for path in files:
        ok, output, seconds = run_example(path)
        print(f"{'ok  ' if ok else 'FAIL'} {path.relative_to(ROOT)} ({seconds * 1000:.0f} ms)")
        if not ok:
            failed += 1
            print("\n".join(output.splitlines()[-15:]))
    if failed:
        print(f"{failed} example(s) failed", file=sys.stderr)
        return 1
    print(f"{len(files)} examples ran.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
