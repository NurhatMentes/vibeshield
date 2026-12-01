"""
Regenerates ``docs/api-python.md`` from ``vibeshield.__all__``.

Run with: python scripts/generate_api_docs.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from api_docs import DOC_PATH, render  # noqa: E402

DOC_PATH.write_text(render(), encoding="utf-8")
print(f"wrote {DOC_PATH}")
