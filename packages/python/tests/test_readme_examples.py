"""Every Python sample in the README files must run against the package (python scripts/check_readme_examples.py)."""

import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "readme_examples.py"


def _load():
    spec = importlib.util.spec_from_file_location("vibeshield_readme_examples", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_there_are_samples_to_check():
    blocks = [block for block in _load().extract_blocks() if block[2] == "python"]
    assert len(blocks) > 10


def test_every_python_sample_runs():
    checked, errors = _load().check_readme_python()
    assert checked > 10
    assert errors == []
