"""Every example and the showcase must run with exit code 0 (python scripts/run_examples.py)."""

import importlib.util
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "run_examples.py"
spec = importlib.util.spec_from_file_location("vibeshield_run_examples", SCRIPT)
run_examples = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = run_examples
spec.loader.exec_module(run_examples)

FILES = run_examples.example_files()


def test_the_examples_for_the_documented_features_exist():
    names = {path.name for path in FILES}
    for expected in (
        "wrapper_options_usage.py", "vibe_fetch_budget_usage.py", "stack_sanitizer_usage.py",
        "permission_matrix_usage.py", "prompt_shield_class_usage.py", "request_validator_usage.py", "showcase.py",
    ):
        assert expected in names


@pytest.mark.parametrize("path", FILES, ids=lambda path: path.name)
def test_example_runs(path):
    ok, output, _ = run_examples.run_example(path)
    assert ok, "\n".join(output.splitlines()[-20:])
