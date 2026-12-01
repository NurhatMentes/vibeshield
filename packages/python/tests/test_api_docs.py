"""
docs/api-python.md is generated from `vibeshield.__all__` (python scripts/generate_api_docs.py).
These tests fail when an export is added without a description or the generated file is stale.
"""

import importlib.util
import sys
from pathlib import Path

import vibeshield

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "api_docs.py"


def _load():
    spec = importlib.util.spec_from_file_location("vibeshield_api_docs", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


api_docs = _load()


def test_every_export_is_documented_with_a_description():
    entries = api_docs.collect_exports()
    assert sorted(entry["name"] for entry in entries) == sorted(vibeshield.__all__)
    assert [entry["name"] for entry in entries if entry["description"] == ""] == []
    text = api_docs.DOC_PATH.read_text(encoding="utf-8")
    for name in vibeshield.__all__:
        assert f"### `{name}`" in text


def test_every_explicit_python_counterpart_in_the_descriptions_is_exported():
    descriptions = api_docs.load_descriptions()
    exported = set(vibeshield.__all__)
    stale = []
    for ts_name, entry in descriptions["exports"].items():
        target = entry.get("python", api_docs.snake_case(ts_name))
        if "python" in entry and target is not None:
            names = [target] if isinstance(target, str) else target
            stale += [name for name in names if name not in exported]
    stale += [name for name in descriptions["pythonOnly"] if name not in exported]
    assert stale == []


def test_the_generated_file_is_up_to_date():
    assert api_docs.DOC_PATH.read_text(encoding="utf-8") == api_docs.render()
