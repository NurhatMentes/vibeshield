"""sanitize_url must give the same answer as the TypeScript sanitizeUrl for every vector (test-vectors/sanitize-url.json)."""

import json
from pathlib import Path

import pytest

from vibeshield import sanitize_url

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "sanitize-url.json").read_text(encoding="utf-8"))["cases"]
OPTION_NAMES = {"skipFields": "skip_fields", "maxDepth": "max_depth"}


@pytest.mark.parametrize("case", VECTORS, ids=lambda case: json.dumps(case["input"], ensure_ascii=False)[:70])
def test_shared_vectors_match_typescript(case):
    options = {OPTION_NAMES.get(key, key): value for key, value in (case.get("options") or {}).items()}
    assert sanitize_url(case["input"], options) == case["expected"]


def test_a_non_string_is_blocked():
    for value in (None, 5, b"http://a/", ["http://a/"]):
        assert sanitize_url(value) == "about:blank"
