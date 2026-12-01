"""The static detectors never lose a finding of the pinned baseline (test-vectors/static-detectors-baseline.json)."""
import json
from pathlib import Path

import pytest

from vibeshield.core.scanners.deserialization_detector import detect_unsafe_deserialization
from vibeshield.core.scanners.missing_auth_detector import detect_missing_auth_middleware
from vibeshield.core.scanners.rce_detector import detect_rce_patterns

VECTORS = Path(__file__).resolve().parents[3] / "test-vectors"


def _read(name):
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


BASELINE = _read("static-detectors-baseline.json")
RULES = _read("static-detector-rules.json")["rules"]
DETECTORS = {
    "rce": detect_rce_patterns,
    "deserialization": detect_unsafe_deserialization,
    "auth": detect_missing_auth_middleware,
}
RANK = {"warning": 1, "high": 2, "critical": 3}

# Çağrı hedefleri kesişen kurallar bir ailedir: aynı çağrı için kurallardan yalnızca biri seçilir.
_FAMILY = {}


def _find(rule_id):
    root = rule_id
    while _FAMILY.get(root, root) != root:
        root = _FAMILY[root]
    return root


_by_target = {}
for _rule in RULES:
    _FAMILY[_rule["id"]] = _rule["id"]
    if _rule["pattern"]["kind"] != "call":
        continue
    for _target in _rule["pattern"].get("targets", []):
        _key = f"{_rule['language']}:{_target}"
        _other = _by_target.get(_key)
        if _other is None:
            _by_target[_key] = _rule["id"]
        else:
            _FAMILY[_find(_rule["id"])] = _find(_other)


def lost_findings(baseline, result):
    """Findings of the pinned baseline that the result no longer has (same family, same line, at least the same severity)."""
    return [
        [rule, line, severity]
        for rule, line, severity in baseline
        if not any(
            _find(f["rule"]) == _find(rule) and f["line"] == line and RANK[f["severity"]] >= RANK[severity]
            for f in result["findings"]
        )
    ]


FILES = {
    "static-detectors.json": lambda c: f"{c['detector']}/{c['language']}: {c['name']}",
    "static-detectors-dev-corpus.json": lambda c: c["id"],
    "static-detectors-heldout.json": lambda c: c["id"],
}


@pytest.mark.parametrize("name", sorted(FILES))
def test_no_finding_of_the_baseline_is_removed_or_lowered(name):
    key_of = FILES[name]
    pinned = BASELINE[name]
    assert pinned
    lost = []
    for case in _read(name)["cases"]:
        baseline = pinned.get(key_of(case))
        if baseline is None:
            continue
        missing = lost_findings(baseline, DETECTORS[case["detector"]](case["code"], language=case["language"]))
        if missing:
            lost.append(f"{key_of(case)}: {missing}")
    assert lost == []


def test_the_check_reports_a_lowered_severity_and_accepts_a_stronger_rule_of_the_same_family():
    def result(rule, severity):
        return {"findings": [{"rule": rule, "line": 3, "severity": severity}]}

    assert len(lost_findings([["py-subprocess-shell", 3, "critical"]], result("py-process-dynamic-command", "warning"))) == 1
    assert lost_findings([["py-process-dynamic-command", 3, "warning"]], result("py-subprocess-shell", "critical")) == []
    assert len(lost_findings([["py-dynamic-attribute", 3, "high"]], result("py-shell-command", "critical"))) == 1
