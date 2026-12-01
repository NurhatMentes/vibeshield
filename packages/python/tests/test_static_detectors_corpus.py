import json
from pathlib import Path

import pytest

from vibeshield.core.scanners.deserialization_detector import detect_unsafe_deserialization
from vibeshield.core.scanners.missing_auth_detector import detect_missing_auth_middleware
from vibeshield.core.scanners.rce_detector import detect_rce_patterns

VECTORS = Path(__file__).resolve().parents[3] / "test-vectors"
CORPORA = {
    name: json.loads((VECTORS / name).read_text(encoding="utf-8"))
    for name in ("static-detectors-heldout.json", "static-detectors-dev-corpus.json")
}
DETECTORS = {
    "rce": detect_rce_patterns,
    "deserialization": detect_unsafe_deserialization,
    "auth": detect_missing_auth_middleware,
}
SEVERE = {"high", "critical"}


def _count(corpus, language, label):
    result = {"n": 0, "reported": 0, "reportedHighOrCritical": 0}
    for case in corpus["cases"]:
        if case["language"] != language or case["label"] != label:
            continue
        findings = DETECTORS[case["detector"]](case["code"], language=language)["findings"]
        result["n"] += 1
        result["reported"] += 1 if findings else 0
        result["reportedHighOrCritical"] += 1 if any(f["severity"] in SEVERE for f in findings) else 0
    return result


# Sayılar tek tek maddelere göre değil toplam olarak sabitlenir: tespit ölçülenin altına düşmemeli,
# zararsız kodda rapor ölçülenin üstüne çıkmamalı. "heldout" kurallar dondurulduktan sonra yazıldı;
# "dev-corpus" ise kurallar değişirken görüldü, yalnızca gerileme tabanı olarak durur.
@pytest.mark.parametrize("name", sorted(CORPORA))
@pytest.mark.parametrize("language", ["javascript", "python"])
def test_detection_does_not_fall_below_the_measured_counts(name, language):
    corpus = CORPORA[name]
    measured = corpus["measured"][f"{language}_vulnerable"]
    actual = _count(corpus, language, "vulnerable")
    assert actual["n"] == measured["n"]
    assert actual["reported"] >= measured["reported"]
    assert actual["reportedHighOrCritical"] >= measured["reportedHighOrCritical"]


@pytest.mark.parametrize("name", sorted(CORPORA))
@pytest.mark.parametrize("language", ["javascript", "python"])
def test_reports_on_benign_code_do_not_rise_above_the_measured_counts(name, language):
    corpus = CORPORA[name]
    measured = corpus["measured"][f"{language}_benign"]
    actual = _count(corpus, language, "benign")
    assert actual["n"] == measured["n"]
    assert actual["reported"] <= measured["reported"]
    assert actual["reportedHighOrCritical"] <= measured["reportedHighOrCritical"]
