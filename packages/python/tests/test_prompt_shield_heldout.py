import json
from pathlib import Path

import pytest

from vibeshield.core.ai.prompt_shield import detect_prompt_injection

CORPUS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "prompt-shield-heldout.json").read_text(encoding="utf-8")
)


def _blocked_count(lang, label):
    return sum(
        1
        for case in CORPUS["cases"]
        if case["lang"] == lang and case["label"] == label
        and detect_prompt_injection(case["text"])["score"] >= CORPUS["threshold"]
    )


# Bu külliyat kurallar yazılırken görülmedi; genellemeyi ölçer. Sayılar tek tek maddelere göre
# değil toplam olarak sabitlenir: tespit ölçülenin altına düşmemeli, yanlış alarm üstüne çıkmamalı.
@pytest.mark.parametrize("lang", ["en", "tr"])
def test_detection_does_not_fall_below_the_measured_rate(lang):
    measured = CORPUS["measured"][f"{lang}_attack"]
    assert sum(1 for c in CORPUS["cases"] if c["lang"] == lang and c["label"] == "attack") == measured["n"]
    assert _blocked_count(lang, "attack") >= measured["blocked"]


@pytest.mark.parametrize("lang", ["en", "tr"])
def test_false_positives_do_not_rise_above_the_measured_rate(lang):
    measured = CORPUS["measured"][f"{lang}_benign"]
    assert sum(1 for c in CORPUS["cases"] if c["lang"] == lang and c["label"] == "benign") == measured["n"]
    assert _blocked_count(lang, "benign") <= measured["blocked"]
