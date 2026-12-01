"""
VibeShield password policy tests (Python).

The shared cases live in test-vectors/password.json and are asserted by the
TypeScript suite as well. The decorator is exercised through real FastAPI
(TestClient) and Flask (test_client) applications.
"""

import hashlib
import importlib.util
import json
import math
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from flask import Flask, request as flask_request
from pydantic import BaseModel

from vibeshield.core.auth.password_protector import (
    COMMON_PASSWORDS,
    PASSWORD_MESSAGES,
    calculate_shannon_entropy,
    validate_password,
    generate_password_policy_report,
)
from vibeshield.adapters.password_validator import validate_password_policy
from vibeshield.core.auth.published_phrases import PUBLISHED_PHRASES

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "password.json").read_text(encoding="utf-8")
)

STRONG = "Tr0ub4dor&3Secure!"
COMMON_ERROR = PASSWORD_MESSAGES["common"]
OPTION_NAMES = {
    "minLength": "min_length",
    "maxLength": "max_length",
    "requireComplexity": "require_complexity",
    "passphraseMinLength": "passphrase_min_length",
}
WEAK_CORPUS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "weak-corpus.json").read_text(encoding="utf-8")
)["passwords"]


def _options(case):
    return {OPTION_NAMES[key]: value for key, value in case.get("options", {}).items()}


# ── Shared vectors ──────────────────────────────────────────────────────

@pytest.mark.parametrize("case", VECTORS["cases"], ids=[case["name"] for case in VECTORS["cases"]])
def test_shared_vector(case):
    options = _options(case)
    if case.get("setupError"):
        with pytest.raises((TypeError, ValueError), match=r"\[VibeShield\] password"):
            validate_password("Xk9$mQ2#vL5@wZ8!", case.get("context"), **options)
        if options:
            with pytest.raises((TypeError, ValueError), match=r"\[VibeShield\] password policy"):
                validate_password_policy(**options)
        return
    result = validate_password(case.get("password"), case.get("context"), **options)
    expected = dict(case["expected"])
    expected["estimated_bits"] = expected.pop("estimatedBits")
    assert result == expected
    assert result["valid"] is case["accept"]
    if "expectedReport" in case:
        assert generate_password_policy_report(case.get("password"), case.get("context"), **options) == case["expectedReport"]


def test_embedded_list_matches_the_pinned_hash():
    digest = hashlib.sha256("\n".join(sorted(COMMON_PASSWORDS)).encode("utf-8")).hexdigest()
    assert digest == VECTORS["commonPasswordsSha256"]


# ── Entropy ─────────────────────────────────────────────────────────────

def test_entropy_empty():
    assert calculate_shannon_entropy("") == 0.0


def test_entropy_single_repeated():
    assert calculate_shannon_entropy("aaaaa") == 0.0


def test_entropy_two_alternating():
    assert calculate_shannon_entropy("abab") == 1.0


def test_entropy_diverse():
    assert calculate_shannon_entropy("P@ssw0rd123!") > 3.0


def test_entropy_counts_astral_characters_once():
    assert calculate_shannon_entropy("😀😁😂🤣") == 2.0


def test_entropy_of_a_non_string_is_zero():
    assert calculate_shannon_entropy(42) == 0.0


# ── Basic validation and length ─────────────────────────────────────────

def test_validation_empty():
    res = validate_password("")
    assert res["valid"] is False
    assert res["score"] == 0
    assert "Password cannot be empty" in res["errors"]
    assert res["strength"] == "very_weak"


def test_validation_max_length():
    res = validate_password("a" * 129)
    assert res["valid"] is False
    assert "Password length exceeds maximum limit of 128 characters" in res["errors"]


def test_validation_min_length():
    res = validate_password("Short1!")
    assert res["valid"] is False
    assert "Password is too short (minimum 12 characters required)" in res["errors"]


def test_validation_custom_min_length():
    assert validate_password("Kq7!vTx2", min_length=8)["valid"] is True
    assert validate_password("Kq7!vTx2")["valid"] is False


def test_validation_custom_max_length():
    password = "Kq7!vTx2Lm9#pWz4R"
    assert validate_password(password, max_length=16)["errors"] == [
        "Password length exceeds maximum limit of 16 characters"
    ]
    assert validate_password(password, max_length=17)["valid"] is True


@pytest.mark.parametrize("value", [123456789012, ["x"], {"a": 1}, None, True, b"Tr0ub4dor&3Secure!", 1.5, object()])
def test_non_string_password_is_rejected_without_raising(value):
    """PW-3."""
    res = validate_password(value)
    assert res["valid"] is False
    assert res["errors"] == ["Password must be a string"]
    assert res["score"] == 0


# ── Options (PW-5) ──────────────────────────────────────────────────────

@pytest.mark.parametrize("min_length", [float("nan"), 0, 7, 129, 200, 12.5, "12", None, True])
def test_invalid_min_length_raises(min_length):
    with pytest.raises((TypeError, ValueError)):
        validate_password(STRONG, None, min_length=min_length)


@pytest.mark.parametrize("max_length", [float("nan"), 11, 1025, 64.5, "128", None])
def test_invalid_max_length_raises(max_length):
    with pytest.raises((TypeError, ValueError)):
        validate_password(STRONG, None, min_length=12, max_length=max_length)


def test_invalid_require_complexity_and_context_raise():
    with pytest.raises(TypeError):
        validate_password(STRONG, None, require_complexity=0)
    with pytest.raises(TypeError):
        validate_password(STRONG, "john")


def test_whitespace_and_single_character_are_invalid_without_complexity():
    assert validate_password(" " * 12, require_complexity=False)["valid"] is False
    assert validate_password("a" * 12, require_complexity=False)["valid"] is False


# ── Common passwords (PW-1, R16) ────────────────────────────────────────

def test_validation_common_password():
    res = validate_password("password123")
    assert res["valid"] is False
    assert COMMON_ERROR in res["errors"]


def test_validation_common_password_case_insensitive():
    res = validate_password("PASSWORD123")
    assert res["valid"] is False
    assert COMMON_ERROR in res["errors"]


def test_validation_not_common_password():
    res = validate_password(STRONG)
    assert COMMON_ERROR not in res["errors"]


def test_common_list_content():
    assert len(COMMON_PASSWORDS) > 300
    for known in ["123456", "password", "qwerty", "letmein", "iloveyou", "welcome", "admin", "dragon", "monkey",
                  "summer", "1q2w3e4r", "trustno1"]:
        assert known in COMMON_PASSWORDS
    for junk in ["frosinone", "salernitana", "aufwiedersehen", "123456q", "konnichiwa"]:
        assert junk not in COMMON_PASSWORDS
    for entry in COMMON_PASSWORDS:
        assert len(entry) >= 3 and entry.isascii() and entry.isalnum() and entry == entry.lower()


@pytest.mark.parametrize("password", [
    "Password123!", "P@ssw0rd1234", "Welcome2025!", "Qwertyuiop1!", "Admin@123456", "Summer2025!!",
])
def test_decorated_common_passwords_are_rejected(password):
    res = validate_password(password)
    assert res["valid"] is False
    assert COMMON_ERROR in res["errors"]
    assert res["score"] <= 10
    assert res["strength"] == "very_weak"


# ── Complexity ──────────────────────────────────────────────────────────

def test_validation_complexity_pass():
    assert validate_password("VkqmZwpx4gtbNr")["valid"] is True
    assert validate_password("vkqm#wpx4gtbnr")["valid"] is True
    assert validate_password("VKQM#WPX4GTBNR")["valid"] is True


def test_validation_complexity_fail():
    res = validate_password("vkqmzwpxhgtbnr")
    assert res["valid"] is False
    assert PASSWORD_MESSAGES["complexity"] in res["errors"]


def test_validation_complexity_disabled():
    assert validate_password("vkqmzwpxhgtbnr", require_complexity=False)["valid"] is True


def test_non_ascii_digits_and_letters_are_classified():
    """G-24."""
    assert validate_password("Vkqmzwpxhgt١")["valid"] is True
    assert PASSWORD_MESSAGES["complexity"] in validate_password("жъщйфывбюэзґ")["errors"]
    assert validate_password("ЖъщйФывбюЭ7ґ")["valid"] is True


# ── Context (PW-4) ──────────────────────────────────────────────────────

CONTEXT = {
    "username": "john_doe",
    "firstName": "John",
    "lastName": "Doering",
    "email": "john.doe@example.com",
    "birthDate": "1990-05-15",
}


def test_validation_context_username():
    res = validate_password("Passjohn_doe123!", CONTEXT)
    assert res["valid"] is False
    assert any("username" in e for e in res["errors"])


def test_validation_context_username_too_short():
    assert validate_password("Kq7!jdo-Tx2vLm9", {"username": "jdo"})["valid"] is True


def test_validation_context_first_name():
    res = validate_password("Kq7!john-Tx2vLm", CONTEXT)
    assert any("firstName" in e for e in res["errors"])


def test_validation_context_last_name():
    res = validate_password("Kq7!doering-Tx2v", CONTEXT)
    assert any("lastName" in e for e in res["errors"])


def test_validation_context_email_local_part():
    res = validate_password("Kq7!zoey.k-Tx2vLm", {"email": "zoey.k@example.com"})
    assert res["errors"] == ["Password contains predictable user context information: email"]


def test_validation_context_email_domain_is_ignored():
    assert validate_password("Overcoming-Fear7!", {"email": "zoe@mail.com"})["valid"] is True
    assert validate_password("Kq7!zanzibar-Tx2", {"email": "ab.cd@zanzibar.com"})["valid"] is True


def test_validation_context_birth_year():
    res = validate_password("Kq7!vTx2-1990-Lm", CONTEXT)
    assert any("birthDate" in e for e in res["errors"])


def test_validation_context_two_digit_date_parts_are_ignored():
    assert validate_password("Kq7!vTx2-15-Lm9#", {"birthDate": "1990-05-15"})["valid"] is True


def test_context_evasions_are_caught():
    leak = ["Password contains predictable user context information: username"]
    assert validate_password("JDoe-2025-xyzK!", {"username": "j.doe"})["errors"] == leak
    assert validate_password("4lice-2025-xyzK!", {"username": "alice"})["errors"] == leak
    assert validate_password("okibu-2025-xyzK!", {"username": "ubiko"})["errors"] == leak
    assert validate_password("Zk-90417-xyzK!w", {"username": 90417})["errors"] == leak


def test_context_value_is_not_echoed():
    res = validate_password("Kq7!zanzibar-Tx2v", {"username": "Zanzibar"})
    assert "zanzibar" not in json.dumps(res).lower()


# ── Repetition and sequences (R17) ──────────────────────────────────────

def test_validation_repetitive_characters():
    res = validate_password("Kq7!vTaaax2Lm9")
    assert res["valid"] is True
    assert res["warnings"] == ["Password contains repetitive characters"]


def test_validation_sequential_characters_ascending():
    res = validate_password("Kq7!vTxyz2Lm9#")
    assert res["valid"] is True
    assert res["warnings"] == ["Password contains sequential characters"]


def test_validation_sequential_characters_descending():
    res = validate_password("Kq7!vT321x2Lm#")
    assert res["warnings"] == ["Password contains sequential characters"]


@pytest.mark.parametrize("password", [
    "Aaaaaaaaaaa1", "Aa1Aa1Aa1Aa1", "Abcd1234!!!xyz", "Abc123xyz!!!", "Abcdefghijkl1234", "1qaz2wsx3edc!Q",
    "Kq7!-asdfgh-Tx2",
])
def test_repetition_and_sequences_are_errors(password):
    res = validate_password(password)
    assert res["valid"] is False
    assert res["strength"] in ("weak", "very_weak")


def test_pattern_errors_name_the_reason():
    assert PASSWORD_MESSAGES["patterns"] in validate_password("Kq7!vTx2-fedcba")["errors"]
    assert validate_password("Kq7!vTKq7!vTKq")["errors"] == [PASSWORD_MESSAGES["repeated_unit"]]
    assert PASSWORD_MESSAGES["dominant"] in validate_password("Zaaaaaaa1!bZ")["errors"]


# ── Scoring ─────────────────────────────────────────────────────────────

def test_scoring_basic():
    res = validate_password(STRONG)
    assert res["score"] >= 80
    assert res["strength"] == "very_strong"


def test_scoring_reductions():
    assert validate_password("password123")["score"] <= 10
    with_leak = validate_password("zanzi_barKq7!vTx", {"username": "zanzi_bar"})
    without_leak = validate_password("zanzi_barKq7!vTx")
    assert with_leak["score"] < without_leak["score"]
    assert validate_password("Kq7!vTaaax2Lm9")["score"] < validate_password("Kq7!vTabax2Lm9")["score"]


def test_scoring_bounds():
    for password in ["", "a", "aB1!" * 30, STRONG, "Xk9$mQ2#vL5@wZ8!" * 8]:
        res = validate_password(password)
        assert 0 <= res["score"] <= 100
        assert isinstance(res["score"], int)


def test_strength_classification():
    assert validate_password("Ab1Cd2Ef3Gh4")["strength"] == "medium"
    assert validate_password("Xk9$mQ2#vL5@wZ8!")["strength"] == "very_strong"
    assert validate_password("Password123!")["strength"] == "very_weak"


def test_rejected_password_is_never_labelled_medium_or_stronger():
    """PW-1, E4."""
    for case in VECTORS["cases"]:
        if case.get("setupError") or case["expected"]["valid"]:
            continue
        assert case["expected"]["score"] < 40
        assert case["expected"]["strength"] in ("very_weak", "weak")


def test_score_grows_with_length():
    scores = [validate_password(p)["score"] for p in ["Kq7!vTx2Lm9#", "Kq7!vTx2Lm9#pW", "Kq7!vTx2Lm9#pWz4", "Kq7!vTx2Lm9#pWz4Rb"]]
    assert scores == sorted(scores) and len(set(scores)) == len(scores)


def test_estimated_bits():
    """PW-6."""
    assert validate_password("Xk9$mQ2#vL5@wZ8!")["estimated_bits"] == math.floor(16 * math.log2(95))


# ── Report (E4, PW-6) ───────────────────────────────────────────────────

def test_policy_report_content():
    accepted = generate_password_policy_report(STRONG)
    assert "✅ ACCEPTED" in accepted
    assert "Strength Score:" in accepted
    assert "Errors: None" in accepted
    assert "Warnings: None" in accepted
    rejected = generate_password_policy_report("123456")
    assert "❌ REJECTED" in rejected
    assert "Errors:\n  - " in rejected


@pytest.mark.parametrize("password", ["Securejohn_doe12!", "abcdefghijklmnop", "Abcd1234!!!xyz", "Password123!"])
def test_policy_report_does_not_contradict_itself(password):
    report = generate_password_policy_report(password, {"username": "john_doe"})
    assert "❌ REJECTED" in report
    assert "Validation Status: Fail" in report
    assert "(VERY WEAK)" in report or "(WEAK)" in report


def test_policy_report_units_and_no_echo():
    report = generate_password_policy_report("Xk9$mQ2#vL5@wZ8!")
    assert "bits per character" in report
    assert "Estimated Strength: 105 bits" in report
    assert "Xk9$mQ2#vL5@wZ8!" not in report
    assert "✅ ACCEPTED" in generate_password_policy_report("Kq7!vTx2", None, min_length=8)


# ── Linear time ─────────────────────────────────────────────────────────

def test_input_beyond_max_length_is_not_analysed():
    started = time.perf_counter()
    for size in (100_000, 1_000_000):
        assert validate_password("aB1!" * (size // 4))["errors"] == [
            "Password length exceeds maximum limit of 128 characters"
        ]
    assert time.perf_counter() - started < 0.2


def test_hostile_input_at_the_largest_max_length_is_fast():
    hostile = ["password" * 128, "pass" * 256, "a1" * 512, "1qaz2wsx" * 128, "aB3!xK9$" * 128]
    started = time.perf_counter()
    for password in hostile:
        validate_password(password, {"username": "pass" * 200}, max_length=1024)
    assert time.perf_counter() - started < 3.0


# ══════════════════════════════════════════════════════════════════════════
# Review findings (core)
# ══════════════════════════════════════════════════════════════════════════

LOWER = "abcdefghijklmnopqrstuvwxyz"
PUNCTUATION = "!@#$%^&*()-_=+[]{};:,.<>?/"
ALL_CLASSES = LOWER + LOWER.upper() + "0123456789" + PUNCTUATION


def test_weak_corpus_is_rejected_except_for_the_pinned_known_limits():
    assert len(WEAK_CORPUS) > 700
    accepted = [password for password in WEAK_CORPUS if validate_password(password)["valid"]]
    assert sorted(accepted) == sorted(VECTORS["weakCorpusAccepted"])
    assert len(accepted) / len(WEAK_CORPUS) < 0.01


def test_h3_padding_a_weak_password_never_makes_it_valid():
    import random

    rnd = random.Random(4242)
    known = set(VECTORS["weakCorpusAccepted"])
    rescued = []
    for password in WEAK_CORPUS:
        if password in known:
            continue
        for round_ in range(6):
            padding = "".join(rnd.choice(ALL_CLASSES) for _ in range(rnd.randint(1, 3)))
            candidate = password + padding if round_ % 2 == 0 else padding + password
            if validate_password(candidate)["valid"]:
                rescued.append(candidate)
    assert rescued == []


@pytest.mark.parametrize("password", [
    "Summer2025!!x", "ThePassword123!", "BigPassword2024!", "Password4ever!!", "NotPassword123!", "Admin@2468#97",
    "Dragon2025#?=+",
])
def test_h3_a_padded_common_word_is_still_common(password):
    res = validate_password(password)
    assert COMMON_ERROR in res["errors"]
    assert res["strength"] == "very_weak"


@pytest.mark.parametrize("password", [
    "Zaq12wsxCde3", "1qazXSW@3edc", "ZAQ!2wsxCDE#", "!@#$%^&*()Aa1", "qpwoeirutyQ1!", "azsxdcfvgbhn1A", "A1s2d3f4g5h6!",
    "1A2b3C4d5E6f!",
])
def test_m4_keyboard_walks_are_rejected(password):
    assert PASSWORD_MESSAGES["patterns"] in validate_password(password)["errors"]


@pytest.mark.parametrize("password", [
    "pa\u200bss\u200bwo\u200brd\u200b123!A", "P.a.s.s.w.o.r.d.1", "P\u00e1ssword123!", "Pa\u0301ssword123!",
    "\uff30\uff41\uff53\uff53\uff57\uff4f\uff52\uff44123!", "İSTANBUL1453!a",
])
def test_m5_disguised_common_passwords_are_rejected(password):
    assert COMMON_ERROR in validate_password(password)["errors"]


def test_m5_nfc_and_nfd_get_the_same_verdict_and_invisible_characters_add_no_length():
    import unicodedata

    for password in ["Zo\u00eb-Kq7!vTx2Lm", "Cr\u00e8me-Br\u00fbl\u00e9e-7391", "P\u00e1ssword123!"]:
        nfc = validate_password(unicodedata.normalize("NFC", password))
        nfd = validate_password(unicodedata.normalize("NFD", password))
        assert nfd["valid"] is nfc["valid"]
        assert nfd["errors"] == nfc["errors"]
    errors = validate_password("Kq7!vTx2\u200b\u200b\u200b\u200b")["errors"]
    assert "Password is too short (minimum 12 characters required)" in errors


@pytest.mark.parametrize("ch", ["\u1c89", "\u0378", "\ua7cb"])
def test_l1a_characters_outside_the_frozen_tables_are_other_characters(ch):
    assert validate_password("Kq7vTx2Lm9p" + ch)["valid"] is True
    assert PASSWORD_MESSAGES["complexity"] in validate_password("kqvtxlmpwzrb" + ch)["errors"]


def test_m6_context_folds_accents_and_turkish_letters_on_both_sides():
    def leak(field):
        return [f"Password contains predictable user context information: {field}"]

    assert validate_password("Kq7!alice-Tx2vLm", {"username": "@alice"})["errors"] == leak("username")
    assert validate_password("Kq7!jose-Tx2vLm9", {"name": "José Müller"})["errors"] == leak("name")
    assert validate_password("Kq7!Müller-Tx2vL", {"name": "Jose Muller"})["errors"] == leak("name")
    assert validate_password("Kq7!ışık-Tx2vLm9", {"name": "IŞIK"})["errors"] == leak("name")
    assert validate_password("Kq7!ISIK-Tx2vLm9", {"name": "ışık"})["errors"] == leak("name")


@pytest.mark.parametrize("value", [["alice"], {"a": 1}, True, 1.5, float("nan"), b"alice", object(), 2 ** 60])
def test_m6_unusable_context_values_raise(value):
    with pytest.raises(TypeError):
        validate_password(STRONG, {"username": value})


def test_m6_none_is_skipped_and_integral_numbers_are_text():
    assert validate_password(STRONG, {"username": None, "email": None})["valid"] is True
    assert validate_password("Zk-90417-xyzK!w", {"username": 90417.0})["valid"] is False
    assert validate_password("Zk-90417-xyzK!w", {"username": 90417})["valid"] is False


def test_l1b_context_errors_come_in_field_name_order():
    a = validate_password("zeta-Kq7!vTx2-alfa", {"zeta": "zeta", "10": "alfa", "alfa": "alfa"})
    b = validate_password("zeta-Kq7!vTx2-alfa", {"alfa": "alfa", "zeta": "zeta", "10": "alfa"})
    assert a["errors"] == b["errors"]
    assert [error.split(": ")[1] for error in a["errors"]] == ["10", "alfa", "zeta"]


def test_h2_a_huge_context_value_costs_no_more_than_a_short_one():
    huge = {"username": "ab " * 350_000, "email": "x" * 1_000_000 + "@example.com", "name": "é" * 1_000_000}
    started = time.perf_counter()
    for _ in range(20):
        validate_password("Kq7!vTx2Lm9#pWz4", huge)
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize("phrase", PUBLISHED_PHRASES)
def test_published_passphrases_are_rejected_in_every_usual_spelling(phrase):
    import unicodedata

    title = " ".join(word[:1].upper() + word[1:] for word in phrase.split(" "))
    spellings = [phrase, phrase.replace(" ", "-"), phrase.replace(" ", "_"), title.replace(" ", ""), title + " 2024!",
                 phrase.upper(), unicodedata.normalize("NFD", phrase)]
    for password in spellings:
        res = validate_password(password, max_length=256)
        assert res["valid"] is False
        if len(password) >= 12:
            assert COMMON_ERROR in res["errors"]


def test_the_xkcd_passphrase_is_very_weak():
    assert validate_password("correct horse battery staple")["strength"] == "very_weak"


def test_m7_length_beats_composition():
    assert validate_password("plum tangle vortex harbor")["valid"] is True
    assert validate_password("plumtanglevortexhar")["errors"] == [PASSWORD_MESSAGES["complexity"]]
    assert validate_password("plumtanglevortex", passphrase_min_length=16)["valid"] is True
    assert validate_password("plum tangle vortex harbor", passphrase_min_length=30)["valid"] is False
    # Uzunluk diğer kuralları kaldırmaz.
    assert validate_password("passwordpasswordpassword")["valid"] is False
    assert validate_password("abcdefghijklmnopqrstuvwxyz")["valid"] is False
    assert validate_password("a" * 26)["valid"] is False


def test_m7_random_passphrases_are_accepted():
    import random

    words = ["plum", "tangle", "vortex", "harbor", "lantern", "quartz", "meadow", "copper", "thistle", "barley",
             "cinder", "orbit", "velvet", "gravel", "maple", "ember", "tundra", "pebble", "walnut", "saffron"]
    rnd = random.Random(99)
    for _ in range(2000):
        chosen = [rnd.choice(words) for _ in range(rnd.randint(4, 6))]
        if len(set(chosen)) < 3:
            continue
        assert validate_password(rnd.choice(["-", " ", "."]).join(chosen))["errors"] == []


@pytest.mark.parametrize("value", ["x", 11, 1025, 20.0, True])
def test_invalid_passphrase_min_length_raises(value):
    with pytest.raises((TypeError, ValueError)):
        validate_password(STRONG, passphrase_min_length=value)


def test_l2_an_accepted_password_is_never_labelled_weak():
    for case in VECTORS["cases"]:
        if case.get("setupError") or not case["expected"]["valid"]:
            continue
        assert case["expected"]["score"] >= 40
        assert case["expected"]["strength"] in ("medium", "strong", "very_strong")
    warned = validate_password("Xaaa9!kLmQw#")
    assert warned["valid"] is True and len(warned["warnings"]) == 2 and warned["strength"] == "medium"


def test_l3_symbols_are_not_digit_entries_and_two_short_runs_only_warn():
    assert validate_password("Kq7vTx2Lm9pW!!!")["errors"] == []
    two_runs = validate_password("Kq7aaaTx2bbb")
    assert two_runs["valid"] is True
    assert two_runs["warnings"] == [PASSWORD_MESSAGES["repetitive_warning"]]


def test_word_and_date_rules_reject_names_and_dates_but_not_generator_output():
    import random

    for password in ["Elizabeth123!", "JohnSmith123!", "John.Smith1!", "HelloWorld123!", "Cumhuriyet1923!", "Zanzibar#2931!"]:
        assert validate_password(password)["valid"] is False
    for password in ["01011990Aa!!", "01/01/1990Aa", "1990-01-01Aa!", "19901990Aa!!", "29101923Aa!!"]:
        assert PASSWORD_MESSAGES["date_based"] in validate_password(password)["errors"]
    rnd = random.Random(20261201)
    rejected12 = 0
    rejected16 = []
    for _ in range(10000):
        twelve = "".join(rnd.choice(ALL_CLASSES) for _ in range(12))
        if not validate_password(twelve, require_complexity=False)["valid"]:
            rejected12 += 1
        sixteen = "".join(rnd.choice(ALL_CLASSES) for _ in range(16))
        if not validate_password(sixteen, require_complexity=False)["valid"]:
            rejected16.append(sixteen)
    # 12 karakterlik rastgele parolalarda kabul edilen yanlış ret oranı: binde birin altında.
    assert rejected12 < 10
    assert rejected16 == []


# ══════════════════════════════════════════════════════════════════════════
# Decorator: FastAPI
# ══════════════════════════════════════════════════════════════════════════

class Registration(BaseModel):
    username: str = ""
    password: str


def _fastapi_app():
    app = FastAPI()
    calls = []

    @app.post("/async-request")
    @validate_password_policy()
    async def async_request(request: Request):
        calls.append("async-request")
        return {"ok": True, "raw": (await request.body()).decode("utf-8")}

    @app.post("/async-model")
    @validate_password_policy()
    async def async_model(item: Registration):
        calls.append("async-model")
        return {"ok": True, "username": item.username}

    @app.post("/async-bare")
    @validate_password_policy()
    async def async_bare():
        calls.append("async-bare")
        return {"ok": True}

    @app.post("/sync-request")
    @validate_password_policy()
    def sync_request(request: Request):
        calls.append("sync-request")
        return {"ok": True}

    @app.post("/sync-model")
    @validate_password_policy()
    def sync_model(item: Registration):
        calls.append("sync-model")
        return {"ok": True, "username": item.username}

    @app.post("/sync-bare")
    @validate_password_policy()
    def sync_bare():
        calls.append("sync-bare")
        return {"ok": True}

    @app.post("/items/{item_id}")
    @validate_password_policy(field="new_password", context_fields=["login"])
    async def with_path(item_id: int, q: str = "x"):
        calls.append(f"path-{item_id}-{q}")
        return {"ok": True, "item_id": item_id, "q": q}

    return TestClient(app, raise_server_exceptions=True), calls


FASTAPI_ROUTES = ["/async-request", "/async-model", "/async-bare", "/sync-request", "/sync-model", "/sync-bare"]
BODY_FREE_ROUTES = ["/async-request", "/async-bare", "/sync-request", "/sync-bare"]


@pytest.mark.parametrize("route", FASTAPI_ROUTES)
def test_fastapi_valid_password_reaches_the_handler(route):
    """P-19, P-20: the body is really read in async and sync handlers."""
    client, calls = _fastapi_app()
    response = client.post(route, json={"password": "Xk9$mQ2#vL5@wZ8!", "username": "john"})
    assert response.status_code == 200, response.text
    assert response.json()["ok"] is True
    assert calls == [route.lstrip("/")]


@pytest.mark.parametrize("route", FASTAPI_ROUTES)
@pytest.mark.parametrize("password", ["123456", "Password123!", "Zx1!"])
def test_fastapi_weak_password_is_rejected(route, password):
    """P-07, P-19: no handler shape lets a weak password through."""
    client, calls = _fastapi_app()
    response = client.post(route, json={"password": password, "username": "john"})
    assert response.status_code == 400
    body = response.json()
    assert body["error"] == "Bad Request"
    assert body["message"] == "Password does not meet security requirements"
    assert body["details"]["valid"] is False
    assert password not in response.text
    assert calls == []


def test_fastapi_handler_can_still_read_the_body():
    client, _ = _fastapi_app()
    payload = {"password": STRONG, "username": "john"}
    assert json.loads(client.post("/async-request", json=payload).json()["raw"]) == payload


@pytest.mark.parametrize("route", FASTAPI_ROUTES)
def test_fastapi_client_supplied_context_is_ignored(route):
    """P-31."""
    client, calls = _fastapi_app()
    payload = {"password": "Ubiko-Zx9$mQ2#vL", "username": "ubiko"}
    assert client.post(route, json=payload).status_code == 400
    for context in ({"x": 1}, {}, {"username": "bob"}, "none", None, []):
        response = client.post(route, json={**payload, "context": context})
        assert response.status_code == 400
        assert response.json()["details"]["errors"] == [
            "Password contains predictable user context information: username"
        ]
    assert calls == []


@pytest.mark.parametrize("route", BODY_FREE_ROUTES)
@pytest.mark.parametrize("raw", [b"[1,2]", b"null", b'"password"', b"42", b'{"password":', b"", b"\xff\xfe",
                                 b'{"password":123456789012}', b'{"password":["x"]}', b'{"password":null}',
                                 b'{"username":"john"}', b'{"password":"Zk-90417-xyzK!w","username":90417}'])
def test_fastapi_non_object_bodies_and_wrong_types_are_400(route, raw):
    """P-37: never a 500."""
    client, calls = _fastapi_app()
    response = client.post(route, content=raw, headers={"content-type": "application/json"})
    assert response.status_code == 400
    assert response.json()["error"] == "Bad Request"
    assert calls == []


@pytest.mark.parametrize("route", BODY_FREE_ROUTES)
def test_fastapi_form_bodies_are_validated(route):
    """P-18 / PW-6."""
    client, calls = _fastapi_app()
    headers = {"content-type": "application/x-www-form-urlencoded"}
    good = client.post(route, content=urlencode({"password": STRONG, "username": "john"}), headers=headers)
    assert good.status_code == 200, good.text
    assert client.post(route, content=urlencode({"password": "123456"}), headers=headers).status_code == 400
    leak = client.post(route, content=urlencode({"password": "Kq7!john-Tx2vLm", "username": "john"}), headers=headers)
    assert leak.status_code == 400
    duplicated = client.post(route, content=f"password={STRONG}&password=x", headers=headers)
    assert duplicated.status_code == 400
    assert len(calls) == 1


@pytest.mark.parametrize("route", BODY_FREE_ROUTES)
def test_fastapi_json_with_another_content_type_is_validated_not_skipped(route):
    client, calls = _fastapi_app()
    headers = {"content-type": "text/plain"}
    assert client.post(route, content=json.dumps({"password": "123456"}), headers=headers).status_code == 400
    assert client.post(route, content=json.dumps({"password": STRONG}), headers=headers).status_code == 200
    assert len(calls) == 1


def test_fastapi_custom_field_context_fields_and_other_parameters():
    client, calls = _fastapi_app()
    assert client.post("/items/7?q=abc", json={"new_password": STRONG}).json() == {"ok": True, "item_id": 7, "q": "abc"}
    assert client.post("/items/7", json={"password": STRONG}).status_code == 400
    leak = client.post("/items/7", json={"new_password": "Kq7!quixley-Tx2", "login": "quixley"})
    assert leak.json()["details"]["errors"] == ["Password contains predictable user context information: login"]
    assert client.post("/items/7", json={"new_password": "Kq7!quixley-Tx2", "username": "quixley"}).status_code == 200
    assert calls == ["path-7-abc", "path-7-x"]


@pytest.mark.skipif(importlib.util.find_spec("multipart") is None and importlib.util.find_spec("python_multipart") is None,
                    reason="python-multipart is not installed")
def test_fastapi_form_parameters_consumed_by_fastapi_are_still_validated():
    from fastapi import Form

    app = FastAPI()
    calls = []

    @app.post("/form")
    @validate_password_policy()
    async def form_endpoint(password: str = Form(...), username: str = Form("")):
        calls.append(username)
        return {"ok": True}

    client = TestClient(app, raise_server_exceptions=False)
    assert client.post("/form", data={"password": STRONG, "username": "john"}).status_code == 200
    assert client.post("/form", data={"password": "123456", "username": "john"}).status_code == 400
    assert client.post("/form", files={"password": (None, "123456")}).status_code == 400
    assert calls == ["john"]


def test_request_not_found_raises_and_the_handler_is_not_called():
    """P-07: never silently call the handler unvalidated."""
    calls = []

    @validate_password_policy()
    def sync_handler(payload):
        calls.append(payload)
        return "ran"

    @validate_password_policy()
    async def async_handler(payload):
        calls.append(payload)
        return "ran"

    with pytest.raises(RuntimeError, match="could not find the request"):
        sync_handler({"password": "123456"})
    import asyncio

    with pytest.raises(RuntimeError, match="could not find the request"):
        asyncio.run(async_handler({"password": "123456"}))
    assert calls == []


def test_sync_handler_called_outside_a_worker_thread_fails_closed():
    calls = []

    class FakeRequest:
        scope = {"type": "http"}
        headers = {"content-type": "application/json"}

        async def body(self):
            return b'{"password": "Tr0ub4dor&3Secure!"}'

    @validate_password_policy()
    def handler(request):
        calls.append(request)
        return "ran"

    with pytest.raises(Exception):
        handler(FakeRequest())
    assert calls == []


@pytest.mark.parametrize("options", [
    {"field": ""}, {"field": 42}, {"context_fields": "username"}, {"context_fields": ["username", 7]},
    {"context_fields": [""]}, {"min_length": 4}, {"min_length": float("nan")}, {"require_complexity": "no"},
    {"max_length": 5000},
])
def test_decorator_options_are_validated_at_decoration_time(options):
    with pytest.raises((TypeError, ValueError)):
        validate_password_policy(**options)


def test_decorator_keeps_the_handler_metadata():
    @validate_password_policy()
    async def register(request: Request):
        """Docstring."""

    assert register.__name__ == "register"
    assert register.__doc__ == "Docstring."


# ══════════════════════════════════════════════════════════════════════════
# Decorator: Flask
# ══════════════════════════════════════════════════════════════════════════

def _flask_app():
    app = Flask(__name__)
    calls = []

    @app.post("/register")
    @validate_password_policy()
    def register():
        calls.append("register")
        return {"ok": True, "json": flask_request.get_json(silent=True, force=True)}

    @app.post("/change/<int:user_id>")
    @validate_password_policy(field="new_password", context_fields=("login",))
    def change(user_id):
        calls.append(f"change-{user_id}")
        return {"ok": True, "user_id": user_id}

    if importlib.util.find_spec("asgiref") is not None:
        @app.post("/async-register")
        @validate_password_policy()
        async def async_register():
            calls.append("async-register")
            return {"ok": True}

    return app.test_client(), calls


def test_flask_valid_password_reaches_the_view_and_the_body_stays_readable():
    client, calls = _flask_app()
    payload = {"password": STRONG, "username": "john"}
    response = client.post("/register", json=payload)
    assert response.status_code == 200
    assert response.get_json()["json"] == payload
    assert calls == ["register"]


@pytest.mark.parametrize("password", ["123456", "Password123!", "Zx1!"])
def test_flask_weak_password_is_rejected(password):
    client, calls = _flask_app()
    response = client.post("/register", json={"password": password})
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"] == "Bad Request"
    assert body["details"]["valid"] is False
    assert password not in response.get_data(as_text=True)
    assert calls == []


def test_flask_form_bodies_are_validated():
    """P-18."""
    client, calls = _flask_app()
    assert client.post("/register", data={"password": STRONG, "username": "john"}).status_code == 200
    assert client.post("/register", data={"password": "123456"}).status_code == 400
    assert client.post("/register", data={"password": "Kq7!john-Tx2vLm", "username": "john"}).status_code == 400
    assert client.post("/register", data={"password": [STRONG, "x"]}).status_code == 400
    multipart = client.post("/register", data={"password": "123456"}, content_type="multipart/form-data")
    assert multipart.status_code == 400
    assert calls == ["register"]


def test_flask_json_sent_as_text_plain_is_validated_not_skipped():
    """P-18: a view that parses with force=True must not receive an unvalidated password."""
    client, calls = _flask_app()
    weak = client.post("/register", data=json.dumps({"password": "123456"}), content_type="text/plain")
    assert weak.status_code == 400
    good = client.post("/register", data=json.dumps({"password": STRONG}), content_type="text/plain")
    assert good.status_code == 200
    assert calls == ["register"]


def test_flask_client_supplied_context_is_ignored():
    """P-31."""
    client, calls = _flask_app()
    payload = {"password": "Ubiko-Zx9$mQ2#vL", "username": "ubiko"}
    assert client.post("/register", json=payload).status_code == 400
    for context in ({"x": 1}, {}, "none", None, []):
        assert client.post("/register", json={**payload, "context": context}).status_code == 400
    assert calls == []


@pytest.mark.parametrize("raw", [b"[1,2]", b"null", b'"password"', b"42", b'{"password":', b"", b"\xff\xfe",
                                 b'{"password":123456789012}', b'{"password":["x"]}', b'{"password":null}',
                                 b'{"password":"Zk-90417-xyzK!w","username":90417}',
                                 b'{"password":"Tr0ub4dor&3Secure!","username":{"a":1},"context":"x"}'])
def test_flask_non_object_bodies_and_wrong_types_never_cause_a_500(raw):
    """P-37."""
    client, calls = _flask_app()
    response = client.post("/register", data=raw, content_type="application/json")
    assert response.status_code in (200, 400)
    if b"Tr0ub4dor" in raw:
        # M6: a context field that is an object is refused, it does not switch the check off.
        assert response.status_code == 400
        assert response.get_json()["message"] == "Request fields used for the password check must be strings"
    else:
        assert response.status_code == 400
        assert response.get_json()["error"] == "Bad Request"
        assert calls == []


def test_flask_custom_field_and_view_arguments():
    client, calls = _flask_app()
    assert client.post("/change/5", json={"new_password": STRONG}).get_json() == {"ok": True, "user_id": 5}
    assert client.post("/change/5", json={"password": STRONG}).status_code == 400
    leak = client.post("/change/5", json={"new_password": "Kq7!quixley-Tx2", "login": "quixley"})
    assert leak.get_json()["details"]["errors"] == ["Password contains predictable user context information: login"]
    assert calls == ["change-5"]


@pytest.mark.skipif(importlib.util.find_spec("asgiref") is None, reason="flask[async] (asgiref) is not installed")
def test_flask_async_view_is_validated():
    """P-07: async Flask views used to run unvalidated."""
    client, calls = _flask_app()
    assert client.post("/async-register", json={"password": "123456"}).status_code == 400
    assert client.post("/async-register", json={"password": STRONG}).status_code == 200
    assert calls == ["async-register"]


# ══════════════════════════════════════════════════════════════════════════
# Review findings (decorator)
# ══════════════════════════════════════════════════════════════════════════

SMUGGLED = json.dumps({"password": "123456", "username": "alice", "x": "=&password=Tr0ub4dor%263Secure%21&y="})
FORM_TYPES = [
    "application/x-www-form-urlencoded",
    "application/x-www-form-urlencoded; charset=utf-8",
    "APPLICATION/X-WWW-FORM-URLENCODED",
]
AMBIGUOUS_BODIES = [SMUGGLED, " \n\t" + SMUGGLED, "\ufeff" + SMUGGLED, "[" + SMUGGLED + "]"]


@pytest.mark.parametrize("route", BODY_FREE_ROUTES)
@pytest.mark.parametrize("content_type", FORM_TYPES)
def test_h1_fastapi_form_typed_json_is_rejected(route, content_type):
    """The form parse would validate the embedded strong value while the handler's JSON parse sees 123456."""
    client, calls = _fastapi_app()
    for body in AMBIGUOUS_BODIES:
        response = client.post(route, content=body.encode("utf-8"), headers={"content-type": content_type})
        assert response.status_code == 400
    assert calls == []


@pytest.mark.parametrize("content_type", FORM_TYPES)
def test_h1_flask_form_typed_json_is_rejected(content_type):
    client, calls = _flask_app()
    for body in AMBIGUOUS_BODIES:
        response = client.post("/register", data=body.encode("utf-8"), content_type=content_type)
        assert response.status_code == 400
    assert calls == []


def test_h1_json_typed_form_and_non_object_json_are_rejected():
    fastapi_client, fastapi_calls = _fastapi_app()
    flask_client, flask_calls = _flask_app()
    for body in [urlencode({"password": STRONG}), json.dumps([{"password": STRONG}])]:
        response = fastapi_client.post("/async-request", content=body, headers={"content-type": "application/json"})
        assert response.status_code == 400
        assert flask_client.post("/register", data=body, content_type="application/json").status_code == 400
    assert fastapi_calls == [] and flask_calls == []


def test_l1e_utf8_bom_is_removed_before_the_body_is_classified():
    from vibeshield.adapters.password_validator import parse_request_body

    bom = b"\xef\xbb\xbf"
    assert parse_request_body(bom + b'{"password":"x"}', "application/json") == {"password": "x"}
    assert parse_request_body(bom + b'{"password":"x"}', "application/x-www-form-urlencoded") is None
    assert parse_request_body(bom + b"password=x", "application/x-www-form-urlencoded") == {"password": "x"}
    body = bom + json.dumps({"password": STRONG}).encode()
    client, calls = _fastapi_app()
    assert client.post("/async-bare", content=body, headers={"content-type": "application/json"}).status_code == 200
    flask_client, flask_calls = _flask_app()
    assert flask_client.post("/register", data=body, content_type="application/json").status_code == 200
    assert calls == ["async-bare"] and flask_calls == ["register"]


def test_form_bodies_use_ampersand_as_the_only_separator():
    from vibeshield.adapters.password_validator import parse_request_body

    parsed = parse_request_body(b"password=a;b&username=c", "application/x-www-form-urlencoded")
    assert parsed == {"password": "a;b", "username": "c"}


@pytest.mark.parametrize("username", [["alice"], {"name": "alice"}, True, 1.5])
def test_m6_unusable_context_field_is_a_400(username):
    payload = {"password": "Ubiko-2025-xyzK!", "username": username}
    client, calls = _fastapi_app()
    for route in FASTAPI_ROUTES[:1] + ["/sync-bare"]:
        response = client.post(route, json=payload)
        assert response.status_code == 400
        assert response.json()["message"] == "Request fields used for the password check must be strings"
    flask_client, flask_calls = _flask_app()
    assert flask_client.post("/register", json=payload).status_code == 400
    duplicated = flask_client.post("/register", data="password=Alice-2025-xyzK%21&username=bob&username=alice",
                                   content_type="application/x-www-form-urlencoded")
    assert duplicated.status_code == 400
    assert calls == [] and flask_calls == []


def test_h2_megabyte_context_fields_do_not_slow_the_check_down():
    payload = json.dumps({
        "password": STRONG,
        "username": "ab " * 350_000,
        "email": "x" * 1_000_000 + "@example.com",
        "name": "q" * 1_000_000,
    })
    headers = {"content-type": "application/json"}
    client, _ = _fastapi_app()
    flask_client, _ = _flask_app()
    started = time.perf_counter()
    for _ in range(3):
        assert client.post("/async-bare", content=payload, headers=headers).status_code == 200
        assert client.post("/sync-bare", content=payload, headers=headers).status_code == 200
        assert flask_client.post("/register", data=payload, content_type="application/json").status_code == 200
    # 400 KB'lik bir kullanıcı adı eskiden tek istekte iki dakika sürüyordu.
    assert time.perf_counter() - started < 5.0


def test_a_leaked_context_value_is_found_even_when_megabytes_follow_it():
    client, _ = _fastapi_app()
    response = client.post("/async-bare", json={"password": "Kq7!zanzibar-Tx2", "username": "zanzibar " + "x" * 1_000_000})
    assert response.status_code == 400


def test_decorator_accepts_passphrase_min_length():
    app = Flask(__name__)

    @app.post("/p")
    @validate_password_policy(passphrase_min_length=16)
    def view():
        return {"ok": True}

    client = app.test_client()
    assert client.post("/p", json={"password": "plumtanglevortex"}).status_code == 200
    with pytest.raises((TypeError, ValueError)):
        validate_password_policy(passphrase_min_length=4)
